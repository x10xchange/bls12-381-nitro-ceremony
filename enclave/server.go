package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/kzgchain"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

const (
	streamBufSize = 4 << 20 // 4 MiB buffered vsock streaming

	// Fixed in the measured image. A parent cannot shorten this via a request,
	// environment variable, or flag. Revalidate the margin on Nitro before freeze.
	kzgMinResponseTime = 10 * time.Minute

	// DefaultHeaderReadTimeout is the wall-clock bound for reading the entire
	// RequestHeader frame (capped at protocol.MaxHeaderBytes) after Accept.
	// It terminates silent or slow-drip peers before payload streaming starts.
	DefaultHeaderReadTimeout = 30 * time.Second

	// DefaultIOIdleTimeout bounds socket inactivity on any individual Read
	// during payload upload or Write during response streaming. Deadlines are
	// refreshed immediately before each underlying socket Read/Write call so
	// CPU time spent in gnark point decompression, subgroup checks, Contribute,
	// output hashing, and NSM attestation never counts as socket inactivity.
	DefaultIOIdleTimeout = 2 * time.Minute

	// DefaultPayloadReadTimeout is the overall wall-clock cap for receiving and
	// decoding the request payload (ReadFrom). This also bounds slow uploads
	// that continue making progress within the individual read deadlines.
	// Validate the budget on the target host with a full-size payload.
	DefaultPayloadReadTimeout = 2 * time.Hour

	// DefaultResponseWriteTimeout is the overall wall-clock cap for streaming
	// the response header and updated payload back to the host.
	DefaultResponseWriteTimeout = 1 * time.Hour

	// DefaultErrorWriteTimeout bounds best-effort error response delivery so a
	// stalled or non-reading peer cannot hang teardown.
	DefaultErrorWriteTimeout = 5 * time.Second

	// DefaultShutdownDrainTimeout is the best-effort wait after half-closing
	// the write side (CloseWrite) on a completed response so the kernel socket
	// buffer finishes draining to the host before a oneshot enclave exits.
	DefaultShutdownDrainTimeout = 5 * time.Second
)

// connTimeouts configures the I/O deadline policy for a single ceremony attempt.
// Socket I/O phases (header read, payload streaming, response streaming, error
// write, shutdown drain) are explicitly bounded while CPU-bound cryptographic
// computation (Contribute, output hashing, and NSM attestation) runs with
// socket deadlines cleared so a full 2^24 contribution is never aborted by
// socket inactivity timers.
type connTimeouts struct {
	HeaderRead    time.Duration
	IOIdle        time.Duration
	PayloadRead   time.Duration
	ResponseWrite time.Duration
	ErrorWrite    time.Duration
	ShutdownDrain time.Duration
}

func defaultConnTimeouts() connTimeouts {
	return connTimeouts{
		HeaderRead:    DefaultHeaderReadTimeout,
		IOIdle:        DefaultIOIdleTimeout,
		PayloadRead:   DefaultPayloadReadTimeout,
		ResponseWrite: DefaultResponseWriteTimeout,
		ErrorWrite:    DefaultErrorWriteTimeout,
		ShutdownDrain: DefaultShutdownDrainTimeout,
	}
}

func (t connTimeouts) withDefaults() connTimeouts {
	d := defaultConnTimeouts()
	if t.HeaderRead == 0 {
		t.HeaderRead = d.HeaderRead
	}
	if t.IOIdle == 0 {
		t.IOIdle = d.IOIdle
	}
	if t.PayloadRead == 0 {
		t.PayloadRead = d.PayloadRead
	}
	if t.ResponseWrite == 0 {
		t.ResponseWrite = d.ResponseWrite
	}
	if t.ErrorWrite == 0 {
		t.ErrorWrite = d.ErrorWrite
	}
	if t.ShutdownDrain == 0 {
		t.ShutdownDrain = d.ShutdownDrain
	}
	return t
}

func (t connTimeouts) validate() error {
	if t.HeaderRead <= 0 {
		return fmt.Errorf("header-timeout must be positive, got %s", t.HeaderRead)
	}
	if t.IOIdle <= 0 {
		return fmt.Errorf("io-idle-timeout must be positive, got %s", t.IOIdle)
	}
	if t.PayloadRead <= 0 {
		return fmt.Errorf("read-timeout must be positive, got %s", t.PayloadRead)
	}
	if t.ResponseWrite <= 0 {
		return fmt.Errorf("write-timeout must be positive, got %s", t.ResponseWrite)
	}
	if t.ErrorWrite <= 0 {
		return fmt.Errorf("error write timeout must be positive, got %s", t.ErrorWrite)
	}
	if t.ShutdownDrain < 0 {
		return fmt.Errorf("shutdown drain timeout must be non-negative, got %s", t.ShutdownDrain)
	}
	return nil
}

type deadlineReader struct {
	conn  net.Conn
	idle  time.Duration
	limit time.Time
}

func (r *deadlineReader) setBounds(idle time.Duration, limit time.Time) {
	r.idle = idle
	r.limit = limit
}

func (r *deadlineReader) clear() {
	r.idle = 0
	r.limit = time.Time{}
}

func (r *deadlineReader) Read(p []byte) (int, error) {
	deadline := nextDeadline(time.Now(), r.idle, r.limit)
	if err := r.conn.SetReadDeadline(deadline); err != nil {
		return 0, fmt.Errorf("set read deadline: %w", err)
	}
	return r.conn.Read(p)
}

type deadlineWriter struct {
	conn  net.Conn
	idle  time.Duration
	limit time.Time
}

func (w *deadlineWriter) setBounds(idle time.Duration, limit time.Time) {
	w.idle = idle
	w.limit = limit
}

func (w *deadlineWriter) clear() {
	w.idle = 0
	w.limit = time.Time{}
}

func (w *deadlineWriter) Write(p []byte) (int, error) {
	deadline := nextDeadline(time.Now(), w.idle, w.limit)
	if err := w.conn.SetWriteDeadline(deadline); err != nil {
		return 0, fmt.Errorf("set write deadline: %w", err)
	}
	return w.conn.Write(p)
}

func nextDeadline(now time.Time, idle time.Duration, limit time.Time) time.Time {
	var d time.Time
	if idle > 0 {
		d = now.Add(idle)
	}
	if !limit.IsZero() && (d.IsZero() || d.After(limit)) {
		d = limit
	}
	return d
}

type countingHashWriter struct {
	hasher io.Writer
	n      int64
}

func (w *countingHashWriter) Write(p []byte) (int, error) {
	n, err := w.hasher.Write(p)
	w.n += int64(n)
	return n, err
}

type ceremonyServer struct {
	backend  enclaveBackend
	timeouts connTimeouts
	mu       sync.Mutex // serialize contributions; never overlap crypto/rand.Reader swaps
}

// serve accepts connections from ln and dispatches them to handleConn.
//
// In oneShot mode (production Nitro Enclave default), the first accepted
// connection is terminal: ln is closed immediately upon accept so no second
// attempt can be queued or served, and serve returns as soon as handleConn
// finishes (nil on success; error on handler failure, disconnect, or timeout)
// so callers can run deferred cleanup and exit with a matching status.
//
// In non-oneShot mode (devmode/local testing), per-connection errors are logged
// and serve continues accepting subsequent connections until ln.Accept fails.
func (s *ceremonyServer) serve(ln net.Listener, oneShot bool) error {
	if oneShot {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept failed: %w", err)
		}
		// Close the listener immediately so no second peer can connect or sit
		// in the listen backlog while this single attempt runs or after it ends.
		_ = ln.Close()

		if err := s.handleConn(conn); err != nil {
			log.Printf("oneshot connection failed; terminating enclave so hypervisor zeroes memory: %v", err)
			return err
		}
		log.Printf("oneshot contribution succeeded; terminating enclave so hypervisor zeroes memory")
		return nil
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept failed: %w", err)
		}
		if err := s.handleConn(conn); err != nil {
			log.Printf("error handling connection: %v", err)
			continue
		}
	}
}

func (s *ceremonyServer) handleConn(conn net.Conn) error {
	defer conn.Close()

	s.mu.Lock()
	defer s.mu.Unlock()

	t := s.timeouts.withDefaults()
	dr := &deadlineReader{conn: conn}
	dw := &deadlineWriter{conn: conn}
	br := bufio.NewReaderSize(dr, streamBufSize)
	bw := bufio.NewWriterSize(dw, streamBufSize)

	sendErr := func(err error) {
		dw.setBounds(t.ErrorWrite, time.Now().Add(t.ErrorWrite))
		_ = writeErrorResponse(bw, err)
	}

	headerDeadline := time.Now().Add(t.HeaderRead)
	dr.setBounds(t.HeaderRead, headerDeadline)
	var req protocol.RequestHeader
	if err := protocol.ReadFrame(br, protocol.RequestMagic, &req); err != nil {
		sendErr(fmt.Errorf("invalid request header: %w", err))
		return err
	}

	if err := validateRequest(&req); err != nil {
		sendErr(err)
		return err
	}

	policy, pcr0, pcr4 := s.backend.ChainPolicy()
	if req.Phase == protocol.PhaseKZG && (policy == nil || !s.backend.IsHardwareNSM()) {
		err := fmt.Errorf("KZG requires a measured Nitro ceremony")
		sendErr(err)
		return err
	}
	if policy != nil && (req.Phase != policy.Phase() || req.R1CSSHA256 != policy.Circuit || len(req.NonceHex) != 64) {
		err := fmt.Errorf("request does not match measured ceremony policy or nonce length")
		sendErr(err)
		return err
	}
	nonceBytes, err := hex.DecodeString(req.NonceHex)
	if err != nil {
		err = fmt.Errorf("invalid nonce_hex: %w", err)
		sendErr(err)
		return err
	}
	var extraEntropy []byte
	var extraEntropySHA string
	if req.ExtraEntropyHex != "" {
		extraEntropy, err = hex.DecodeString(req.ExtraEntropyHex)
		if err != nil {
			err = fmt.Errorf("invalid extra_entropy_hex: %w", err)
			sendErr(err)
			return err
		}
		defer zeroBytes(extraEntropy)
		sum := sha256.Sum256(extraEntropy)
		extraEntropySHA = hex.EncodeToString(sum[:])
	}

	inputHasher := sha256.New()
	limited := io.LimitReader(br, req.PayloadBytes)
	countingIn := &countingHashWriter{hasher: inputHasher}
	tee := io.TeeReader(limited, countingIn)

	dr.setBounds(t.IOIdle, time.Now().Add(t.PayloadRead))

	var (
		contribFn     func() error
		contribWriter io.WriterTo
	)

	switch req.Phase {
	case protocol.PhaseKZG:
		state, decodeErr := kzgchain.Read(tee, kzgchain.Powers)
		if decodeErr != nil {
			sendErr(decodeErr)
			return decodeErr
		}
		contribFn = state.Contribute
		contribWriter = state

	case protocol.Phase1:
		var p1 mpcsetup.Phase1
		if _, err := p1.ReadFrom(tee); err != nil {
			err = fmt.Errorf("decode phase1: %w", err)
			sendErr(err)
			return err
		}
		if countingIn.n != req.PayloadBytes {
			err = fmt.Errorf("phase1 payload byte mismatch: decoded %d, header declared %d", countingIn.n, req.PayloadBytes)
			sendErr(err)
			return err
		}
		contribFn = func() error { p1.Contribute(); return nil }
		contribWriter = &p1

	case protocol.Phase2:
		var p2 mpcsetup.Phase2
		if _, err := p2.ReadFrom(tee); err != nil {
			err = fmt.Errorf("decode phase2: %w", err)
			sendErr(err)
			return err
		}
		if countingIn.n != req.PayloadBytes {
			err = fmt.Errorf("phase2 payload byte mismatch: decoded %d, header declared %d", countingIn.n, req.PayloadBytes)
			sendErr(err)
			return err
		}
		contribFn = func() error { p2.Contribute(); return nil }
		contribWriter = &p2

	default:
		err := fmt.Errorf("unsupported phase %q", req.Phase)
		sendErr(err)
		return err
	}

	// Request payload is completely received. Clear socket deadlines before
	// computation, output hashing, response padding and NSM attestation.
	// Start the write deadlines only when the final result is ready.
	dr.clear()
	dw.clear()
	_ = conn.SetDeadline(time.Time{})

	inputSHA := hex.EncodeToString(inputHasher.Sum(nil))
	userData := protocol.AttestationUserData{Protocol: protocol.ProtocolVersion, Phase: req.Phase, R1CSSHA256: req.R1CSSHA256}
	if policy != nil {
		userData, err = policy.Next(req.History, pcr0, pcr4, inputSHA)
		if err != nil {
			sendErr(err)
			return err
		}
	}
	userData.InputSHA256 = inputSHA
	userData.ExtraEntropySHA256 = extraEntropySHA
	userData.NSMHardwareRNG = s.backend.IsHardwareNSM()

	resp, err := s.prepareResponse(userData, nonceBytes, extraEntropy, contribFn, contribWriter)
	if err != nil {
		sendErr(err)
		return err
	}

	dw.setBounds(t.IOIdle, time.Now().Add(t.ResponseWrite))
	if err := protocol.WriteFrame(bw, protocol.ResponseMagic, &resp); err != nil {
		return fmt.Errorf("write response header: %w", err)
	}

	written, err := contribWriter.WriteTo(bw)
	if err != nil {
		return fmt.Errorf("stream updated %s: %w", req.Phase, err)
	}
	if written != resp.OutputBytes {
		return fmt.Errorf("non-deterministic output length: hashed %d, streamed %d", resp.OutputBytes, written)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("flush response stream: %w", err)
	}

	// Signal EOF to the host and briefly wait for the peer to close its end
	// after draining the kernel send buffer so VM shutdown in oneshot mode does
	// not race with unread tail bytes.
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		if t.ShutdownDrain > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(t.ShutdownDrain))
			var drain [1]byte
			_, _ = conn.Read(drain[:])
		}
	}

	if req.Phase != protocol.PhaseKZG {
		log.Printf("completed %s contribution: input=%s output=%s bytes=%d nsm=%v",
			req.Phase, inputSHA[:16], resp.OutputSHA256[:16], written, s.backend.IsHardwareNSM())
	}
	return nil
}

// Only enter after authenticating the input and its history. Neither a socket
// nor the attestation request is available to the timed computation.
func (s *ceremonyServer) prepareResponse(claims protocol.AttestationUserData, nonce, extra []byte, contribute func() error, state io.WriterTo) (protocol.ResponseHeader, error) {
	var resp protocol.ResponseHeader
	digest, size, err := contributeAndHash(claims.Phase, s.backend.HardwareEntropy(), extra, contribute, state)
	if err != nil {
		return resp, err
	}

	// The NSM signs its own creation timestamp. Request it only after the
	// minimum, so the document cannot reveal an earlier completion time.
	claims.OutputSHA256 = digest
	data, err := json.Marshal(claims)
	if err != nil {
		return resp, fmt.Errorf("marshal attestation user_data: %w", err)
	}
	doc, err := s.backend.Attest(data, nonce)
	if err != nil {
		return resp, fmt.Errorf("generate attestation document: %w", err)
	}
	return protocol.ResponseHeader{
		Status:             "ok",
		InputSHA256:        claims.InputSHA256,
		OutputSHA256:       digest,
		OutputBytes:        size,
		AttestationCBORB64: base64.StdEncoding.EncodeToString(doc),
		UserDataB64:        base64.StdEncoding.EncodeToString(data),
	}, nil
}

func contributeAndHash(phase string, hw io.Reader, extra []byte, contribute func() error, state io.WriterTo) (string, int64, error) {
	if phase == protocol.PhaseKZG {
		// Use Go's monotonic clock. The same floor applies to all returns,
		// including entropy and hashing failures. Overruns incur no extra wait.
		release := time.Now().Add(kzgMinResponseTime)
		defer func() { time.Sleep(time.Until(release)) }()
	}

	err := runWithEnclaveEntropy(hw, extra, contribute)
	zeroBytes(extra)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	out := &countingHashWriter{hasher: h}
	if _, err := state.WriteTo(out); err != nil {
		return "", 0, fmt.Errorf("hash updated %s: %w", phase, err)
	}
	return hex.EncodeToString(h.Sum(nil)), out.n, nil
}

func runWithEnclaveEntropy(hw io.Reader, extraEntropy []byte, fn func() error) error {
	cleanup, err := installEntropyReader(hw, extraEntropy)
	if err != nil {
		return fmt.Errorf("initialize enclave entropy mixer: %w", err)
	}
	defer func() {
		cleanup()
		runtime.GC()
	}()
	return fn()
}

func validateRequest(req *protocol.RequestHeader) error {
	if req.Phase == protocol.PhaseKZG {
		if req.PayloadBytes != kzgchain.Size(kzgchain.Powers) || req.R1CSSHA256 != "" || len(req.NonceHex) != 64 || len(req.History) != 0 {
			return fmt.Errorf("invalid KZG request")
		}
	} else if req.Phase != protocol.Phase1 && req.Phase != protocol.Phase2 {
		return fmt.Errorf("phase must be %q or %q, got %q", protocol.Phase1, protocol.Phase2, req.Phase)
	}
	if req.PayloadBytes <= 0 {
		return fmt.Errorf("payload_bytes must be positive, got %d", req.PayloadBytes)
	}
	if len(req.NonceHex) < 32 || len(req.NonceHex) > 1024 || len(req.NonceHex)%2 != 0 {
		return fmt.Errorf("nonce_hex must be valid even-length hex between 16 and 512 bytes")
	}
	if req.R1CSSHA256 != "" && len(req.R1CSSHA256) != 64 {
		return fmt.Errorf("r1cs_sha256 must be 64 hex chars when provided")
	}
	return nil
}

func writeErrorResponse(bw *bufio.Writer, err error) error {
	resp := protocol.ResponseHeader{
		Status: "error",
		Error:  err.Error(),
	}
	if werr := protocol.WriteFrame(bw, protocol.ResponseMagic, &resp); werr != nil {
		return werr
	}
	return bw.Flush()
}
