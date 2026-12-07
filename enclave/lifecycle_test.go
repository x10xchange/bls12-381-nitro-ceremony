package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

type phase2Fixture struct {
	p2Init      mpcsetup.Phase2
	p2InitBytes []byte
	r1csSHA     string
}

func newPhase2Fixture(t *testing.T) phase2Fixture {
	t.Helper()

	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &testCubicCircuit{})
	if err != nil {
		t.Fatalf("compile circuit: %v", err)
	}
	r1csObj := ccs.(*cs.R1CS)
	var r1csBuf bytes.Buffer
	if _, err := r1csObj.WriteTo(&r1csBuf); err != nil {
		t.Fatalf("serialize r1cs: %v", err)
	}

	p1 := mpcsetup.NewPhase1(16)
	p1.Contribute()
	srsCommons := p1.Seal([]byte("lifecycle-test-beacon"))

	var p2 mpcsetup.Phase2
	_ = p2.Initialize(r1csObj, &srsCommons)
	var p2Buf bytes.Buffer
	if _, err := p2.WriteTo(&p2Buf); err != nil {
		t.Fatalf("serialize phase2: %v", err)
	}

	return phase2Fixture{
		p2Init:      p2,
		p2InitBytes: p2Buf.Bytes(),
		r1csSHA:     strings.Repeat("ab", 32),
	}
}

type trackingListener struct {
	net.Listener
	accepts  atomic.Int32
	closed   atomic.Bool
	accepted chan struct{}
	closedCh chan struct{}
	closeMu  sync.Mutex
}

func newTrackingTCPListener(t *testing.T) *trackingListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	return &trackingListener{
		Listener: ln,
		accepted: make(chan struct{}, 16),
		closedCh: make(chan struct{}),
	}
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
		select {
		case l.accepted <- struct{}{}:
		default:
		}
	}
	return conn, err
}

func (l *trackingListener) Close() error {
	l.closeMu.Lock()
	alreadyClosed := l.closed.Swap(true)
	if !alreadyClosed {
		close(l.closedCh)
	}
	l.closeMu.Unlock()
	return l.Listener.Close()
}

type pipeListener struct {
	conns   chan net.Conn
	closed  atomic.Bool
	accepts atomic.Int32
	once    sync.Once
}

func newPipeListener(conns ...net.Conn) *pipeListener {
	ch := make(chan net.Conn, len(conns))
	for _, c := range conns {
		ch <- c
	}
	return &pipeListener{conns: ch}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	l.accepts.Add(1)
	return c, nil
}

func (l *pipeListener) Close() error {
	l.once.Do(func() {
		l.closed.Store(true)
		close(l.conns)
	})
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
}

type delayedReader struct {
	r     io.Reader
	delay time.Duration
	once  sync.Once
}

func (d *delayedReader) Read(p []byte) (int, error) {
	d.once.Do(func() {
		if d.delay > 0 {
			time.Sleep(d.delay)
		}
	})
	return d.r.Read(p)
}

type lifecycleMockBackend struct {
	ln           net.Listener
	closed       atomic.Bool
	attestErr    error
	attestDelay  time.Duration
	entropyDelay time.Duration
	contributed  atomic.Bool
}

func (b *lifecycleMockBackend) Listen(_ string, _ uint32) (net.Listener, error) {
	return b.ln, nil
}

func (b *lifecycleMockBackend) HardwareEntropy() io.Reader {
	b.contributed.Store(true)
	return &delayedReader{r: rand.Reader, delay: b.entropyDelay}
}

func (b *lifecycleMockBackend) IsHardwareNSM() bool { return true }

func (b *lifecycleMockBackend) Attest(userData, nonce []byte) ([]byte, error) {
	if b.attestDelay > 0 {
		time.Sleep(b.attestDelay)
	}
	if b.attestErr != nil {
		return nil, b.attestErr
	}
	return []byte("mock-attest-doc"), nil
}

func (b *lifecycleMockBackend) Close() error {
	b.closed.Store(true)
	return nil
}

func fastTestTimeouts() connTimeouts {
	return connTimeouts{
		HeaderRead:    200 * time.Millisecond,
		IOIdle:        200 * time.Millisecond,
		PayloadRead:   2 * time.Second,
		ResponseWrite: 2 * time.Second,
		ErrorWrite:    50 * time.Millisecond,
		ShutdownDrain: 50 * time.Millisecond,
	}
}

func makeValidRequest(phase string, payloadLen int64, r1csSHA string) protocol.RequestHeader {
	nonce := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, nonce)
	extra := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, extra)
	return protocol.RequestHeader{
		Phase:           phase,
		PayloadBytes:    payloadLen,
		R1CSSHA256:      r1csSHA,
		NonceHex:        hex.EncodeToString(nonce),
		ExtraEntropyHex: hex.EncodeToString(extra),
	}
}

func dialAndRunContribution(t *testing.T, addr string, phase string, inputBytes []byte, r1csSHA string) (protocol.ResponseHeader, []byte) {
	t.Helper()

	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	req := makeValidRequest(phase, int64(len(inputBytes)), r1csSHA)
	if err := protocol.WriteFrame(conn, protocol.RequestMagic, &req); err != nil {
		t.Fatalf("write request frame: %v", err)
	}
	if _, err := io.Copy(conn, bytes.NewReader(inputBytes)); err != nil {
		t.Fatalf("write payload: %v", err)
	}

	var resp protocol.ResponseHeader
	if err := protocol.ReadFrame(conn, protocol.ResponseMagic, &resp); err != nil {
		t.Fatalf("read response frame: %v", err)
	}
	if resp.Status != "ok" {
		t.Fatalf("expected status ok, got %q (err=%q)", resp.Status, resp.Error)
	}
	outBytes, err := io.ReadAll(io.LimitReader(conn, resp.OutputBytes))
	if err != nil {
		t.Fatalf("read response payload: %v", err)
	}
	if int64(len(outBytes)) != resp.OutputBytes {
		t.Fatalf("output size mismatch: got %d, want %d", len(outBytes), resp.OutputBytes)
	}
	_ = conn.Close()
	return resp, outBytes
}

func assertSecondDialRejected(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("expected second connection to %s to be refused, but dial succeeded", addr)
	}
}

func assertTimeoutError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return
	}
	t.Fatalf("expected timeout error, got: %v", err)
}

func waitErrCh(t *testing.T, ch <-chan error, timeout time.Duration) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(timeout):
		t.Fatalf("timed out after %s waiting for server to return", timeout)
		return nil
	}
}

func TestParseFlags(t *testing.T) {
	cfg, err := parseFlags([]string{"-port=5000", "-oneshot=true"})
	if err != nil {
		t.Fatalf("parseFlags Dockerfile args: %v", err)
	}
	if cfg.vsockPort != 5000 || !cfg.oneShot {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if cfg.timeouts != defaultConnTimeouts() {
		t.Fatalf("unexpected default timeouts: got %+v want %+v", cfg.timeouts, defaultConnTimeouts())
	}

	for _, badArgs := range [][]string{
		{"-port=0"},
		{"-header-timeout=0"},
		{"-header-timeout=-1s"},
		{"-io-idle-timeout=0"},
		{"-read-timeout=0"},
		{"-write-timeout=-5s"},
	} {
		if _, err := parseFlags(badArgs); err == nil {
			t.Fatalf("expected parseFlags(%v) to fail", badArgs)
		}
	}
}

func TestOneShotLifecycle(t *testing.T) {
	fix := newPhase2Fixture(t)

	t.Run("SuccessIsTerminalAndRunsCleanup", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: fastTestTimeouts(),
			})
		}()

		_, outBytes := dialAndRunContribution(t, ln.Addr().String(), protocol.Phase2, fix.p2InitBytes, fix.r1csSHA)

		if err := waitErrCh(t, done, 2*time.Second); err != nil {
			t.Fatalf("expected nil error on oneshot success, got: %v", err)
		}
		if !backend.closed.Load() {
			t.Fatal("expected backend.Close() defer to run on normal return")
		}
		if !ln.closed.Load() {
			t.Fatal("expected listener to be closed")
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected exactly 1 accepted connection, got %d", got)
		}

		var p2Next mpcsetup.Phase2
		if _, err := p2Next.ReadFrom(bytes.NewReader(outBytes)); err != nil {
			t.Fatalf("decode returned phase2: %v", err)
		}
		if err := fix.p2Init.Verify(&p2Next); err != nil {
			t.Fatalf("verify returned phase2 transition: %v", err)
		}

		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("HandlerFailureIsTerminal", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: fastTestTimeouts(),
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		badReq := makeValidRequest("invalid-phase", 64, "")
		if err := protocol.WriteFrame(conn, protocol.RequestMagic, &badReq); err != nil {
			t.Fatalf("write invalid request: %v", err)
		}
		var resp protocol.ResponseHeader
		if err := protocol.ReadFrame(conn, protocol.ResponseMagic, &resp); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if resp.Status != "error" {
			t.Fatalf("expected status error, got %q", resp.Status)
		}
		_ = conn.Close()

		if err := waitErrCh(t, done, 2*time.Second); err == nil {
			t.Fatal("expected non-nil error from oneshot server on handler failure")
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup of backend and listener on failure")
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected exactly 1 accepted connection, got %d", got)
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("DecodeFailureIsTerminal", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: fastTestTimeouts(),
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		req := makeValidRequest(protocol.Phase2, 64, fix.r1csSHA)
		if err := protocol.WriteFrame(conn, protocol.RequestMagic, &req); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if _, err := conn.Write(bytes.Repeat([]byte{0xff}, 64)); err != nil {
			t.Fatalf("write corrupt payload: %v", err)
		}
		var resp protocol.ResponseHeader
		if err := protocol.ReadFrame(conn, protocol.ResponseMagic, &resp); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if resp.Status != "error" {
			t.Fatalf("expected status error, got %q", resp.Status)
		}
		_ = conn.Close()

		if err := waitErrCh(t, done, 2*time.Second); err == nil {
			t.Fatal("expected non-nil error from oneshot server on decode failure")
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on decode failure")
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected 1 accept, got %d", got)
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("AttestFailureAfterContributeIsTerminal", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{
			ln:        ln,
			attestErr: errors.New("simulated /dev/nsm attest failure"),
		}

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: fastTestTimeouts(),
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		req := makeValidRequest(protocol.Phase2, int64(len(fix.p2InitBytes)), fix.r1csSHA)
		if err := protocol.WriteFrame(conn, protocol.RequestMagic, &req); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if _, err := io.Copy(conn, bytes.NewReader(fix.p2InitBytes)); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		var resp protocol.ResponseHeader
		if err := protocol.ReadFrame(conn, protocol.ResponseMagic, &resp); err != nil {
			t.Fatalf("read error response: %v", err)
		}
		if resp.Status != "error" {
			t.Fatalf("expected error status, got %q", resp.Status)
		}
		_ = conn.Close()

		err = waitErrCh(t, done, 2*time.Second)
		if err == nil || !strings.Contains(err.Error(), "simulated /dev/nsm attest failure") {
			t.Fatalf("expected attest failure error, got: %v", err)
		}
		if !backend.contributed.Load() {
			t.Fatal("expected Contribute() to have run before attestation failed")
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup after post-Contribute failure")
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected 1 accept, got %d", got)
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("PeerDisconnectBeforeHeaderIsTerminal", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: fastTestTimeouts(),
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = conn.Close()

		if err := waitErrCh(t, done, 2*time.Second); err == nil {
			t.Fatal("expected non-nil error on immediate peer disconnect")
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on peer disconnect")
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected 1 accept, got %d", got)
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("PeerDisconnectMidPayloadIsTerminal", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: fastTestTimeouts(),
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		req := makeValidRequest(protocol.Phase2, int64(len(fix.p2InitBytes)), fix.r1csSHA)
		if err := protocol.WriteFrame(conn, protocol.RequestMagic, &req); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if _, err := conn.Write(fix.p2InitBytes[:len(fix.p2InitBytes)/2]); err != nil {
			t.Fatalf("write partial payload: %v", err)
		}
		_ = conn.Close()

		if err := waitErrCh(t, done, 2*time.Second); err == nil {
			t.Fatal("expected non-nil error on mid-payload disconnect")
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on mid-payload disconnect")
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected 1 accept, got %d", got)
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("SecondAttemptRejectedWhileFirstActive", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}
		timeouts := fastTestTimeouts()
		timeouts.HeaderRead = 2 * time.Second

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: timeouts,
			})
		}()

		conn1, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial first conn: %v", err)
		}
		defer conn1.Close()

		// Wait until serve has accepted conn1 and immediately closed the listener.
		select {
		case <-ln.closedCh:
		case <-time.After(time.Second):
			t.Fatal("expected listener to close immediately upon accepting first connection")
		}

		// Second connection must be refused even while conn1 is still open and active.
		assertSecondDialRejected(t, ln.Addr().String())

		// Complete conn1 cleanly and confirm oneshot finishes with nil.
		req := makeValidRequest(protocol.Phase2, int64(len(fix.p2InitBytes)), fix.r1csSHA)
		if err := protocol.WriteFrame(conn1, protocol.RequestMagic, &req); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if _, err := io.Copy(conn1, bytes.NewReader(fix.p2InitBytes)); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		var resp protocol.ResponseHeader
		if err := protocol.ReadFrame(conn1, protocol.ResponseMagic, &resp); err != nil {
			t.Fatalf("read response: %v", err)
		}
		if resp.Status != "ok" {
			t.Fatalf("expected status ok, got %q (%s)", resp.Status, resp.Error)
		}
		if _, err := io.Copy(io.Discard, io.LimitReader(conn1, resp.OutputBytes)); err != nil {
			t.Fatalf("drain response: %v", err)
		}
		_ = conn1.Close()

		if err := waitErrCh(t, done, 2*time.Second); err != nil {
			t.Fatalf("expected nil error after first connection succeeded, got: %v", err)
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected exactly 1 accept, got %d", got)
		}
		if !backend.closed.Load() {
			t.Fatal("expected backend.Close() to run")
		}
	})
}

func TestStalledPeerTimeouts(t *testing.T) {
	fix := newPhase2Fixture(t)

	t.Run("StalledBeforeHeader", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}
		timeouts := fastTestTimeouts()
		timeouts.HeaderRead = 80 * time.Millisecond

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: timeouts,
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		start := time.Now()
		err = waitErrCh(t, done, 2*time.Second)
		assertTimeoutError(t, err)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("stalled peer took too long to terminate: %s", elapsed)
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on stalled header timeout")
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("SlowDripHeaderExceedsWallDeadline", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}
		timeouts := fastTestTimeouts()
		timeouts.HeaderRead = 120 * time.Millisecond

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: timeouts,
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		// Drip 1 byte every 25ms (never idle for 120ms, but exceeds total HeaderRead wall deadline).
		stopDrip := make(chan struct{})
		defer close(stopDrip)
		go func() {
			for i := 0; i < len(protocol.RequestMagic); i++ {
				select {
				case <-stopDrip:
					return
				case <-time.After(25 * time.Millisecond):
				}
				if _, err := conn.Write([]byte{protocol.RequestMagic[i]}); err != nil {
					return
				}
			}
		}()

		err = waitErrCh(t, done, 2*time.Second)
		assertTimeoutError(t, err)
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on slow-drip header timeout")
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("StalledMidPayload", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}
		timeouts := fastTestTimeouts()
		timeouts.HeaderRead = 500 * time.Millisecond
		timeouts.IOIdle = 80 * time.Millisecond
		timeouts.PayloadRead = 3 * time.Second

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: timeouts,
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		req := makeValidRequest(protocol.Phase2, int64(len(fix.p2InitBytes)), fix.r1csSHA)
		if err := protocol.WriteFrame(conn, protocol.RequestMagic, &req); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if _, err := conn.Write(fix.p2InitBytes[:len(fix.p2InitBytes)/2]); err != nil {
			t.Fatalf("write half payload: %v", err)
		}

		// Stall: keep conn open without sending the remainder.
		start := time.Now()
		err = waitErrCh(t, done, 2*time.Second)
		assertTimeoutError(t, err)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("expected IOIdle (~80ms) to abort before PayloadRead (3s), took %s", elapsed)
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on stalled payload timeout")
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("SlowDripPayloadExceedsPayloadReadCap", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{ln: ln}
		timeouts := fastTestTimeouts()
		timeouts.HeaderRead = 500 * time.Millisecond
		timeouts.IOIdle = 200 * time.Millisecond
		timeouts.PayloadRead = 160 * time.Millisecond

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: timeouts,
			})
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		req := makeValidRequest(protocol.Phase2, int64(len(fix.p2InitBytes)), fix.r1csSHA)
		if err := protocol.WriteFrame(conn, protocol.RequestMagic, &req); err != nil {
			t.Fatalf("write request: %v", err)
		}

		// Drip 1 byte every 20ms (well under IOIdle=200ms, but exceeds PayloadRead=160ms).
		stopDrip := make(chan struct{})
		defer close(stopDrip)
		go func() {
			for i := 0; i < len(fix.p2InitBytes); i++ {
				select {
				case <-stopDrip:
					return
				case <-time.After(20 * time.Millisecond):
				}
				if _, err := conn.Write(fix.p2InitBytes[i : i+1]); err != nil {
					return
				}
			}
		}()

		err = waitErrCh(t, done, 2*time.Second)
		assertTimeoutError(t, err)
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on slow-drip payload timeout")
		}
		assertSecondDialRejected(t, ln.Addr().String())
	})

	t.Run("StalledDuringResponseWrite", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()

		ln := newPipeListener(serverConn)
		backend := &lifecycleMockBackend{ln: ln}
		timeouts := fastTestTimeouts()
		timeouts.HeaderRead = 500 * time.Millisecond
		timeouts.IOIdle = 80 * time.Millisecond
		timeouts.ResponseWrite = 3 * time.Second

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: timeouts,
			})
		}()

		// Send a valid request + full payload, then refuse to read any response bytes.
		req := makeValidRequest(protocol.Phase2, int64(len(fix.p2InitBytes)), fix.r1csSHA)
		if err := protocol.WriteFrame(clientConn, protocol.RequestMagic, &req); err != nil {
			t.Fatalf("write request: %v", err)
		}
		if _, err := io.Copy(clientConn, bytes.NewReader(fix.p2InitBytes)); err != nil {
			t.Fatalf("write payload: %v", err)
		}

		start := time.Now()
		err := waitErrCh(t, done, 2*time.Second)
		assertTimeoutError(t, err)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("expected IOIdle (~80ms) write timeout before ResponseWrite (3s), took %s", elapsed)
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup on stalled response write")
		}
		if got := ln.accepts.Load(); got != 1 {
			t.Fatalf("expected 1 accept, got %d", got)
		}
	})

	t.Run("ComputeTimeExemptFromSocketInactivity", func(t *testing.T) {
		ln := newTrackingTCPListener(t)
		backend := &lifecycleMockBackend{
			ln:           ln,
			entropyDelay: 140 * time.Millisecond, // inside Contribute()
			attestDelay:  140 * time.Millisecond, // inside Attest()
		}
		// Every socket timeout is strictly shorter than total compute+attestation (280ms).
		timeouts := connTimeouts{
			HeaderRead:    100 * time.Millisecond,
			IOIdle:        100 * time.Millisecond,
			PayloadRead:   100 * time.Millisecond,
			ResponseWrite: 100 * time.Millisecond,
			ErrorWrite:    50 * time.Millisecond,
			ShutdownDrain: 50 * time.Millisecond,
		}

		done := make(chan error, 1)
		go func() {
			done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
				oneShot:  true,
				timeouts: timeouts,
			})
		}()

		_, outBytes := dialAndRunContribution(t, ln.Addr().String(), protocol.Phase2, fix.p2InitBytes, fix.r1csSHA)

		if err := waitErrCh(t, done, 2*time.Second); err != nil {
			t.Fatalf("compute time should not trigger socket timeouts, got: %v", err)
		}
		var p2Next mpcsetup.Phase2
		if _, err := p2Next.ReadFrom(bytes.NewReader(outBytes)); err != nil {
			t.Fatalf("decode returned phase2: %v", err)
		}
		if err := fix.p2Init.Verify(&p2Next); err != nil {
			t.Fatalf("verify returned phase2 transition: %v", err)
		}
		if !backend.closed.Load() || !ln.closed.Load() {
			t.Fatal("expected deferred cleanup after compute-heavy contribution")
		}
	})
}

func TestNonOneShotPreserved(t *testing.T) {
	fix := newPhase2Fixture(t)

	ln := newTrackingTCPListener(t)
	backend := &lifecycleMockBackend{ln: ln}
	timeouts := fastTestTimeouts()
	timeouts.HeaderRead = 80 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		done <- runEnclave(func() (enclaveBackend, error) { return backend, nil }, enclaveConfig{
			oneShot:  false,
			timeouts: timeouts,
		})
	}()

	// Attempt 1: handler failure (invalid phase) — server must stay alive.
	badConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial bad conn: %v", err)
	}
	badReq := makeValidRequest("bad-phase", 10, "")
	if err := protocol.WriteFrame(badConn, protocol.RequestMagic, &badReq); err != nil {
		t.Fatalf("write bad req: %v", err)
	}
	var errResp protocol.ResponseHeader
	if err := protocol.ReadFrame(badConn, protocol.ResponseMagic, &errResp); err != nil {
		t.Fatalf("read err resp: %v", err)
	}
	if errResp.Status != "error" {
		t.Fatalf("expected error status, got %q", errResp.Status)
	}
	_ = badConn.Close()

	// Attempt 2: stalled peer — must time out and allow subsequent connections.
	stallConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial stall conn: %v", err)
	}
	// Wait until the server writes the error frame or closes the stalled connection.
	_ = stallConn.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, stallConn)
	_ = stallConn.Close()

	// Attempt 3: valid Phase 2 contribution.
	_, step1Bytes := dialAndRunContribution(t, ln.Addr().String(), protocol.Phase2, fix.p2InitBytes, fix.r1csSHA)
	var step1 mpcsetup.Phase2
	if _, err := step1.ReadFrom(bytes.NewReader(step1Bytes)); err != nil {
		t.Fatalf("decode step1: %v", err)
	}
	if err := fix.p2Init.Verify(&step1); err != nil {
		t.Fatalf("verify step1: %v", err)
	}

	// Attempt 4: second valid chained Phase 2 contribution on the same non-oneshot server.
	_, step2Bytes := dialAndRunContribution(t, ln.Addr().String(), protocol.Phase2, step1Bytes, fix.r1csSHA)
	var step2 mpcsetup.Phase2
	if _, err := step2.ReadFrom(bytes.NewReader(step2Bytes)); err != nil {
		t.Fatalf("decode step2: %v", err)
	}
	if err := step1.Verify(&step2); err != nil {
		t.Fatalf("verify step2: %v", err)
	}

	if got := ln.accepts.Load(); got != 4 {
		t.Fatalf("expected 4 accepted connections in non-oneshot mode, got %d", got)
	}

	// Shut down listener and verify runEnclave returns and runs deferred backend.Close().
	_ = ln.Close()
	err = waitErrCh(t, done, 2*time.Second)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on listener shutdown, got: %v", err)
	}
	if !backend.closed.Load() {
		t.Fatal("expected backend.Close() defer to run on non-oneshot shutdown")
	}
}

func TestOneShotProcessExitStatus(t *testing.T) {
	fix := newPhase2Fixture(t)

	binPath := filepath.Join(t.TempDir(), "enclave-contributor-dev")
	buildCmd := exec.Command("go", "build", "-tags", "devmode", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build devmode binary: %v\n%s", err, out)
	}

	startProc := func(t *testing.T) (*exec.Cmd, string, <-chan error) {
		t.Helper()
		cmd := exec.Command(binPath,
			"-oneshot=true",
			"-listen=127.0.0.1:0",
			"-header-timeout=150ms",
			"-io-idle-timeout=150ms",
			"-read-timeout=2s",
			"-write-timeout=2s",
		)
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatalf("stderr pipe: %v", err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start enclave binary: %v", err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		})

		addrCh := make(chan string, 1)
		go func() {
			scanner := bufio.NewScanner(stderr)
			for scanner.Scan() {
				line := scanner.Text()
				if idx := strings.Index(line, "listening on "); idx >= 0 {
					rest := line[idx+len("listening on "):]
					if sp := strings.IndexByte(rest, ' '); sp > 0 {
						select {
						case addrCh <- rest[:sp]:
						default:
						}
					}
				}
			}
		}()

		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()

		select {
		case addr := <-addrCh:
			return cmd, addr, waitCh
		case err := <-waitCh:
			t.Fatalf("enclave binary exited before listening: %v", err)
			return nil, "", nil
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for enclave binary to start listening")
			return nil, "", nil
		}
	}

	t.Run("SuccessExitsZero", func(t *testing.T) {
		_, addr, waitCh := startProc(t)
		_, outBytes := dialAndRunContribution(t, addr, protocol.Phase2, fix.p2InitBytes, fix.r1csSHA)
		var next mpcsetup.Phase2
		if _, err := next.ReadFrom(bytes.NewReader(outBytes)); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if err := fix.p2Init.Verify(&next); err != nil {
			t.Fatalf("verify response: %v", err)
		}
		if err := waitErrCh(t, waitCh, 5*time.Second); err != nil {
			t.Fatalf("expected exit status 0 on success, got: %v", err)
		}
		assertSecondDialRejected(t, addr)
	})

	t.Run("HandlerFailureExitsNonZero", func(t *testing.T) {
		_, addr, waitCh := startProc(t)
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		badReq := makeValidRequest("bogus", 16, "")
		if err := protocol.WriteFrame(conn, protocol.RequestMagic, &badReq); err != nil {
			t.Fatalf("write bad req: %v", err)
		}
		var resp protocol.ResponseHeader
		if err := protocol.ReadFrame(conn, protocol.ResponseMagic, &resp); err != nil {
			t.Fatalf("read err resp: %v", err)
		}
		_ = conn.Close()

		err = waitErrCh(t, waitCh, 5*time.Second)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
			t.Fatalf("expected non-zero exit status on handler failure, got: %v", err)
		}
		assertSecondDialRejected(t, addr)
	})

	t.Run("StalledPeerExitsNonZero", func(t *testing.T) {
		_, addr, waitCh := startProc(t)
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		// Hold connection open without sending anything; process must exit promptly with non-zero status.
		err = waitErrCh(t, waitCh, 3*time.Second)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
			t.Fatalf("expected non-zero exit status on stalled peer, got: %v", err)
		}
		assertSecondDialRejected(t, addr)
	})

	t.Run("DisconnectExitsNonZero", func(t *testing.T) {
		_, addr, waitCh := startProc(t)
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = conn.Close()

		err = waitErrCh(t, waitCh, 5*time.Second)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
			t.Fatalf("expected non-zero exit status on peer disconnect, got: %v", err)
		}
		assertSecondDialRejected(t, addr)
	})
}

func (*lifecycleMockBackend) ChainPolicy() (*protocol.Ceremony, string, string) { return nil, "", "" }
