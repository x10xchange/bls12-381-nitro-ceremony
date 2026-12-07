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

	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

const streamBufSize = 4 << 20 // 4 MiB buffered vsock streaming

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
	backend enclaveBackend
	mu      sync.Mutex // serialize contributions; never overlap crypto/rand.Reader swaps
}

func (s *ceremonyServer) handleConn(conn net.Conn) error {
	defer conn.Close()

	s.mu.Lock()
	defer s.mu.Unlock()

	br := bufio.NewReaderSize(conn, streamBufSize)
	bw := bufio.NewWriterSize(conn, streamBufSize)

	var req protocol.RequestHeader
	if err := protocol.ReadFrame(br, protocol.RequestMagic, &req); err != nil {
		_ = writeErrorResponse(bw, fmt.Errorf("invalid request header: %w", err))
		return err
	}

	if err := validateRequest(&req); err != nil {
		_ = writeErrorResponse(bw, err)
		return err
	}

	nonceBytes, err := hex.DecodeString(req.NonceHex)
	if err != nil {
		err = fmt.Errorf("invalid nonce_hex: %w", err)
		_ = writeErrorResponse(bw, err)
		return err
	}
	var extraEntropy []byte
	var extraEntropySHA string
	if req.ExtraEntropyHex != "" {
		extraEntropy, err = hex.DecodeString(req.ExtraEntropyHex)
		if err != nil {
			err = fmt.Errorf("invalid extra_entropy_hex: %w", err)
			_ = writeErrorResponse(bw, err)
			return err
		}
		sum := sha256.Sum256(extraEntropy)
		extraEntropySHA = hex.EncodeToString(sum[:])
	}

	inputHasher := sha256.New()
	limited := io.LimitReader(br, req.PayloadBytes)
	countingIn := &countingHashWriter{hasher: inputHasher}
	tee := io.TeeReader(limited, countingIn)

	var contribWriter io.WriterTo

	switch req.Phase {
	case protocol.Phase1:
		var p1 mpcsetup.Phase1
		if _, err := p1.ReadFrom(tee); err != nil {
			err = fmt.Errorf("decode phase1: %w", err)
			_ = writeErrorResponse(bw, err)
			return err
		}
		if countingIn.n != req.PayloadBytes {
			err = fmt.Errorf("phase1 payload byte mismatch: decoded %d, header declared %d", countingIn.n, req.PayloadBytes)
			_ = writeErrorResponse(bw, err)
			return err
		}
		if err := runWithEnclaveEntropy(s.backend.HardwareEntropy(), extraEntropy, func() {
			p1.Contribute()
		}); err != nil {
			_ = writeErrorResponse(bw, err)
			return err
		}
		contribWriter = &p1

	case protocol.Phase2:
		var p2 mpcsetup.Phase2
		if _, err := p2.ReadFrom(tee); err != nil {
			err = fmt.Errorf("decode phase2: %w", err)
			_ = writeErrorResponse(bw, err)
			return err
		}
		if countingIn.n != req.PayloadBytes {
			err = fmt.Errorf("phase2 payload byte mismatch: decoded %d, header declared %d", countingIn.n, req.PayloadBytes)
			_ = writeErrorResponse(bw, err)
			return err
		}
		if err := runWithEnclaveEntropy(s.backend.HardwareEntropy(), extraEntropy, func() {
			p2.Contribute()
		}); err != nil {
			_ = writeErrorResponse(bw, err)
			return err
		}
		contribWriter = &p2

	default:
		err := fmt.Errorf("unsupported phase %q", req.Phase)
		_ = writeErrorResponse(bw, err)
		return err
	}

	// Wipe caller-supplied extra entropy immediately after Contribute returns.
	zeroBytes(extraEntropy)

	inputSHA := hex.EncodeToString(inputHasher.Sum(nil))

	// Compute exact deterministic output SHA-256 and byte length in O(1) extra RAM
	// before requesting the AWS Nitro hardware attestation.
	outputHasher := sha256.New()
	countingOut := &countingHashWriter{hasher: outputHasher}
	if _, err := contribWriter.WriteTo(countingOut); err != nil {
		err = fmt.Errorf("hash updated %s: %w", req.Phase, err)
		_ = writeErrorResponse(bw, err)
		return err
	}
	outputSHA := hex.EncodeToString(outputHasher.Sum(nil))

	userData := protocol.AttestationUserData{
		Protocol:           protocol.ProtocolVersion,
		Phase:              req.Phase,
		InputSHA256:        inputSHA,
		OutputSHA256:       outputSHA,
		R1CSSHA256:         req.R1CSSHA256,
		ExtraEntropySHA256: extraEntropySHA,
		NSMHardwareRNG:     s.backend.IsHardwareNSM(),
	}
	userDataBytes, err := json.Marshal(userData)
	if err != nil {
		err = fmt.Errorf("marshal attestation user_data: %w", err)
		_ = writeErrorResponse(bw, err)
		return err
	}

	attestDoc, err := s.backend.Attest(userDataBytes, nonceBytes)
	if err != nil {
		err = fmt.Errorf("generate attestation document: %w", err)
		_ = writeErrorResponse(bw, err)
		return err
	}

	resp := protocol.ResponseHeader{
		Status:             "ok",
		InputSHA256:        inputSHA,
		OutputSHA256:       outputSHA,
		OutputBytes:        countingOut.n,
		AttestationCBORB64: base64.StdEncoding.EncodeToString(attestDoc),
		UserDataB64:        base64.StdEncoding.EncodeToString(userDataBytes),
	}
	if err := protocol.WriteFrame(bw, protocol.ResponseMagic, &resp); err != nil {
		return fmt.Errorf("write response header: %w", err)
	}

	written, err := contribWriter.WriteTo(bw)
	if err != nil {
		return fmt.Errorf("stream updated %s: %w", req.Phase, err)
	}
	if written != countingOut.n {
		return fmt.Errorf("non-deterministic output length: hashed %d, streamed %d", countingOut.n, written)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("flush response stream: %w", err)
	}

	log.Printf("completed %s contribution: input=%s output=%s bytes=%d nsm=%v",
		req.Phase, inputSHA[:16], outputSHA[:16], written, s.backend.IsHardwareNSM())
	return nil
}

func runWithEnclaveEntropy(hw io.Reader, extraEntropy []byte, fn func()) error {
	cleanup, err := installEntropyReader(hw, extraEntropy)
	if err != nil {
		return fmt.Errorf("initialize enclave entropy mixer: %w", err)
	}
	defer func() {
		cleanup()
		runtime.GC()
	}()
	fn()
	return nil
}

func validateRequest(req *protocol.RequestHeader) error {
	if req.Phase != protocol.Phase1 && req.Phase != protocol.Phase2 {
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
