package main

import (
	"bytes"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/kzgchain"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

func TestKZGRequiresMeasuredPolicy(t *testing.T) {
	good := protocol.RequestHeader{Phase: protocol.PhaseKZG, PayloadBytes: kzgchain.Size(kzgchain.Powers), NonceHex: strings.Repeat("a", 64)}
	if err := validateRequest(&good); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*protocol.RequestHeader){
		func(r *protocol.RequestHeader) { r.PayloadBytes++ },
		func(r *protocol.RequestHeader) { r.PayloadBytes-- },
		func(r *protocol.RequestHeader) { r.R1CSSHA256 = strings.Repeat("a", 64) },
		func(r *protocol.RequestHeader) { r.History = make([][]byte, 1) },
		func(r *protocol.RequestHeader) { r.NonceHex = "" },
	} {
		request := good
		mutate(&request)
		if validateRequest(&request) == nil {
			t.Fatal("invalid KZG request accepted")
		}
	}
	backend := new(mockNSMBackend)
	s := ceremonyServer{backend: backend}
	client, server := net.Pipe()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.handleConn(server) }()
	if err := protocol.WriteFrame(client, protocol.RequestMagic, &good); err != nil {
		t.Fatal(err)
	}
	var response protocol.ResponseHeader
	if err := protocol.ReadFrame(client, protocol.ResponseMagic, &response); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || response.Status != "error" || backend.hwUsed {
		t.Fatal("missing measured policy did not stop contribution before upload", err)
	}
}

func TestKZGRequiresFreshHardwareEntropyAfterSeed(t *testing.T) {
	srs, err := kzg.NewSRS(16, big.NewInt(17))
	if err != nil {
		t.Fatal(err)
	}
	s, err := kzgchain.Genesis(srs.Pk.G1, srs.Vk.G2[:])
	if err != nil {
		t.Fatal(err)
	}
	err = runWithEnclaveEntropy(bytes.NewReader(make([]byte, 64)), nil, s.Contribute)
	if err == nil || !strings.Contains(err.Error(), "read hardware entropy") {
		t.Fatalf("wanted refill error, got %v", err)
	}
}

// Record the first observable NSM timestamp, even if attestation fails.
type responseClockBackend struct {
	mockNSMBackend
	hw  io.Reader
	at  time.Time
	err error
}

func (b *responseClockBackend) HardwareEntropy() io.Reader { return b.hw }

func (b *responseClockBackend) Attest(data, nonce []byte) ([]byte, error) {
	b.at = time.Now()
	if b.err != nil {
		return nil, b.err
	}
	return b.mockNSMBackend.Attest(data, nonce)
}

type timedOutput struct {
	delay time.Duration
	err   error
}

func (o timedOutput) WriteTo(w io.Writer) (int64, error) {
	time.Sleep(o.delay)
	if o.err != nil {
		return 0, o.err
	}
	return io.Copy(w, strings.NewReader("updated state"))
}

func TestKZGResponseFloor(t *testing.T) {
	const floor = 10 * time.Minute
	failure := errors.New("test failure")
	for _, tc := range []struct {
		name          string
		phase         string
		compute, hash time.Duration
		fault         string
		want          time.Duration
		attest        bool
	}{
		{"fast", protocol.PhaseKZG, time.Second, 0, "", floor, true},
		{"slow", protocol.PhaseKZG, 8 * time.Minute, time.Minute, "", floor, true},
		{"overrun", protocol.PhaseKZG, 9 * time.Minute, 2 * time.Minute, "", 11 * time.Minute, true},
		{"entropy failure", protocol.PhaseKZG, 0, 0, "seed", floor, false},
		{"update failure", protocol.PhaseKZG, time.Minute, 0, "update", floor, false},
		{"hash failure", protocol.PhaseKZG, time.Minute, time.Second, "hash", floor, false},
		{"attestation failure", protocol.PhaseKZG, time.Second, 0, "attest", floor, true},
		{"Groth16 unchanged", protocol.Phase2, time.Second, time.Second, "", 2 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := &responseClockBackend{hw: bytes.NewReader(make([]byte, 64))}
				if tc.fault == "seed" {
					backend.hw = bytes.NewReader(nil)
				}
				if tc.fault == "attest" {
					backend.err = failure
				}
				s := ceremonyServer{backend: backend}
				state := timedOutput{delay: tc.hash}
				if tc.fault == "hash" {
					state.err = failure
				}
				extra := bytes.Repeat([]byte{1}, 32)
				var logs bytes.Buffer
				old := log.Writer()
				log.SetOutput(&logs)
				defer log.SetOutput(old)
				start := time.Now()
				claims := protocol.AttestationUserData{Phase: tc.phase}
				resp, err := s.prepareResponse(claims, make([]byte, 32), extra, func() error {
					time.Sleep(tc.compute)
					if tc.fault == "update" {
						return failure
					}
					return nil
				}, state)
				if got := time.Since(start); got != tc.want {
					t.Fatalf("response ready after %v, want %v", got, tc.want)
				}
				if tc.attest {
					if got := backend.at.Sub(start); got != tc.want {
						t.Fatalf("attestation requested after %v, want %v", got, tc.want)
					}
				} else if !backend.at.IsZero() {
					t.Fatal("attested failed computation")
				}
				if (err == nil) != (tc.fault == "") {
					t.Fatalf("unexpected result: %v", err)
				}
				if err == nil && (resp.Status != "ok" || resp.OutputBytes != 13 || resp.AttestationCBORB64 == "") {
					t.Fatal("incomplete response")
				}
				if err != nil && resp.Status != "" {
					t.Fatal("response on failure")
				}
				if logs.Len() != 0 {
					t.Fatalf("intermediate logs: %s", logs.String())
				}
				if !bytes.Equal(extra, make([]byte, 32)) {
					t.Fatal("caller entropy retained")
				}
			})
		})
	}
}
