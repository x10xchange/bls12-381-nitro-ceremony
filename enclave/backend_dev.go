//go:build devmode

package main

import (
	"crypto/rand"
	"fmt"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
	"io"
	"net"
)

type enclaveBackend interface {
	ChainPolicy() (*protocol.Ceremony, string, string)
	Listen(listenAddr string, vsockPort uint32) (net.Listener, error)
	HardwareEntropy() io.Reader
	IsHardwareNSM() bool
	Attest(userData, nonce []byte) ([]byte, error)
	Close() error
}

// devBackend is ONLY compiled when `-tags devmode` is explicitly passed for
// local integration tests without Nitro hardware. Production EIF builds never
// include this file.
type devBackend struct{}

func openBackend() (enclaveBackend, error) {
	return &devBackend{}, nil
}

func (b *devBackend) Listen(listenAddr string, vsockPort uint32) (net.Listener, error) {
	if listenAddr == "" {
		listenAddr = fmt.Sprintf("127.0.0.1:%d", vsockPort)
	}
	return net.Listen("tcp", listenAddr)
}

func (b *devBackend) HardwareEntropy() io.Reader {
	return rand.Reader
}

func (b *devBackend) IsHardwareNSM() bool {
	return false
}

func (b *devBackend) Attest(userData, nonce []byte) ([]byte, error) {
	// Return nil document in devmode; callers must reject missing attestations in production.
	return nil, nil
}

func (b *devBackend) Close() error {
	return nil
}

func (*devBackend) ChainPolicy() (*protocol.Ceremony, string, string) { return nil, "", "" }
