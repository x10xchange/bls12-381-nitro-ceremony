//go:build !devmode

package main

import (
	"bytes"
	"crypto/sha512"
	"fmt"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
	"io"
	"net"

	"github.com/hf/nsm"
	"github.com/hf/nsm/request"
	"github.com/hf/nsm/response"
	"github.com/mdlayher/vsock"
)

type enclaveBackend interface {
	ChainPolicy() (*protocol.Ceremony, string, string)
	Listen(listenAddr string, vsockPort uint32) (net.Listener, error)
	HardwareEntropy() io.Reader
	IsHardwareNSM() bool
	Attest(userData, nonce []byte) ([]byte, error)
	Close() error
}

type nitroBackend struct {
	policy     protocol.Ceremony
	pcr0, pcr4 string
	sess       *nsm.Session
}

func openBackend() (enclaveBackend, error) {
	sess, err := nsm.OpenDefaultSession()
	if err != nil {
		return nil, fmt.Errorf("open /dev/nsm session (must run inside AWS Nitro Enclave): %w", err)
	}
	// Smoke-test hardware RNG immediately at startup so misconfigured enclaves fail fast.
	var probe [32]byte
	if _, err := io.ReadFull(sess, probe[:]); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("probe /dev/nsm GetRandom: %w", err)
	}
	zeroBytes(probe[:])
	policy, err := protocol.ParseCeremony(protocol.EmbeddedPolicy)
	if err != nil {
		sess.Close()
		return nil, err
	}
	pcr0, err := lockedPCR(sess, 0)
	if err != nil {
		sess.Close()
		return nil, err
	}
	pcr4, err := lockedPCR(sess, 4)
	if err != nil {
		sess.Close()
		return nil, err
	}
	return &nitroBackend{sess: sess, policy: policy, pcr0: pcr0, pcr4: pcr4}, nil
}

func lockedPCR(sess *nsm.Session, index uint16) (string, error) {
	res, err := sess.Send(&request.DescribePCR{Index: index})
	if err != nil {
		return "", err
	}
	if res.DescribePCR == nil || !res.DescribePCR.Lock || len(res.DescribePCR.Data) != sha512.Size384 || bytes.Equal(res.DescribePCR.Data, make([]byte, sha512.Size384)) {
		return "", fmt.Errorf("NSM PCR%d missing, unlocked or invalid", index)
	}
	return fmt.Sprintf("%x", res.DescribePCR.Data), nil
}

func (b *nitroBackend) Listen(_ string, vsockPort uint32) (net.Listener, error) {
	return vsock.Listen(vsockPort, nil)
}

func (b *nitroBackend) HardwareEntropy() io.Reader {
	return b.sess
}

func (b *nitroBackend) IsHardwareNSM() bool {
	return true
}

func (b *nitroBackend) Attest(userData, nonce []byte) ([]byte, error) {
	if len(userData) > 1024 {
		return nil, fmt.Errorf("attestation user_data exceeds AWS Nitro 1024-byte limit: %d", len(userData))
	}
	if len(nonce) > 512 {
		return nil, fmt.Errorf("attestation nonce exceeds AWS Nitro 512-byte limit: %d", len(nonce))
	}
	res, err := b.sess.Send(&request.Attestation{
		UserData: userData,
		Nonce:    nonce,
	})
	if err != nil {
		return nil, fmt.Errorf("send NSM Attestation request: %w", err)
	}
	if res.Error != "" && res.Error != response.ECSuccess {
		return nil, fmt.Errorf("NSM Attestation returned error code: %s", res.Error)
	}
	if res.Attestation == nil || len(res.Attestation.Document) == 0 {
		return nil, fmt.Errorf("NSM Attestation returned empty document")
	}
	return res.Attestation.Document, nil
}

func (b *nitroBackend) Close() error {
	if b.sess != nil {
		return b.sess.Close()
	}
	return nil
}

func (b *nitroBackend) ChainPolicy() (*protocol.Ceremony, string, string) {
	return &b.policy, b.pcr0, b.pcr4
}
