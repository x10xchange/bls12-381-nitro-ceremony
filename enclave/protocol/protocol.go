package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const (
	// ProtocolVersion is embedded in every AWS Nitro attestation user_data payload.
	ProtocolVersion = "x10-bls12381-ceremony-v1"

	// DefaultVsockPort is the AF_VSOCK port the Nitro Enclave listens on.
	DefaultVsockPort uint32 = 5000

	// MaxHeaderBytes caps JSON control headers to prevent unbounded allocations.
	MaxHeaderBytes = 1 << 20 // 1 MiB

	// Phase1 and Phase2 identify the Groth16 MPC ceremony stage.
	Phase1   = "phase1"
	Phase2   = "phase2"
	PhaseKZG = "kzg"
)

var (
	RequestMagic  = [8]byte{'B', 'L', 'S', 'C', 'E', 'R', '0', '1'}
	ResponseMagic = [8]byte{'B', 'L', 'S', 'R', 'E', 'S', '0', '1'}
)

// RequestHeader precedes the raw Groth16 or KZG state sent to the enclave.
type RequestHeader struct {
	History         [][]byte `json:"prior_attestations,omitempty"`
	Phase           string   `json:"phase"`
	PayloadBytes    int64    `json:"payload_bytes"`
	R1CSSHA256      string   `json:"r1cs_sha256,omitempty"`
	NonceHex        string   `json:"nonce_hex"`
	ExtraEntropyHex string   `json:"extra_entropy_hex,omitempty"`
}

// AttestationUserData is serialized as canonical JSON and passed as `user_data`
// to AWS Nitro Security Module (/dev/nsm) so the hardware-signed COSE_Sign1
// attestation document cryptographically binds input -> output hashes.
type AttestationUserData struct {
	Step               int    `json:"step,omitempty"`
	CeremonyID         string `json:"ceremony_id,omitempty"`
	Previous           string `json:"previous_attestation_sha256,omitempty"`
	Protocol           string `json:"protocol"`
	Phase              string `json:"phase"`
	InputSHA256        string `json:"input_sha256"`
	OutputSHA256       string `json:"output_sha256"`
	R1CSSHA256         string `json:"r1cs_sha256,omitempty"`
	ExtraEntropySHA256 string `json:"extra_entropy_sha256,omitempty"`
	NSMHardwareRNG     bool   `json:"nsm_hardware_rng"`
}

// ResponseHeader precedes the updated Groth16 or KZG state returned by the enclave.
type ResponseHeader struct {
	Status             string `json:"status"`
	Error              string `json:"error,omitempty"`
	InputSHA256        string `json:"input_sha256,omitempty"`
	OutputSHA256       string `json:"output_sha256,omitempty"`
	OutputBytes        int64  `json:"output_bytes,omitempty"`
	AttestationCBORB64 string `json:"attestation_cbor_b64,omitempty"`
	UserDataB64        string `json:"user_data_b64,omitempty"`
}

// WriteFrame writes magic(8) || len(4, big-endian) || json(v).
func WriteFrame(w io.Writer, magic [8]byte, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal frame: %w", err)
	}
	if len(payload) > MaxHeaderBytes {
		return fmt.Errorf("frame too large: %d > %d", len(payload), MaxHeaderBytes)
	}
	var prefix [12]byte
	copy(prefix[:8], magic[:])
	binary.BigEndian.PutUint32(prefix[8:12], uint32(len(payload)))
	if _, err := w.Write(prefix[:]); err != nil {
		return fmt.Errorf("write frame prefix: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("write frame payload: %w", err)
	}
	return nil
}

// ReadFrame reads magic(8) || len(4, big-endian) || json(v).
func ReadFrame(r io.Reader, expectedMagic [8]byte, dst any) error {
	var prefix [12]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return fmt.Errorf("read frame prefix: %w", err)
	}
	if string(prefix[:8]) != string(expectedMagic[:]) {
		return fmt.Errorf("invalid frame magic %q, expected %q", string(prefix[:8]), string(expectedMagic[:]))
	}
	length := binary.BigEndian.Uint32(prefix[8:12])
	if length == 0 || length > MaxHeaderBytes {
		return fmt.Errorf("invalid frame length: %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return fmt.Errorf("read frame payload: %w", err)
	}
	if err := json.Unmarshal(buf, dst); err != nil {
		return fmt.Errorf("unmarshal frame: %w", err)
	}
	return nil
}
