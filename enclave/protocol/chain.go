package protocol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/hf/nitrite"
)

const Groth16Contributions = 8

// Exact gnark-crypto encoding of the authenticated Filecoin prefix.
const KZGGenesis = "e55238946be5f96453430210e724567437f7d4b7075fe538e0d5cedcf6f4ee18"
const KZGVersion = "x10-bls12381-kzg-nitro-v2"
const ChainVersion = "x10-bls12381-nitro-chain-v3"

// EmbeddedPolicy is filled in the isolated EIF build context. A bare production
// binary fails closed until a specific run and its genesis have been approved.
//
//go:embed ceremony.json
var EmbeddedPolicy []byte

// KZG uses a single host. Groth16 hosts are ordered by contribution pair. AZ IDs come from the independently
// checked EC2 placement roster. Nitro signs the parent instance measurement.
type Host struct {
	InstanceID string `json:"instance_id"`
	ZoneID     string `json:"zone_id"`
}

var instanceID = regexp.MustCompile(`^i-[0-9a-f]{17}$`)
var zoneID = regexp.MustCompile(`^[a-z0-9]+-az[1-9][0-9]*$`)

func (h Host) pcr4() string {
	// AWS PCR4 is SHA-384 over 48 zero bytes followed by the instance ID.
	padded := append(make([]byte, sha512.Size384), h.InstanceID...)
	return fmt.Sprintf("%x", sha512.Sum384(padded))
}

type Ceremony struct {
	Hosts   []Host `json:"hosts"`
	ID      string `json:"ceremony_id"`
	Genesis string `json:"genesis_sha256"`
	Circuit string `json:"r1cs_sha256,omitempty"`
	Scheme  string `json:"scheme,omitempty"`
}

// The historical Groth16 policy has no scheme field. A KZG policy
// binds universal parameters instead of a circuit.
func (c Ceremony) Phase() string {
	if c.Scheme == KZGVersion {
		return PhaseKZG
	}
	return Phase2
}

// ContributionCount is fixed by the measured protocol, never a caller option.
func (c Ceremony) ContributionCount() int {
	if c.Phase() == PhaseKZG {
		return 1
	}
	return Groth16Contributions
}

func (c Ceremony) hostCount() int {
	if c.Phase() == PhaseKZG {
		return 1
	}
	return 4
}

func (c Ceremony) version() string {
	if c.Phase() == PhaseKZG {
		return KZGVersion
	}
	return ChainVersion
}

func validHash(s string, n int) bool {
	if len(s) != 2*n || s != strings.ToLower(s) {
		return false
	}
	v, err := hex.DecodeString(s)
	return err == nil && !bytes.Equal(v, make([]byte, n))
}

func ParseCeremony(raw []byte) (Ceremony, error) {
	var c Ceremony
	err := json.Unmarshal(raw, &c)
	validScheme := (c.Scheme == "" && validHash(c.Circuit, 32)) || (c.Scheme == KZGVersion && c.Circuit == "" && c.Genesis == KZGGenesis)
	if err != nil || !validHash(c.ID, 32) || !validHash(c.Genesis, 32) || !validScheme {
		return c, fmt.Errorf("ceremony policy requires ceremony_id, genesis_sha256 and either a Groth16 r1cs_sha256 or the KZG scheme")
	}
	if len(c.Hosts) != c.hostCount() {
		return c, fmt.Errorf("expected %d parent host(s) for %s", c.hostCount(), c.Phase())
	}
	instances, zones := map[string]bool{}, map[string]bool{}
	for _, h := range c.Hosts {
		if !instanceID.MatchString(h.InstanceID) || instances[h.InstanceID] || !zoneID.MatchString(h.ZoneID) {
			return c, fmt.Errorf("invalid or duplicate ceremony host in placement roster")
		}
		instances[h.InstanceID] = true
		zones[h.ZoneID] = true
	}
	if c.Phase() == Phase2 && len(zones) < 3 {
		return c, fmt.Errorf("ceremony requires at least three distinct Availability Zone IDs")
	}
	return c, nil
}

func (c Ceremony) checkHost(step int, pcr4 string) error {
	if len(c.Hosts) != c.hostCount() || step < 1 || step > c.ContributionCount() || c.Hosts[(step-1)/2].pcr4() != pcr4 {
		return fmt.Errorf("parent PCR4 does not match the host assigned to step %d", step)
	}
	return nil
}

type Link struct {
	AttestationUserData
	ParentPCR4   string
	ModuleID     string
	Nonce        []byte
	DocumentHash string
	SignedAt     time.Time
}

// VerifyHistory authenticates every receipt from genesis. The signing time is
// part of the verified COSE payload, allowing contributions days apart.
func (c Ceremony) VerifyHistory(docs [][]byte, pcr string) ([]Link, error) {
	if !validHash(pcr, 48) || len(docs) > c.ContributionCount() {
		return nil, fmt.Errorf("invalid PCR0 or too many contributions")
	}
	links := make([]Link, 0, len(docs))
	seen, nonces := map[string]bool{}, map[string]bool{}
	input, parent := c.Genesis, ""
	for i, raw := range docs {
		l, err := verifyLink(raw, pcr)
		if err != nil {
			return nil, fmt.Errorf("attestation %d: %w", i+1, err)
		}
		if err := c.checkHost(i+1, l.ParentPCR4); err != nil {
			return nil, err
		}
		if l.Protocol != c.version() || l.Phase != c.Phase() || !l.NSMHardwareRNG || l.CeremonyID != c.ID || l.R1CSSHA256 != c.Circuit || l.Step != i+1 || l.InputSHA256 != input || l.Previous != parent || !validHash(l.OutputSHA256, 32) || l.ModuleID == "" || seen[l.ModuleID] || nonces[string(l.Nonce)] {
			return nil, fmt.Errorf("invalid ceremony link or repeated enclave at step %d", i+1)
		}
		seen[l.ModuleID], nonces[string(l.Nonce)] = true, true
		input, parent = l.OutputSHA256, l.DocumentHash
		links = append(links, l)
	}
	return links, nil
}

func verifyLink(raw []byte, expectedPCR string) (Link, error) {
	var l Link
	if len(raw) == 0 || len(raw) > 16384 {
		return l, fmt.Errorf("invalid Nitro document size")
	}
	var envelope struct {
		_           struct{} `cbor:",toarray"`
		Protected   []byte
		Unprotected cbor.RawMessage
		Payload     []byte
		Signature   []byte
	}
	if err := cbor.Unmarshal(raw, &envelope); err != nil {
		return l, err
	}
	var clock struct {
		Timestamp int64 `cbor:"timestamp"`
	}
	if err := cbor.Unmarshal(envelope.Payload, &clock); err != nil {
		return l, err
	}
	result, err := nitrite.Verify(raw, nitrite.VerifyOptions{CurrentTime: time.UnixMilli(clock.Timestamp)})
	if err != nil {
		return l, err
	}
	cert := result.Certificates[0]
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() || cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !result.SignatureOK {
		return l, fmt.Errorf("invalid Nitro attestation signing certificate")
	}
	d := result.Document
	if hex.EncodeToString(d.PCRs[0]) != expectedPCR || len(d.Nonce) != 32 {
		return l, fmt.Errorf("PCR0 or contribution nonce mismatch")
	}
	if err = json.Unmarshal(d.UserData, &l.AttestationUserData); err != nil {
		return l, err
	}
	l.ParentPCR4 = hex.EncodeToString(d.PCRs[4])
	l.ModuleID = d.ModuleID
	l.SignedAt = time.UnixMilli(clock.Timestamp)
	l.Nonce = d.Nonce
	l.DocumentHash = fmt.Sprintf("%x", sha256.Sum256(raw))
	return l, nil
}

func (c Ceremony) Next(docs [][]byte, pcr, parentPCR, input string) (AttestationUserData, error) {
	var ud AttestationUserData
	if len(docs) >= c.ContributionCount() {
		return ud, fmt.Errorf("%s ceremony already has %d contribution(s)", c.Phase(), c.ContributionCount())
	}
	if err := c.checkHost(len(docs)+1, parentPCR); err != nil {
		return ud, err
	}
	history, err := c.VerifyHistory(docs, pcr)
	if err != nil {
		return ud, err
	}
	expected := c.Genesis
	if len(history) > 0 {
		prev := history[len(history)-1]
		expected, ud.Previous = prev.OutputSHA256, prev.DocumentHash
	}
	if input != expected {
		return ud, fmt.Errorf("input digest differs from approved predecessor")
	}
	ud.Step = len(history) + 1
	ud.Protocol, ud.Phase, ud.CeremonyID, ud.R1CSSHA256 = c.version(), c.Phase(), c.ID, c.Circuit
	return ud, nil
}
