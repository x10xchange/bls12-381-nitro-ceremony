package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Real hardware fixture. These are fixed test vectors, never production pins.
const (
	rehearsalPCR  = "41f36e25e112671788992d6087f64737d4a9ca7b7bd99073c59cfaf5ab909cea2dd81b85c79518276a8e988ce4d42652"
	rehearsalLock = "c6b5e2b8136c581080ed4c30c3af0a4054b3eda7520cd9e73381084133647ea6"
	rehearsalTip  = "215b5df9a8a1b0432bc5b867baf804bc25fa1f48137c5db1fe39ca7f5287123f"
)

func TestPublicKZGAttestation(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("testdata/kzg-rehearsal")); err != nil {
		t.Fatal(err)
	}
	args := []string{"--transcript", dir, "--pcr0", rehearsalPCR, "--lock-sha256", rehearsalLock, "--claims-only"}
	var out bytes.Buffer
	if err := cmdVerifyKZGAttestation(args, &out); err != nil {
		t.Fatal(err)
	}
	var result struct {
		PCR      string `json:"pcr0"`
		PCR4     string `json:"pcr4"`
		Verified bool   `json:"nitro_attestation_verified"`
		Files    *bool  `json:"state_files_verified"`
		Claims   struct {
			Tip string `json:"output_sha256"`
		} `json:"signed_user_data"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Verified || result.Files == nil || *result.Files || result.PCR != rehearsalPCR || result.Claims.Tip != rehearsalTip ||
		result.PCR4 != "a0d904712c5df325213d877c6c869bc1edcf68bd8fa5d77435755e9269a77069b7881b24837bc004d413086b03858ce7" {
		t.Fatal(out.String())
	}
	reject := func(input []string, want string) {
		t.Helper()
		out.Reset()
		err := cmdVerifyKZGAttestation(input, &out)
		if err == nil || !strings.Contains(err.Error(), want) || out.Len() != 0 {
			t.Fatalf("expected %q and no success output, got %v %s", want, err, out.String())
		}
	}
	reject(args[:len(args)-1], "states") // no downgrade when the LFS files are missing
	for _, pcr := range []string{"", strings.Repeat("0", 96), strings.Repeat("1", 96), rehearsalPCR[2:]} {
		other := append([]string(nil), args...)
		other[3] = pcr
		reject(other, "")
	}
	reject(args[:4], "--lock-sha256")
	reject([]string{"--transcript", dir, "--lock-sha256", rehearsalLock, "--claims-only"}, "--pcr0")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, path), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := os.Mkdir(filepath.Join(dir, "states"), 0700); err != nil {
		t.Fatal(err)
	}
	write("states/kzg_0000.bin", []byte("unresolved pointer"))
	reject(args[:len(args)-1], "SHA-256 mismatch")
	lock := read("lock.json")
	substituted := bytes.Replace(lock, []byte(rehearsalTip), bytes.Repeat([]byte("d"), 64), 1)
	write("lock.json", substituted)
	reject(args, "invalid lock")
	other := append([]string(nil), args...)
	other[5] = fmt.Sprintf("%x", sha256.Sum256(substituted))
	reject(other, "differs from the authenticated transcript")
	write("lock.json", lock)
	policy := read("ceremony-policy.json")
	write("ceremony-policy.json", bytes.Replace(policy, []byte("i-08da6b71679b02b9a"), []byte("i-01111111111111111"), 1))
	reject(args, "PCR4")
	write("ceremony-policy.json", policy)
	raw := read("docs/attestation_0001.cbor")
	write("docs/attestation_0002.cbor", raw)
	reject(args, "unexpected file")
	if err := os.Remove(filepath.Join(dir, "docs/attestation_0002.cbor")); err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	write("docs/attestation_0001.cbor", raw)
	reject(args, "signature")
}
