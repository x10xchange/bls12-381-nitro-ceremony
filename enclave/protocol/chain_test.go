package protocol

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEightHardwareAttestations(t *testing.T) {

	dir := filepath.Join("..", "testdata", "nitro-eight")
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	pcr := strings.TrimSpace(string(read("pcr0.txt")))
	policy, err := ParseCeremony(read("policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var docs [][]byte
	for i := 1; i <= Contributions; i++ {
		docs = append(docs, read(fmt.Sprintf("attestation_%04d.cbor", i)))
	}
	links, err := policy.VerifyHistory(docs, pcr)
	if err != nil {
		t.Fatal(err)
	}
	tip := policy.Genesis
	for i, link := range links {
		next, err := policy.Next(docs[:i], pcr, tip)
		if err != nil || next.Step != link.Step || next.Previous != link.Previous {
			t.Fatalf("step %d disagrees with signed transcript: %v", i+1, err)
		}
		tip = link.OutputSHA256
	}
	if _, err := policy.Next(docs, pcr, tip); err == nil {
		t.Fatal("accepted a ninth contribution")
	}
	if _, err := policy.Next(docs[:1], pcr, policy.Genesis); err == nil {
		t.Fatal("accepted substituted input")
	}
	damaged := bytes.Clone(docs[0])
	damaged[len(damaged)-1] ^= 1
	for name, history := range map[string][][]byte{"bad signature": {damaged}, "repeated": {docs[0], docs[0]}, "skipped": {docs[1]}, "reordered": {docs[1], docs[0]}} {
		t.Run(name, func(t *testing.T) {
			if _, err := policy.VerifyHistory(history, pcr); err == nil {
				t.Fatal("accepted invalid history")
			}
		})
	}
	for _, wrong := range []string{strings.Repeat("0", 96), strings.Repeat("a", 96), ""} {
		if _, err := policy.VerifyHistory(docs[:1], wrong); err == nil {
			t.Fatal("accepted wrong PCR0")
		}
	}
	other := policy
	other.ID = strings.Repeat("a", 64)
	if _, err := other.VerifyHistory(docs[:1], pcr); err == nil {
		t.Fatal("accepted foreign ceremony")
	}
}
