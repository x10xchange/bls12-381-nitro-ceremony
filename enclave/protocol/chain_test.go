package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEightHardwareAttestations(t *testing.T) {

	dir := filepath.Join("..", "testdata", "nitro-four-hosts")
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
		next, err := policy.Next(docs[:i], pcr, policy.Hosts[i/2].pcr4(), tip)
		if err != nil || next.Step != link.Step || next.Previous != link.Previous {
			t.Fatalf("step %d disagrees with signed transcript: %v", i+1, err)
		}
		tip = link.OutputSHA256
	}
	if _, err := policy.Next(docs, pcr, policy.Hosts[3].pcr4(), tip); err == nil {
		t.Fatal("accepted a ninth contribution")
	}
	if _, err := policy.Next(docs[:1], pcr, policy.Hosts[0].pcr4(), policy.Genesis); err == nil {
		t.Fatal("accepted substituted input")
	}
	if _, err := policy.Next(docs[:2], pcr, policy.Hosts[0].pcr4(), links[1].OutputSHA256); err == nil {
		t.Fatal("accepted a valid handoff on the preceding parent")
	}
	reordered := policy
	reordered.Hosts = append([]Host(nil), policy.Hosts...)
	reordered.Hosts[0], reordered.Hosts[3] = reordered.Hosts[3], reordered.Hosts[0]
	if _, err := reordered.VerifyHistory(docs, pcr); err == nil {
		t.Fatal("accepted incorrectly assigned parent from same AZ")
	}
	for _, tt := range []struct {
		name   string
		change func(*Ceremony)
	}{
		{"three parents", func(c *Ceremony) { c.Hosts = c.Hosts[:3] }},
		{"duplicate parent", func(c *Ceremony) { c.Hosts[1].InstanceID = c.Hosts[0].InstanceID }},
		{"two zones", func(c *Ceremony) { c.Hosts[2].ZoneID = c.Hosts[1].ZoneID }},
		{"zone name", func(c *Ceremony) { c.Hosts[0].ZoneID = "us-east-1a" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := policy
			c.Hosts = append([]Host(nil), c.Hosts...)
			tt.change(&c)
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ParseCeremony(raw); err == nil {
				t.Fatal("invalid placement accepted")
			}
		})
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
