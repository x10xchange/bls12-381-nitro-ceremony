package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

type nitroFlags struct{ policy, pcr0, dir string }

func registerNitro(fs *flag.FlagSet) *nitroFlags {
	f := new(nitroFlags)
	fs.StringVar(&f.policy, "ceremony-policy", "", "Approved ceremony JSON used to build the EIF")
	fs.StringVar(&f.pcr0, "pcr0", "", "Independently approved non-debug PCR0")
	fs.StringVar(&f.dir, "attestations-dir", "", "Directory containing attestation_0001.cbor through the last completed step")
	return f
}

func (f nitroFlags) loadPolicy() (protocol.Ceremony, error) {
	if f.policy == "" || f.pcr0 == "" || f.dir == "" {
		return protocol.Ceremony{}, fmt.Errorf("expected --ceremony-policy, --pcr0 and --attestations-dir")
	}
	raw, err := os.ReadFile(f.policy)
	if err != nil {
		return protocol.Ceremony{}, err
	}
	return protocol.ParseCeremony(raw)
}

func (f nitroFlags) readDocs(count int) ([][]byte, error) {
	docs := make([][]byte, count)
	for i := range docs {
		name := filepath.Join(f.dir, fmt.Sprintf("attestation_%04d.cbor", i+1))
		doc, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		docs[i] = doc
	}
	return docs, nil
}

func (f nitroFlags) completed() (protocol.Ceremony, []protocol.Link, error) {
	c, err := f.loadPolicy()
	if err != nil {
		return c, nil, err
	}
	docs, err := f.readDocs(c.ContributionCount())
	if err != nil {
		return c, nil, err
	}
	links, err := c.VerifyHistory(docs, f.pcr0)
	return c, links, err
}

// Stage each evidence file on its destination filesystem before making it visible.
func publishMetadata(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-evidence-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}
