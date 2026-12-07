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

func (f nitroFlags) load(count int) (protocol.Ceremony, [][]byte, error) {
	var c protocol.Ceremony
	if f.policy == "" || f.pcr0 == "" || f.dir == "" || count < 0 || count > protocol.Contributions {
		return c, nil, fmt.Errorf("expected --ceremony-policy, --pcr0, --attestations-dir and a valid contribution count")
	}
	raw, err := os.ReadFile(f.policy)
	if err != nil {
		return c, nil, err
	}
	c, err = protocol.ParseCeremony(raw)
	if err != nil {
		return c, nil, err
	}
	docs := make([][]byte, count)
	for i := range docs {
		name := filepath.Join(f.dir, fmt.Sprintf("attestation_%04d.cbor", i+1))
		docs[i], err = os.ReadFile(name)
		if err != nil {
			return c, nil, err
		}
	}
	return c, docs, nil
}

func (f nitroFlags) completed() (protocol.Ceremony, []protocol.Link, error) {
	c, docs, err := f.load(protocol.Contributions)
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
