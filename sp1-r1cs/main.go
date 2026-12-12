// Compiles the frozen SP1 BLS12-381 wrap circuit into a deterministic gnark
// R1CS for Groth16 or a sparse constraint system for PLONK.
//
// On Linux, build and link the pinned SP1 Rust shared library as documented in
// the ceremony runbook before running this exporter.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	sp1 "github.com/succinctlabs/sp1-recursion-gnark/sp1/circuit"
)

func main() {
	witnessDir := flag.String("witness-dir", "", "Directory containing witness.json and constraints.json from SP1 wrap")
	outPath := flag.String("out", "", "Output circuit path (defaults to r1cs.bin or plonk.scs)")
	plonk := flag.Bool("plonk", false, "Compile for the PLONK KZG release")
	flag.Parse()

	if *outPath == "" {
		*outPath = "r1cs.bin"
		if *plonk {
			*outPath = "plonk.scs"
		}
	}
	if *witnessDir == "" {
		fmt.Fprintln(os.Stderr, "usage: sp1-r1cs [--plonk] --witness-dir <dir> --out <path>")
		os.Exit(2)
	}
	if err := run(*witnessDir, *outPath, *plonk); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(witnessDir, outPath string, plonk bool) error {
	data, err := os.ReadFile(filepath.Join(witnessDir, "witness.json"))
	if err != nil {
		return err
	}
	var input sp1.WitnessInput
	if err := json.Unmarshal(data, &input); err != nil {
		return err
	}
	if err := os.Setenv("CONSTRAINTS_JSON", filepath.Join(witnessDir, "constraints.json")); err != nil {
		return err
	}
	var builder frontend.NewBuilder = r1cs.NewBuilder
	kind := "R1CS"
	if plonk {
		kind = "SCS"
		builder = scs.NewBuilder
		if err := os.Unsetenv("GROTH16"); err != nil {
			return err
		}
	} else if err := os.Setenv("GROTH16", "1"); err != nil {
		return err
	}

	circuit := sp1.NewCircuit(input)
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), builder, &circuit)
	if err != nil {
		return fmt.Errorf("compile SP1 BLS12-381 circuit: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(outPath), ".pending-circuit-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	bw := bufio.NewWriterSize(f, 4<<20)
	h := sha256.New()
	nBytes, err := ccs.WriteTo(io.MultiWriter(bw, h))
	if err != nil {
		_ = f.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	nbConstraints := ccs.GetNbConstraints()
	size := nbConstraints
	if plonk {
		size += ccs.GetNbPublicVariables()
		if hex.EncodeToString(h.Sum(nil)) != "926c1aae1f801b9addf31ab59919f4743d0f111377d584afcdf0943b265ba921" {
			return fmt.Errorf("unexpected SP1 PLONK SCS digest %x", h.Sum(nil))
		}
		if err := os.Link(f.Name(), outPath); err != nil {
			return err
		}
	} else if err := os.Rename(f.Name(), outPath); err != nil {
		return err
	}
	domainSize := uint64(1)
	power := uint(0)
	for domainSize < uint64(size) {
		domainSize <<= 1
		power++
	}
	fmt.Printf("compiled SP1 BLS12-381 %s:\n  path=%s\n  bytes=%d\n  constraints=%d\n  domain=2^%d (%d)\n  sha256=%s\n",
		kind, outPath, nBytes, nbConstraints, power, domainSize, hex.EncodeToString(h.Sum(nil)))
	return nil
}
