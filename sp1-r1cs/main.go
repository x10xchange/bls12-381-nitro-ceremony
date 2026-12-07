// Compiles the frozen SP1 BLS12-381 wrap circuit into a deterministic gnark
// r1cs.bin file for Phase-2 ceremony initialization.
//
// Run on the SP1 build host where `sp1/crates/recursion/gnark-ffi/bls12-381/wrap-dev`
// has already built `libsp1_recursion_gnark_ffi.a` (or with CGO_LDFLAGS pointing to it).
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
	sp1 "github.com/succinctlabs/sp1-recursion-gnark/sp1/circuit"
)

func main() {
	witnessDir := flag.String("witness-dir", "", "Directory containing witness.json and constraints.json from SP1 wrap")
	outPath := flag.String("out", "r1cs.bin", "Output R1CS path")
	flag.Parse()

	if *witnessDir == "" {
		fmt.Fprintln(os.Stderr, "usage: sp1-r1cs --witness-dir <dir> --out <r1cs.bin>")
		os.Exit(2)
	}
	if err := run(*witnessDir, *outPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(witnessDir, outPath string) error {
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
	if err := os.Setenv("GROTH16", "1"); err != nil {
		return err
	}

	circuit := sp1.NewCircuit(input)
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		return fmt.Errorf("compile SP1 BLS12-381 circuit: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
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
	domainSize := uint64(1)
	power := uint(0)
	for domainSize < uint64(nbConstraints) {
		domainSize <<= 1
		power++
	}
	fmt.Printf("compiled SP1 BLS12-381 R1CS:\n  path=%s\n  bytes=%d\n  constraints=%d\n  domain=2^%d (%d)\n  sha256=%s\n",
		outPath, nBytes, nbConstraints, power, domainSize, hex.EncodeToString(h.Sum(nil)))
	return nil
}
