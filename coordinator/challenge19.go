package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/blake2b"
)

// Golem Factory's signed digest of the decompressed new_challenge, recorded in
// perpetualpowersoftau at b6c79904b0e8d535df6410027bc7ed7daf9f441b.
const challenge19Blake2b = "5a26015ba27d8164152407da8f9b87e47593f17ae4c260e467bac2ba9dda6f66c15fa352487604d1350ef33a3bfedb0d99e37b619161e27545017366274df76b"

func cmdImportChallenge19(args []string) error {
	fs := flag.NewFlagSet("import-filecoin-challenge19", flag.ContinueOnError)
	source := fs.String("source", "", "Path to the complete Filecoin challenge_19")
	out := fs.String("out", "phase1_srs.bin", "Output gnark SrsCommons path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *source == "" || fs.NArg() != 0 {
		return fmt.Errorf("expected --source <challenge_19> and optional --out <phase1_srs.bin>")
	}
	f, err := os.Open(*source)
	if err != nil {
		return err
	}
	defer f.Close()

	// Keep exactly the bytes observed by the hash, even if the input path changes.
	dir := filepath.Dir(*out)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	selected, err := os.CreateTemp(dir, ".challenge19-*")
	if err != nil {
		return err
	}
	defer os.Remove(selected.Name())
	defer selected.Close()

	const targetPower = 24
	if err := authenticateBellmanPrefix(f, selected, 1<<27, 1<<targetPower, challenge19Blake2b); err != nil {
		return err
	}
	// The selected table prefixes are now contiguous, with no challenge header.
	commons, err := importBellmanRanges(&fileRangeSource{selected}, targetPower, targetPower, 0)
	if err != nil {
		return err
	}
	sum, size, err := writeWriterToFile(*out, commons)
	if err != nil {
		return err
	}
	fmt.Printf("challenge_19 blake2b=%s domain=2^%d bytes=%d sha256=%s path=%s\n", challenge19Blake2b, targetPower, size, sum, *out)
	return nil
}

// Hash the entire Bellman challenge in one pass, retaining the five table
// prefixes needed by gnark. The caller discards the scratch file on any error.
func authenticateBellmanPrefix(input io.Reader, selected io.Writer, sourceN, targetN int64, expected string) error {
	h, err := blake2b.New512(nil)
	if err != nil {
		return err
	}
	r := io.TeeReader(input, h)
	if _, err := io.CopyN(io.Discard, r, 64); err != nil {
		return fmt.Errorf("challenge header: %w", err)
	}
	tables := []struct{ count, keep, width int64 }{
		{2*sourceN - 1, 2*targetN - 1, bellmanG1UncompressedSize},
		{sourceN, targetN, bellmanG2UncompressedSize},
		{sourceN, targetN, bellmanG1UncompressedSize},
		{sourceN, targetN, bellmanG1UncompressedSize},
		{1, 1, bellmanG2UncompressedSize},
	}
	for _, t := range tables {
		if _, err := io.CopyN(selected, r, t.keep*t.width); err != nil {
			return fmt.Errorf("copy challenge points: %w", err)
		}
		if _, err := io.CopyN(io.Discard, r, (t.count-t.keep)*t.width); err != nil {
			return fmt.Errorf("read challenge suffix: %w", err)
		}
	}
	var extra [1]byte
	if _, err := io.ReadFull(input, extra[:]); err != io.EOF {
		return fmt.Errorf("expected end of challenge after beta G2")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != expected {
		return fmt.Errorf("challenge BLAKE2b-512 mismatch: got %s, expected %s", got, expected)
	}
	return nil
}
