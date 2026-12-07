package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

const testBeacon = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

// Use actual init, contribute and seal outputs from the full pipeline test.
func testTranscriptReplay(t *testing.T, circuit, srs, evals, keys string, steps []string) {
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	digest := func(path string) string { return fmt.Sprintf("%x", sha256.Sum256(read(path))) }
	list := filepath.Join(filepath.Dir(steps[0]), "phase2.sha256")
	writeList := func(paths []string) {
		t.Helper()
		var records strings.Builder
		for _, path := range paths {
			fmt.Fprintf(&records, "%s  %s\n", digest(path), filepath.Base(path))
		}
		write(list, []byte(records.String()))
	}
	args := func() []string {
		return []string{"--r1cs", circuit, "--r1cs-sha256", digest(circuit),
			"--srs", srs, "--srs-sha256", digest(srs), "--states", list, "--states-sha256", digest(list),
			"--evals", evals, "--keys", keys, "--beacon-hex", testBeacon}
	}
	reject := func(t *testing.T, argv []string, want string) {
		t.Helper()
		if err := verifyTranscript(argv, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want error containing %q, got %v", want, err)
		}
	}

	writeList(steps)
	valid := args()
	if err := verifyTranscript(valid, false); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--r1cs-sha256", "--srs-sha256", "--states-sha256"} {
		t.Run("wrong "+flag, func(t *testing.T) {
			reject(t, append(valid, flag, strings.Repeat("0", 64)), "SHA-256 mismatch")
		})
	}
	reject(t, append(valid, "--beacon-hex", ""), "beacon")
	reject(t, append(valid, "--beacon-hex", strings.Repeat("ab", 32)), "pk.bin: SHA-256 mismatch")
	reject(t, append(valid, "--evals", steps[0]), "SHA-256 mismatch")

	for _, tc := range []struct {
		name  string
		files []string
		want  string
	}{
		{"no private contribution", steps[:1], "at least one contribution"},
		{"different genesis", steps[1:], "genesis"},
		{"missing middle contribution", []string{steps[0], steps[2]}, "preceding state digest"},
		{"reordered contributions", []string{steps[0], steps[2], steps[1]}, "preceding state digest"},
		{"early tip", steps[:2], "pk.bin: SHA-256 mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeList(tc.files)
			reject(t, args(), tc.want)
		})
	}
	writeList(steps)
	for _, name := range []string{"pk.bin", "vk.bin"} {
		t.Run("different "+name, func(t *testing.T) {
			dir := t.TempDir()
			for _, key := range []string{"pk.bin", "vk.bin"} {
				data := read(filepath.Join(keys, key))
				if key == name {
					data = append(data, 0)
				}
				write(filepath.Join(dir, key), data)
			}
			reject(t, append(valid, "--keys", dir), name+": SHA-256 mismatch")
		})
	}

	last := steps[len(steps)-1]
	var state mpcsetup.Phase2
	if _, err := readReaderFromFile(last, &state); err != nil {
		t.Fatal(err)
	}
	// An otherwise well-formed transcript must still pass the gnark update proof.
	validState := state
	state.Delta = mpcsetup.Phase2{}.Delta
	incomplete := filepath.Join(filepath.Dir(last), "incomplete.bin")
	if _, _, err := writeWriterToFile(incomplete, &state); err != nil {
		t.Fatal(err)
	}
	writeList([]string{steps[0], steps[1], incomplete})
	reject(t, args(), "verify contribution 2")
	state = validState
	state.Challenge = nil
	if _, _, err := writeWriterToFile(incomplete, &state); err != nil {
		t.Fatal(err)
	}
	writeList([]string{steps[0], steps[1], incomplete})
	reject(t, args(), "preceding state digest")
	write(incomplete, append(read(last), 0))
	writeList([]string{steps[0], steps[1], incomplete})
	reject(t, args(), "trailing bytes")
}
