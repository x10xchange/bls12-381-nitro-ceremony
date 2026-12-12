package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
)

func cmdVerifyTranscript(args []string) error { return verifyTranscript(args, true) }

func verifyTranscript(args []string, requireNitro bool) error {
	fs := flag.NewFlagSet("verify-transcript", flag.ContinueOnError)
	nitro := registerNitro(fs)
	r1csPath := fs.String("r1cs", "r1cs.bin", "Compiled BLS12-381 circuit")
	r1csPin := fs.String("r1cs-sha256", "", "SHA-256 from the independently rebuilt circuit")
	srsPath := fs.String("srs", "phase1_srs.bin", "Imported Phase 1 parameters")
	srsPin := fs.String("srs-sha256", "", "SHA-256 derived from the authenticated Phase 1 source")
	evalsPath := fs.String("evals", "phase2_evals.bin", "Published Phase 2 evaluations")
	statesPath := fs.String("states", "phase2.sha256", "Ordered sha256sum list of genesis and all contributions")
	statesPin := fs.String("states-sha256", "", "SHA-256 of the state list committed before the beacon")
	beaconHex := fs.String("beacon-hex", "", "Independently verified beacon value in hex")
	keys := fs.String("keys", "final-keys", "Directory containing the released pk.bin and vk.bin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || !validDigest(*r1csPin) || !validDigest(*srsPin) || !validDigest(*statesPin) {
		return fmt.Errorf("expected --r1cs-sha256, --srs-sha256 and --states-sha256 (64 hex digits each) and no positional arguments")
	}
	beacon, err := hex.DecodeString(*beaconHex)
	if err != nil || len(beacon) < 16 {
		return fmt.Errorf("--beacon-hex must be valid hex of at least 16 bytes")
	}
	states, err := readStateList(*statesPath, *statesPin)
	if err != nil {
		return err
	}

	if requireNitro {
		policy, links, err := nitro.completed()
		if err != nil {
			return err
		}
		if len(states) != len(links)+1 || states[0].digest != policy.Genesis || *r1csPin != policy.Circuit {
			return fmt.Errorf("expected approved genesis, circuit and eight attested states")
		}
		for i, l := range links {
			if states[i+1].digest != l.OutputSHA256 {
				return fmt.Errorf("attested state differs at step %d", i+1)
			}
		}
	}
	circuit := groth16.NewCS(ecc.BLS12_381).(*cs.R1CS)
	if err := readPinned(*r1csPath, *r1csPin, circuit); err != nil {
		return err
	}
	var srs mpcsetup.SrsCommons
	if err := readPinned(*srsPath, *srsPin, &srs); err != nil {
		return err
	}
	n := len(srs.G2.Tau)
	if n < 2 || n&(n-1) != 0 || circuit.GetNbConstraints() > n {
		return fmt.Errorf("incompatible SRS domain %d for %d constraints", n, circuit.GetNbConstraints())
	}
	if err := VerifySrsCommons(&srs); err != nil {
		return fmt.Errorf("verify Phase 1 parameters: %w", err)
	}

	// Follow gnark VerifyPhase2's Initialize -> Verify -> Seal path while keeping
	// only the current and next contributions resident at production scale.
	var current mpcsetup.Phase2
	evals := current.Initialize(circuit, &srs)
	genesis, err := serializedDigest(&current)
	if err != nil {
		return err
	}
	if genesis != states[0].digest {
		return fmt.Errorf("published genesis digest differs from regenerated Phase 2 genesis")
	}
	if err := checkFileDigest(states[0].path, genesis); err != nil {
		return err
	}
	evalsHash := sha256.New()
	if err := WritePhase2Evaluations(evalsHash, &evals); err != nil {
		return fmt.Errorf("serialize regenerated evaluations: %w", err)
	}
	if err := checkFileDigest(*evalsPath, hex.EncodeToString(evalsHash.Sum(nil))); err != nil {
		return err
	}
	for i, state := range states[1:] {
		var next mpcsetup.Phase2
		if err := readPinned(state.path, state.digest, &next); err != nil {
			return err
		}
		// gnark permits an omitted challenge and normalizes it in memory.
		// Require the archived bytes to commit to the preceding archived file.
		if hex.EncodeToString(next.Challenge) != states[i].digest {
			return fmt.Errorf("contribution %d (%s): challenge differs from preceding state digest", i+1, state.path)
		}
		if err := current.Verify(&next); err != nil {
			return fmt.Errorf("verify contribution %d (%s): %w", i+1, state.path, err)
		}
		current = next
	}
	// Each previous state's canonical hash was checked by Verify against the
	// next challenge. Check the final state explicitly before beacon sealing.
	tip, err := serializedDigest(&current)
	if err != nil {
		return err
	}
	if tip != states[len(states)-1].digest {
		return fmt.Errorf("final contribution differs from its canonical encoding")
	}

	pk, vk := current.Seal(&srs, &evals, beacon)
	pkDigest, err := serializedDigest(pk)
	if err != nil {
		return err
	}
	if err := checkFileDigest(filepath.Join(*keys, "pk.bin"), pkDigest); err != nil {
		return err
	}
	vkDigest, err := serializedDigest(vk)
	if err != nil {
		return err
	}
	if err := checkFileDigest(filepath.Join(*keys, "vk.bin"), vkDigest); err != nil {
		return err
	}
	fmt.Printf("verified Phase 2 transcript (%d contributions)\n  final_state_sha256=%s\n  pk_sha256=%s\n  vk_sha256=%s\n", len(states)-1, tip, pkDigest, vkDigest)
	return nil
}

type stateFile struct {
	path   string
	digest string
}

func validDigest(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Parse standard sha256sum text or binary records. Resolve state paths relative
// to the list, so a published transcript can be replayed from another directory.
func readStateList(path, pin string) ([]stateFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(f, h))
	var states []stateFile
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) < 67 || !validDigest(line[:64]) || line[64] != ' ' || (line[65] != ' ' && line[65] != '*') || !filepath.IsLocal(line[66:]) {
			return nil, fmt.Errorf("%s:%d: expected sha256sum record with relative path", path, len(states)+1)
		}
		states = append(states, stateFile{filepath.Join(filepath.Dir(path), line[66:]), strings.ToLower(line[:64])})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), pin) {
		return nil, fmt.Errorf("%s: state list SHA-256 mismatch", path)
	}
	if len(states) < 2 {
		return nil, fmt.Errorf("state list must contain genesis and at least one contribution")
	}
	return states, nil
}

func serializedDigest(obj io.WriterTo) (string, error) {
	h := sha256.New()
	if _, err := obj.WriteTo(h); err != nil {
		return "", fmt.Errorf("hash regenerated artifact: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifyFileHash(f *os.File, pin string) error {
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), pin) {
		return fmt.Errorf("%s: SHA-256 mismatch (expected %s, got %x)", f.Name(), pin, h.Sum(nil))
	}
	return nil
}

func checkFileDigest(path, pin string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return verifyFileHash(f, pin)
}

// Authenticate bytes before passing length fields to the gnark decoder. Use the
// same descriptor and recheck the consumed bytes to detect changes during replay.
func readPinned(path, pin string, obj io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := verifyFileHash(f, pin); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReaderSize(f, ioBufSize)
	h := sha256.New()
	if _, err := obj.ReadFrom(io.TeeReader(br, h)); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	if _, err := br.Peek(1); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%s: trailing bytes after encoded object", path)
		}
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), pin) {
		return fmt.Errorf("%s changed during decoding", path)
	}
	return nil
}
