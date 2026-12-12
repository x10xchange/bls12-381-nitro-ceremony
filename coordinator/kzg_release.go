package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/kzgchain"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

// Commit genesis, the single output, its COSE document, the measured policy and
// the round before it exists. The external timestamp of the lock digest still
// needs to be independently checked by each reviewer.
type kzgLock struct {
	Policy    protocol.Ceremony `json:"policy"`
	PCR0      string            `json:"pcr0"`
	States    []string          `json:"state_sha256"`
	Documents []string          `json:"attestation_sha256"`
	Chain     string            `json:"drand_chain_hash"`
	Round     uint64            `json:"round"`
}

func kzgStatePath(dir string, step int) string {
	return filepath.Join(dir, fmt.Sprintf("kzg_%04d.bin", step))
}

// A mixed archive must not silently truncate a longer KZG run. The caller
// separately opens and authenticates each required file.
func checkKZGFiles(dir, pattern string, allowed ...string) error {
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, f := range files {
		if match, _ := filepath.Match(pattern, f.Name()); match && !slices.Contains(allowed, f.Name()) {
			return fmt.Errorf("unexpected file in single-contribution KZG transcript: %s", f.Name())
		}
	}
	return nil
}

func checkKZGDocuments(dir string) error {
	return checkKZGFiles(dir, "attestation_*.cbor", "attestation_0001.cbor")
}

func checkKZGArchive(states, docs string) error {
	if err := checkKZGDocuments(docs); err != nil {
		return err
	}
	return checkKZGFiles(states, "kzg_*.bin", "kzg_0000.bin", "kzg_0001.bin")
}

func authenticateKZG(f nitroFlags, round uint64) (kzgLock, protocol.Link, error) {
	var lock kzgLock
	when, err := quicknetTime(round)
	if err != nil {
		return lock, protocol.Link{}, err
	}
	policy, links, err := f.completed()
	if err != nil {
		return lock, protocol.Link{}, err
	}
	if policy.Phase() != protocol.PhaseKZG || policy.Genesis != protocol.KZGGenesis || len(links) != 1 {
		return lock, protocol.Link{}, fmt.Errorf("expected one KZG attestation from the pinned genesis")
	}
	link := links[0]
	if !link.SignedAt.Before(when) {
		return lock, protocol.Link{}, fmt.Errorf("attestation does not precede the locked round")
	}
	lock = kzgLock{Policy: policy, PCR0: f.pcr0, Chain: quicknetHash, Round: round,
		States: []string{policy.Genesis, link.OutputSHA256}, Documents: []string{link.DocumentHash}}
	return lock, link, nil
}

func (lock kzgLock) checkStates(dir string) error {
	for i, h := range lock.States {
		if err := checkFileDigest(kzgStatePath(dir, i), h); err != nil {
			return err
		}
	}
	return nil
}

func buildLock(f nitroFlags, image imageFlags, dir string, round uint64) (kzgLock, time.Time, error) {
	lock, link, err := authenticateKZG(f, round)
	if err != nil {
		return lock, time.Time{}, err
	}
	if err := image.verifyLink(lock, link); err != nil {
		return lock, time.Time{}, err
	}
	if err := checkKZGArchive(dir, f.dir); err != nil {
		return lock, time.Time{}, err
	}
	return lock, link.SignedAt, lock.checkStates(dir)
}

func (l kzgLock) encode() ([]byte, error) {
	data, err := json.MarshalIndent(l, "", "  ")
	return append(data, '\n'), err
}

func (l kzgLock) match(raw []byte) error {
	expected, err := l.encode()
	if err != nil || !bytes.Equal(expected, raw) {
		return fmt.Errorf("pre-beacon lock differs from the authenticated transcript")
	}
	return nil
}

func (l kzgLock) publish(path string, now time.Time) error {
	when, err := quicknetTime(l.Round)
	if err != nil || when.Before(now.Add(10*time.Minute)) {
		return fmt.Errorf("select a quicknet round at least ten minutes in the future")
	}
	data, err := l.encode()
	if err != nil {
		return err
	}
	if err := publishMetadata(path, data); err != nil {
		return err
	}
	fmt.Printf("lock_sha256=%x round=%d time=%s\nPublish and independently timestamp this digest before the round.\n", sha256.Sum256(data), l.Round, when.Format(time.RFC3339))
	return nil
}

func readLock(path, pin string) ([]byte, uint64, error) {
	var l kzgLock
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != pin || json.Unmarshal(raw, &l) != nil || l.Chain != quicknetHash || l.Policy.Scheme != protocol.KZGVersion || len(l.States) != 2 || len(l.Documents) != 1 {
		return nil, 0, fmt.Errorf("invalid lock or precommitted digest mismatch")
	}
	return raw, l.Round, nil
}

func replayKZG(source, dir string, lock kzgLock) (*kzgchain.State, error) {
	current, err := importKZG(source, os.TempDir())
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", current.Digest()) != protocol.KZGGenesis {
		return nil, fmt.Errorf("regenerated KZG genesis mismatch")
	}
	next, err := readKZG(kzgStatePath(dir, 1), lock.States[1])
	if err != nil {
		return nil, err
	}
	if err := current.Verify(next); err != nil {
		return nil, fmt.Errorf("KZG contribution: %w", err)
	}
	if fmt.Sprintf("%x", next.Digest()) != lock.States[1] {
		return nil, fmt.Errorf("noncanonical KZG contribution")
	}
	return next, nil
}

func cmdKZGRelease(command string, args []string) error {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	nitro := registerNitro(fs)
	image := registerImage(fs)
	var tsa string
	dir := fs.String("states-dir", "", "Directory containing kzg_0000.bin and kzg_0001.bin")
	path := fs.String("lock", "", "Pre-beacon lock JSON")
	var round uint64
	var pin, sig, source, scs, release string
	if command == "lock-kzg" {
		fs.Uint64Var(&round, "round", 0, "Future drand quicknet round")
	} else {
		fs.StringVar(&tsa, "tsa-ca", "", "Independently trusted RFC 3161 CA PEM")
		fs.StringVar(&pin, "lock-sha256", "", "Digest independently recorded before the round")
		fs.StringVar(&sig, "signature", "", "Quicknet signature for the locked round, lowercase hex")
		fs.StringVar(&source, "source", "", "Complete Filecoin challenge_19")
		fs.StringVar(&scs, "scs", "", "Frozen SP1 PLONK sparse circuit")
		fs.StringVar(&release, "release", "", "Directory for PLONK release artifacts")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" || *path == "" {
		return fmt.Errorf("expected --states-dir and --lock")
	}
	if command == "lock-kzg" {
		lock, _, err := buildLock(*nitro, *image, *dir, round)
		if err != nil {
			return err
		}
		return lock.publish(*path, time.Now())
	}
	if !validDigest(pin) || sig == "" || source == "" || scs == "" || release == "" {
		return fmt.Errorf("expected --lock-sha256, --signature, --source, --scs and --release")
	}
	check := command == "verify-kzg"
	info, err := os.Lstat(release)
	if check {
		if err != nil || !info.IsDir() {
			return fmt.Errorf("expected an existing release directory")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("refusing to overwrite release %s", release)
	}
	raw, round, err := readLock(*path, pin)
	if err != nil {
		return err
	}
	beacon, err := verifyQuicknet(round, sig)
	if err != nil {
		return err
	}
	lock, signed, err := buildLock(*nitro, *image, *dir, round)
	if err != nil {
		return err
	}
	if err := lock.match(raw); err != nil {
		return err
	}
	if _, err := verifyTimestamp(*path, tsa, raw, signed, round); err != nil {
		return err
	}
	circuit, err := loadSP1SCS(scs)
	if err != nil {
		return err
	}
	current, err := replayKZG(source, *dir, lock)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Applying verified quicknet beacon to the replayed tip")
	canonical, err := current.Seal(beacon)
	if err != nil {
		return err
	}
	return releasePLONK(release, check, circuit, canonical, kzgRelease{
		Lock: pin, Source: filecoinSHA256, Circuit: sp1SCSHash, Round: round, Signature: sig, Beacon: fmt.Sprintf("%x", beacon),
	})
}
