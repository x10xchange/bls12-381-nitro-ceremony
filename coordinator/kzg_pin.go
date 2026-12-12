package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"

	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

type imageFlags struct{ repo, commit string }

func registerImage(fs *flag.FlagSet) *imageFlags {
	f := new(imageFlags)
	fs.StringVar(&f.repo, "pin-repo", "", "Local Git clone with the pre-run KZG image commit")
	fs.StringVar(&f.commit, "image-commit", "", "Independently recorded full Git ID of the image pin")
	return f
}

func cmdVerifyKZGPin(args []string) error {
	fs := flag.NewFlagSet("verify-kzg-pin", flag.ContinueOnError)
	policyPath := fs.String("ceremony-policy", "", "KZG ceremony policy")
	pcr := fs.String("pcr0", "", "Independently reproduced PCR0")
	image := registerImage(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *policyPath == "" || *pcr == "" {
		return fmt.Errorf("expected --ceremony-policy and --pcr0")
	}
	raw, err := os.ReadFile(*policyPath)
	if err != nil {
		return err
	}
	policy, err := protocol.ParseCeremony(raw)
	if err != nil {
		return err
	}
	_, err = image.verify(*pcr, policy)
	return err
}

func validPin(s string, size int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == size && s == hex.EncodeToString(b) && !bytes.Equal(b, make([]byte, size))
}

// Resolve a full commit, never a branch, working tree file, or replacement
// object. The caller obtains the commit ID outside the downloaded archive.
func (f imageFlags) verify(pcr string, policy protocol.Ceremony) ([32]byte, error) {
	var zero [32]byte
	if f.repo == "" || !validPin(f.commit, 20) {
		return zero, fmt.Errorf("expected --pin-repo and full --image-commit")
	}
	repo, err := filepath.Abs(f.repo)
	if err != nil {
		return zero, err
	}
	git := func(args ...string) ([]byte, error) {
		cmd := exec.Command("git", append([]string{"--no-replace-objects", "-C", repo}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
		return cmd.Output()
	}
	kind, err := git("cat-file", "-t", f.commit)
	if err != nil || string(kind) != "commit\n" {
		return zero, fmt.Errorf("cannot resolve image commit %s in %s", f.commit, repo)
	}
	raw, err := git("cat-file", "blob", f.commit+":kzg-transcript/image-pin.json")
	if err != nil {
		return zero, fmt.Errorf("cannot read committed image pin: %w", err)
	}
	var pin struct {
		Revision         string            `json:"source_revision"`
		Binary           string            `json:"binary_sha256"`
		Policy           protocol.Ceremony `json:"policy"`
		PCR0, PCR1, PCR2 string
	}
	if err = json.Unmarshal(raw, &pin); err != nil {
		return zero, err
	}
	if policy.Phase() != protocol.PhaseKZG || !reflect.DeepEqual(pin.Policy, policy) ||
		!validPin(pin.Revision, 20) || !validPin(pin.Binary, 32) || !validPin(pin.PCR0, 48) ||
		!validPin(pin.PCR1, 48) || !validPin(pin.PCR2, 48) || pin.PCR0 != pcr {
		return zero, fmt.Errorf("committed image pin differs from the expected KZG policy or PCR0")
	}
	return sha256.Sum256(append([]byte("x10-kzg-image-commit-v1\x00"+f.commit+"\x00"), raw...)), nil
}

// The measured program reads the challenge before sampling. The signed digest
// of fresh caller entropy makes it distinct without disclosing that entropy.
func imageNonce(pin, extra [32]byte) [32]byte {
	return sha256.Sum256(append(pin[:], extra[:]...))
}

func (f imageFlags) verifyLink(lock kzgLock, link protocol.Link) error {
	pin, err := f.verify(lock.PCR0, lock.Policy)
	if err != nil {
		return err
	}
	extra, err := hex.DecodeString(link.ExtraEntropySHA256)
	if err != nil || len(extra) != 32 {
		return fmt.Errorf("expected signed caller entropy digest")
	}
	want := imageNonce(pin, [32]byte(extra))
	if !bytes.Equal(want[:], link.Nonce) {
		return fmt.Errorf("Nitro nonce does not commit to the pinned Git image record")
	}
	return nil
}
