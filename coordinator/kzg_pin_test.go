package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

func TestKZGImageCommit(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgSign=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1"}
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v %v %s", args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
	git("init", "-q")
	git("commit", "--allow-empty", "-m", "source")
	source := git("rev-parse", "HEAD")
	const fixture = "testdata/kzg-rehearsal"
	b, err := os.ReadFile(fixture + "/ceremony-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := protocol.ParseCeremony(b)
	if err != nil {
		t.Fatal(err)
	}
	data := fmt.Sprintf(`{"source_revision":%q,"binary_sha256":%q,"policy":%s,"pcr0":%q,"pcr1":%q,"pcr2":%q}`, source, strings.Repeat("a", 64), b, rehearsalPCR, strings.Repeat("b", 96), strings.Repeat("c", 96))
	path := filepath.Join(dir, "kzg-transcript", "image-pin.json")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "kzg-transcript")
	git("commit", "-m", "image")
	f := imageFlags{dir, git("rev-parse", "HEAD")}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	pin, err := f.verify(rehearsalPCR, policy)
	if err != nil {
		t.Fatal(err)
	}
	if pin != sha256.Sum256([]byte("x10-kzg-image-commit-v1\x00"+f.commit+"\x00"+data)) {
		t.Fatal("wrong pin derivation")
	}
	for _, id := range []string{"", "HEAD", source, git("rev-parse", "HEAD^{tree}"), strings.Repeat("0", 40)} {
		if _, err := (imageFlags{dir, id}).verify(rehearsalPCR, policy); err == nil {
			t.Fatal("accepted", id)
		}
	}
	if _, err := f.verify(strings.Repeat("2", 96), policy); err == nil {
		t.Fatal("wrong PCR0")
	}
	other := policy
	other.Hosts = append(other.Hosts[:0:0], policy.Hosts...)
	other.Hosts[0].InstanceID = "i-11111111111111111"
	if _, err := f.verify(rehearsalPCR, other); err == nil {
		t.Fatal("wrong parent")
	}
	lock := kzgLock{PCR0: rehearsalPCR, Policy: policy}
	hash := sha256.Sum256([]byte("extra"))
	nonce := imageNonce(pin, hash)
	var link protocol.Link
	link.Nonce = nonce[:]
	link.ExtraEntropySHA256 = fmt.Sprintf("%x", hash)
	if err := f.verifyLink(lock, link); err != nil {
		t.Fatal(err)
	}
	git("commit", "--allow-empty", "-m", "identical record, different commit")
	if err := (imageFlags{dir, git("rev-parse", "HEAD")}).verifyLink(lock, link); err == nil {
		t.Fatal("reused nonce on another commit")
	}
	link.ExtraEntropySHA256 = strings.Repeat("9", 64)
	if err := f.verifyLink(lock, link); err == nil {
		t.Fatal("wrong entropy digest")
	}
	args := []string{"--transcript", fixture, "--pcr0", rehearsalPCR, "--lock-sha256", rehearsalLock, "--claims-only", "--image-commit", f.commit, "--pin-repo", dir}
	if err := verifyKZGAudit(args, io.Discard, true); err == nil || !strings.Contains(err.Error(), "Nitro nonce") {
		t.Fatalf("genuine earlier rehearsal must fail production pin: %v", err)
	}
}
