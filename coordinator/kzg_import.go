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

	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/kzgchain"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
	"golang.org/x/crypto/blake2b"
)

const filecoinSHA256 = "7f311127652a83e3499e7d5e6c9a3dd78f6cb4bd27ea9ce8c1af3818a97adc8f"

// Extract only tau powers, from the very same stream as the full-file digests.
// Alpha and beta belong to Groth16 and are never included in this continuation.
func selectKZG(r io.Reader, w io.Writer, sourceN, count int64, blake, sha string) error {
	if count < 4 || count > 2*sourceN-1 {
		return fmt.Errorf("invalid power count")
	}
	h, _ := blake2b.New512(nil)
	sh := sha256.New()
	input := io.TeeReader(r, io.MultiWriter(h, sh))
	for _, seg := range []struct {
		out  io.Writer
		size int64
	}{
		{io.Discard, 64}, {w, count * 96}, {io.Discard, (2*sourceN - 1 - count) * 96},
		{w, 2 * 192}, {io.Discard, (sourceN-2)*192 + 2*sourceN*96 + 192},
	} {
		if _, err := io.CopyN(seg.out, input, seg.size); err != nil {
			return err
		}
	}
	if _, err := io.ReadFull(r, make([]byte, 1)); err != io.EOF {
		return fmt.Errorf("trailing challenge bytes")
	}
	if hex.EncodeToString(h.Sum(nil)) != blake || hex.EncodeToString(sh.Sum(nil)) != sha {
		return fmt.Errorf("Filecoin challenge_19 digest mismatch")
	}
	return nil
}

func importKZG(path, dir string) (*kzgchain.State, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scratch, err := os.CreateTemp(dir, ".kzg-prefix-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(scratch.Name())
	defer scratch.Close()
	const n = kzgchain.Powers
	if err = selectKZG(bufio.NewReaderSize(f, ioBufSize), scratch, 1<<27, n, challenge19Blake2b, filecoinSHA256); err != nil {
		return nil, err
	}
	fmt.Fprintln(os.Stderr, "Filecoin challenge_19 BLAKE2b and SHA-256 matched; decoding selected powers")
	src := &fileRangeSource{scratch}
	a, err := readUncompressedG1Slice(src, 0, n)
	if err != nil {
		return nil, err
	}
	b, err := readUncompressedG2Slice(src, n*96, 2)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(os.Stderr, "Checking KZG power chain")
	return kzgchain.Genesis(a, b)
}
func cmdInitKZG(args []string) error {
	fs := flag.NewFlagSet("init-kzg", flag.ContinueOnError)
	source := fs.String("source", "", "Complete Filecoin challenge_19")
	out := fs.String("out", "", "New KZG genesis state")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *source == "" || *out == "" {
		return fmt.Errorf("expected --source and --out")
	}
	dir := filepath.Dir(*out)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	state, err := importKZG(*source, dir)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".kzg-genesis-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	h := sha256.New()
	n, err := state.WriteTo(io.MultiWriter(file, h))
	if err != nil {
		return err
	}
	if n != kzgchain.Size(kzgchain.Powers) || hex.EncodeToString(h.Sum(nil)) != protocol.KZGGenesis {
		return fmt.Errorf("derived KZG genesis differs from approved Filecoin prefix")
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Link(file.Name(), *out); err != nil {
		return err
	}
	fmt.Printf("kzg_genesis_sha256=%x bytes=%d powers=%d\n", h.Sum(nil), n, kzgchain.Powers)
	return nil
}

func readKZG(path, pin string) (*kzgchain.State, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() != kzgchain.Size(kzgchain.Powers) {
		return nil, fmt.Errorf("invalid KZG state size for %s", path)
	}
	h := sha256.New()
	state, err := kzgchain.Read(io.TeeReader(bufio.NewReaderSize(f, ioBufSize), h), kzgchain.Powers)
	if err != nil {
		return nil, err
	}
	if pin != "" && hex.EncodeToString(h.Sum(nil)) != pin {
		return nil, fmt.Errorf("KZG digest mismatch for %s", path)
	}
	return state, nil
}

func verifyKZGPair(prevPath, nextPath, prevPin, nextPin string) error {
	prev, err := readKZG(prevPath, prevPin)
	if err != nil {
		return err
	}
	next, err := readKZG(nextPath, nextPin)
	if err != nil {
		return err
	}
	return prev.Verify(next)
}
