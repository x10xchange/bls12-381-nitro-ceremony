package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	plonk "github.com/consensys/gnark/backend/plonk/bls12-381"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/kzgchain"
)

// Same SP1 sparse constraint system as the Filecoin PLONK benchmark. The
// universal KZG contribution protocol itself is independent of this pin.
const sp1SCSHash = "926c1aae1f801b9addf31ab59919f4743d0f111377d584afcdf0943b265ba921"

func loadSP1SCS(path string) (*cs.SparseR1CS, error) {
	c := new(cs.SparseR1CS)
	if err := readPinned(path, sp1SCSHash, c); err != nil {
		return nil, err
	}
	indexes := c.CommitmentInfo.CommitmentIndexes()
	if c.GetNbPublicVariables() != 5 || c.GetNbConstraints() != 27324730 || len(indexes) != 1 || indexes[0] != 25057019 {
		return nil, fmt.Errorf("unexpected SP1 PLONK circuit shape")
	}
	return c, nil
}

type kzgRelease struct {
	Lock      string            `json:"lock_sha256"`
	Source    string            `json:"challenge_19_sha256"`
	Circuit   string            `json:"plonk_scs_sha256"`
	Round     uint64            `json:"quicknet_round"`
	Signature string            `json:"signature"`
	Beacon    string            `json:"randomness"`
	Domain    int               `json:"domain"`
	Selector  string            `json:"vk_selector"`
	Files     map[string]string `json:"sha256"`
}

type encodeArtifact func(io.Writer) (int64, error)

// Verification regenerates bytes directly into a hash, without trusting a
// supplied manifest or decoding any released key or SRS.
func emitArtifact(dir, name string, check bool, encode encodeArtifact) (string, error) {
	path := filepath.Join(dir, name)
	h := sha256.New()
	if check {
		if _, err := encode(h); err != nil {
			return "", err
		}
		pin := hex.EncodeToString(h.Sum(nil))
		return pin, checkFileDigest(path, pin)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return "", err
	}
	buf := bufio.NewWriterSize(io.MultiWriter(f, h), ioBufSize)
	_, err = encode(buf)
	if err == nil {
		err = buf.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), err
}

func releasePLONK(dir string, check bool, c *cs.SparseR1CS, srs *kzg.SRS, manifest kzgRelease) error {
	domain := int(ecc.NextPowerOfTwo(uint64(c.GetNbConstraints() + c.GetNbPublicVariables())))
	if domain+3 != len(srs.Pk.G1) || domain > kzgchain.Domain {
		return fmt.Errorf("canonical SRS size differs from PLONK domain + 3")
	}
	fmt.Fprintln(os.Stderr, "Computing Lagrange basis and PLONK keys")
	points, err := kzg.ToLagrangeG1(srs.Pk.G1[:domain])
	if err != nil {
		return err
	}
	lagrange := kzg.SRS{Pk: kzg.ProvingKey{G1: points}, Vk: srs.Vk}
	pk, vk, err := plonk.Setup(c, *srs, lagrange)
	if err != nil {
		return err
	}
	var sol bytes.Buffer
	if err = vk.ExportSolidity(&sol); err != nil {
		return err
	}

	target := dir
	if !check {
		target, err = os.MkdirTemp(filepath.Dir(filepath.Clean(dir)), ".pending-kzg-release-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(target)
	}
	manifest.Domain = domain
	manifest.Files = map[string]string{}
	for _, file := range []struct {
		name   string
		encode encodeArtifact
	}{
		{"canonical.bin", srs.WriteRawTo}, {"lagrange.bin", lagrange.WriteRawTo},
		{"pk.bin", pk.WriteRawTo}, {"vk.bin", vk.WriteTo}, {"PlonkVerifier.sol", sol.WriteTo},
	} {
		h, err := emitArtifact(target, file.name, check, file.encode)
		if err != nil {
			return fmt.Errorf("%s: %w", file.name, err)
		}
		manifest.Files[file.name] = h
	}
	manifest.Selector = "0x" + manifest.Files["vk.bin"][:8]
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if _, err = emitArtifact(target, "release.json", check, bytes.NewReader(data).WriteTo); err != nil {
		return err
	}
	if !check {
		if err = os.Rename(target, dir); err != nil {
			return err
		}
	}
	fmt.Printf("release_sha256=%x pk_sha256=%s vk_sha256=%s\n", sha256.Sum256(data), manifest.Files["pk.bin"], manifest.Files["vk.bin"])
	return nil
}
