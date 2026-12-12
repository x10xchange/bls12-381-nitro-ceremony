package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	"github.com/consensys/gnark/backend"
	plonk "github.com/consensys/gnark/backend/plonk/bls12-381"
	"github.com/consensys/gnark/backend/solidity"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/kzgchain"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
	"golang.org/x/crypto/blake2b"
)

// Historical quicknet vector only. Never use this round for a new ceremony.
const historicalSig = "8de5662bb48dc2a5bd88c489658edef87f99e89f56aabe7dcc74cc0a17cb7a535e1437e3cd43a79f2b246daba1015553"
const historicalRound = 34646812

func TestQuicknetAndPrecommit(t *testing.T) {
	beacon, err := verifyQuicknet(historicalRound, historicalSig)
	if err != nil || fmt.Sprintf("%x", beacon) != "559ed8c37b0e12a966dadfdbe8258263f1c9850c5a98d305d985164420da5e4d" {
		t.Fatal(err, beacon)
	}
	for _, invalid := range []string{"", historicalSig[2:], "c0" + strings.Repeat("00", 47), historicalSig + "00", "ab" + historicalSig[2:]} {
		if _, err := verifyQuicknet(historicalRound, invalid); err == nil {
			t.Fatal("accepted invalid signature")
		}
	}
	if _, err := verifyQuicknet(historicalRound+1, historicalSig); err == nil {
		t.Fatal("wrong round accepted")
	}
	l := kzgLock{Chain: quicknetHash, Round: historicalRound, Policy: protocol.Ceremony{Scheme: protocol.KZGVersion},
		States: []string{protocol.KZGGenesis, strings.Repeat("b", 64)}, Documents: []string{strings.Repeat("a", 64)}}
	path := filepath.Join(t.TempDir(), "lock.json")
	when, err := quicknetTime(l.Round)
	if err != nil || when.Format(time.RFC3339) != "2026-12-08T15:30:00Z" {
		t.Fatal(err, when)
	}
	if l.publish(path, when.Add(-time.Minute)) == nil {
		t.Fatal("round too close")
	}
	before := when.Add(-15 * time.Minute)
	if err := l.publish(path, before); err != nil {
		t.Fatal(err)
	}
	if l.publish(path, before) == nil {
		t.Fatal("overwrote existing lock")
	}
	data, err := l.encode()
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	if _, r, err := readLock(path, pin); err != nil || r != l.Round {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readLock(path, pin); err == nil {
		t.Fatal("changed lock accepted")
	}
}

func TestSelectKZGFromBellman(t *testing.T) {
	var file, prefix bytes.Buffer
	if err := writeBellmanAccumulatorForTest(&file, 6, big.NewInt(37), big.NewInt(5), big.NewInt(7), 64); err != nil {
		t.Fatal(err)
	}
	data := file.Bytes()
	blake := fmt.Sprintf("%x", blake2b.Sum512(data))
	sha := fmt.Sprintf("%x", sha256.Sum256(data))
	if err := selectKZG(bytes.NewReader(data), &prefix, 64, 35, blake, sha); err != nil {
		t.Fatal(err)
	}
	expected := append(bytes.Clone(data[64:64+35*96]), data[64+127*96:64+127*96+384]...)
	if !bytes.Equal(prefix.Bytes(), expected) {
		t.Fatal("incorrect power offsets")
	}
	bad := bytes.Clone(data)
	bad[len(bad)-1] ^= 1
	for _, in := range [][]byte{bad, data[:len(data)-1], append(bytes.Clone(data), 0)} {
		if selectKZG(bytes.NewReader(in), &prefix, 64, 35, blake, sha) == nil {
			t.Fatal("accepted changed challenge")
		}
	}
}

// Exercise the same five public wires and one BSB22 commitment as the SP1
// wrapper on a small synthetic circuit. No test-mode Nitro path is exposed.
type smallCommitted struct{ fivePublicInputCircuit }

func (c *smallCommitted) Define(api frontend.API) error {
	if err := c.fivePublicInputCircuit.Define(api); err != nil {
		return err
	}
	commitment, err := api.Compiler().(frontend.Committer).Commit(c.Secret, api.Mul(c.Secret, c.Secret))
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, 0)
	return nil
}

func TestKZGReleaseAndPLONK(t *testing.T) {
	field := ecc.BLS12_381.ScalarField()
	compiled, err := frontend.Compile(field, scs.NewBuilder, &smallCommitted{})
	if err != nil {
		t.Fatal(err)
	}
	c := compiled.(*cs.SparseR1CS)
	if c.GetNbPublicVariables() != 5 || len(c.CommitmentInfo.CommitmentIndexes()) != 1 {
		t.Fatal("wrong test shape")
	}
	n := int(ecc.NextPowerOfTwo(uint64(c.GetNbConstraints()+5))) + 3
	base, err := kzg.NewSRS(uint64(n), big.NewInt(37))
	if err != nil {
		t.Fatal(err)
	}
	state, err := kzgchain.Genesis(base.Pk.G1, base.Vk.G2[:])
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if _, err = state.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	next, err := kzgchain.Read(&b, n)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Contribute(); err != nil {
		t.Fatal(err)
	}
	if err := state.Verify(next); err != nil {
		t.Fatal(err)
	}
	beacon, err := verifyQuicknet(historicalRound, historicalSig)
	if err != nil {
		t.Fatal(err)
	}
	srs, err := next.Seal(beacon)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "release")
	manifest := kzgRelease{Round: historicalRound, Signature: historicalSig, Beacon: fmt.Sprintf("%x", beacon)}
	if err := releasePLONK(dir, false, c, srs, manifest); err != nil {
		t.Fatal(err)
	}
	if err := releasePLONK(dir, true, c, srs, manifest); err != nil {
		t.Fatal(err)
	}
	read := func(file string) *bytes.Reader {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(data)
	}
	var pk plonk.ProvingKey
	var vk plonk.VerifyingKey
	if _, err := pk.ReadFrom(read("pk.bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := vk.ReadFrom(read("vk.bin")); err != nil {
		t.Fatal(err)
	}
	w, err := frontend.NewWitness(&smallCommitted{fivePublicInputCircuit{3, 19, 1, 2, 3, 4}}, field)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := plonk.Prove(c, &pk, w, solidity.WithProverTargetSolidityVerifier(backend.PLONK))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := w.Public()
	if err != nil {
		t.Fatal(err)
	}
	inputs := pub.Vector().(fr.Vector)
	verify := func(in fr.Vector) error {
		return plonk.Verify(proof, &vk, in, solidity.WithVerifierTargetSolidityVerifier(backend.PLONK))
	}
	if err := verify(inputs); err != nil || len(proof.MarshalSolidity()) != 1184 {
		t.Fatal(err, len(proof.MarshalSolidity()))
	}
	t.Run("Solidity", func(t *testing.T) { testSolidity(t, dir, proof.MarshalSolidity()) })
	for i := range inputs {
		alt := append(fr.Vector(nil), inputs...)
		one := fr.One()
		alt[i].Add(&alt[i], &one)
		if verify(alt) == nil {
			t.Fatalf("changed public input %d accepted", i)
		}
	}
	for _, name := range []string{"pk.bin", "vk.bin", "canonical.bin", "lagrange.bin", "PlonkVerifier.sol", "release.json"} {
		path := filepath.Join(dir, name)
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(original, ' '), 0600); err != nil {
			t.Fatal(err)
		}
		if err := releasePLONK(dir, true, c, srs, manifest); err == nil {
			t.Fatalf("accepted modified %s", name)
		}
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSP1SCS(t *testing.T) {
	path := os.Getenv("SP1_PLONK_SCS")
	if path == "" {
		t.Skip("set SP1_PLONK_SCS to check the full sparse circuit")
	}
	if _, err := loadSP1SCS(path); err != nil {
		t.Fatal(err)
	}
}

func TestFullKZGGenesis(t *testing.T) {
	path := os.Getenv("KZG_GENESIS")
	if path == "" {
		t.Skip("set KZG_GENESIS to round-trip all production powers")
	}
	state, err := readKZG(path, protocol.KZGGenesis)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", state.Digest()) != protocol.KZGGenesis {
		t.Fatal("KZG genesis round trip changed bytes")
	}
}

func TestKZGInputRecord(t *testing.T) {
	var rec struct {
		Scheme   string `json:"scheme"`
		Source   string `json:"source_sha256"`
		Blake    string `json:"source_blake2b_512"`
		Genesis  string `json:"genesis_sha256"`
		Size     int64  `json:"state_bytes"`
		Chain    string `json:"quicknet_chain_hash"`
		Powers   int    `json:"canonical_g1_count"`
		G2       int    `json:"g2_count"`
		Lagrange int    `json:"lagrange_g1_count"`
		SP1      struct {
			Hash   string `json:"scs_sha256"`
			Domain int    `json:"domain"`
		} `json:"sp1"`
	}
	data, err := os.ReadFile("kzg-inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Scheme != protocol.KZGVersion || rec.Source != filecoinSHA256 || rec.Blake != challenge19Blake2b ||
		rec.Genesis != protocol.KZGGenesis || rec.Size != kzgchain.Size(kzgchain.Powers) || rec.Chain != quicknetHash ||
		rec.Powers != kzgchain.Powers || rec.G2 != 2 || rec.Lagrange != kzgchain.Domain ||
		rec.SP1.Hash != sp1SCSHash || rec.SP1.Domain != kzgchain.Domain {
		t.Fatal("KZG metadata differs from executable pins")
	}
}

func TestKZGOnlyAcceptsNitro(t *testing.T) {
	for _, extra := range [][]string{{"--tcp", "localhost:5000", "--allow-empty-attestation"}, {"--cid", "42", "--r1cs-sha256", strings.Repeat("a", 64)}, {"--cid", "42", "--allow-empty-attestation"}} {
		args := []string{"--phase", "kzg", "--in", "previous.bin", "--out", "next.bin", "--step", "1"}
		if err := cmdContributeEnclave(append(args, extra...)); err == nil || !strings.Contains(err.Error(), "attested vsock") {
			t.Fatal("expected rejection before I/O", err)
		}
	}
}

func TestKZGRequiresExactlyOneContribution(t *testing.T) {
	for _, step := range []string{"0", "2", "8"} {
		args := []string{"--phase", "kzg", "--step", step, "--in", "prev.bin", "--out", "next.bin", "--cid", "42"}
		if err := cmdContributeEnclave(args); err == nil || !strings.Contains(err.Error(), "--step 1") {
			t.Fatalf("expected step %s to fail before I/O, got %v", step, err)
		}
	}
	if err := cmdVerifyChain([]string{"--phase", "kzg", "genesis", "first", "second"}); err == nil || !strings.Contains(err.Error(), "exactly") {
		t.Fatalf("unexpected result for second KZG transition: %v", err)
	}

	states, docs := t.TempDir(), t.TempDir()
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(kzgStatePath(states, 0), nil)
	write(kzgStatePath(states, 1), nil)
	write(filepath.Join(docs, "attestation_0001.cbor"), nil)
	if err := checkKZGArchive(states, docs); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{kzgStatePath(states, 2), kzgStatePath(states, 8), filepath.Join(docs, "attestation_0002.cbor")} {
		write(path, nil)
		if checkKZGArchive(states, docs) == nil {
			t.Fatalf("accepted extra %s", path)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}

	// Re-hash every malformed lock so the shape check must reject it.
	for _, counts := range [][2]int{{1, 0}, {2, 0}, {2, 2}, {3, 1}, {9, 8}} {
		l := kzgLock{Chain: quicknetHash, Round: historicalRound, Policy: protocol.Ceremony{Scheme: protocol.KZGVersion},
			States: make([]string, counts[0]), Documents: make([]string, counts[1])}
		raw, err := l.encode()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(states, "lock.json")
		write(path, raw)
		if _, _, err := readLock(path, fmt.Sprintf("%x", sha256.Sum256(raw))); err == nil {
			t.Fatalf("accepted lock with counts %v", counts)
		}
	}
}

type fivePublicInputCircuit struct {
	Secret frontend.Variable
	Pub0   frontend.Variable `gnark:",public"`
	Pub1   frontend.Variable `gnark:",public"`
	Pub2   frontend.Variable `gnark:",public"`
	Pub3   frontend.Variable `gnark:",public"`
	Pub4   frontend.Variable `gnark:",public"`
}

func (c *fivePublicInputCircuit) Define(api frontend.API) error {
	s2 := api.Mul(c.Secret, c.Secret)
	api.AssertIsEqual(c.Pub0, api.Add(s2, c.Pub1, c.Pub2, c.Pub3, c.Pub4))
	return nil
}
