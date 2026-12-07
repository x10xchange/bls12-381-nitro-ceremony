package main

import (
	"bytes"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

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

func TestBellmanPhase1ImportAndFullPhase2Pipeline(t *testing.T) {
	dir := t.TempDir()

	// 1. Synthesize a valid Bellman/Filecoin-format Phase 1 accumulator at power=6
	//    and truncate-import it to targetPower=5 (same truncation mechanism as 2^27 -> 2^24).
	bellmanPath := filepath.Join(dir, "filecoin_challenge_mock")
	f, err := os.Create(bellmanPath)
	if err != nil {
		t.Fatal(err)
	}
	tau := big.NewInt(123456789)
	alpha := big.NewInt(987654321)
	beta := big.NewInt(555555555)
	if err := writeBellmanAccumulatorForTest(f, 6, tau, alpha, beta, 64); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	srsPath := filepath.Join(dir, "phase1_srs.bin")
	if err := cmdImportFilecoinPhase1([]string{
		"--source", bellmanPath,
		"--source-power", "6",
		"--target-power", "5",
		"--header-bytes", "64",
		"--out", srsPath,
	}); err != nil {
		t.Fatalf("import-filecoin-phase1: %v", err)
	}

	// Verify tampering a single G1 point in the Bellman file is caught by pairing checks!
	badPath := filepath.Join(dir, "filecoin_bad")
	raw, err := os.ReadFile(bellmanPath)
	if err != nil {
		t.Fatal(err)
	}
	// Copy tau_powers_g1[2] over tau_powers_g1[3] (valid on-curve point, broken power chain).
	off2 := 64 + 2*bellmanG1UncompressedSize
	off3 := 64 + 3*bellmanG1UncompressedSize
	copy(raw[off3:off3+bellmanG1UncompressedSize], raw[off2:off2+bellmanG1UncompressedSize])
	if err := os.WriteFile(badPath, raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportBellmanPhase1(badPath, 6, 5, 64); err == nil {
		t.Fatal("expected tampered Bellman Phase 1 power chain to fail VerifySrsCommons")
	}

	// 2. Compile a 5-public-input BLS12-381 circuit (matching SP1's 5 public inputs)
	//    and run init-phase2 -> 2 local contributions -> verify-chain -> seal-phase2.
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &fivePublicInputCircuit{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	r1csPath := filepath.Join(dir, "r1cs.bin")
	if _, _, err := writeWriterToFile(r1csPath, ccs); err != nil {
		t.Fatalf("write r1cs: %v", err)
	}

	p2Step0 := filepath.Join(dir, "phase2_0000.bin")
	evalsPath := filepath.Join(dir, "phase2_evals.bin")
	if err := cmdInitPhase2([]string{
		"--r1cs", r1csPath,
		"--srs", srsPath,
		"--out-phase2", p2Step0,
		"--out-evals", evalsPath,
	}); err != nil {
		t.Fatalf("init-phase2: %v", err)
	}

	p2Step1 := filepath.Join(dir, "phase2_0001.bin")
	p2Step2 := filepath.Join(dir, "phase2_0002.bin")
	if err := cmdContributeLocal([]string{
		"--phase", "phase2",
		"--in", p2Step0,
		"--out", p2Step1,
		"--receipt", filepath.Join(dir, "receipt_0001.json"),
		"--label", "contributor-1",
	}); err != nil {
		t.Fatalf("contribute-local 1: %v", err)
	}
	if err := cmdContributeLocal([]string{
		"--phase", "phase2",
		"--in", p2Step1,
		"--out", p2Step2,
		"--receipt", filepath.Join(dir, "receipt_0002.json"),
		"--label", "contributor-2",
	}); err != nil {
		t.Fatalf("contribute-local 2: %v", err)
	}

	if err := cmdVerifyChain([]string{"--phase", "phase2", p2Step0, p2Step1, p2Step2}); err != nil {
		t.Fatalf("verify-chain: %v", err)
	}

	outDir := filepath.Join(dir, "final")
	if err := sealPhase2([]string{
		"--phase2", p2Step2,
		"--srs", srsPath,
		"--evals", evalsPath,
		"--beacon-hex", testBeacon,
		"--out-dir", outDir,
	}, false); err != nil {
		t.Fatalf("seal-phase2: %v", err)
	}

	t.Run("SealRejectsLocalContributions", func(t *testing.T) {
		dir := filepath.Join("..", "enclave", "testdata", "nitro-four-hosts")
		pcr, err := os.ReadFile(filepath.Join(dir, "pcr0.txt"))
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "keys")
		err = cmdSealPhase2([]string{"--phase2", p2Step2, "--srs", srsPath, "--evals", evalsPath, "--beacon-hex", testBeacon, "--out-dir", target, "--ceremony-policy", filepath.Join(dir, "policy.json"), "--attestations-dir", dir, "--pcr0", strings.TrimSpace(string(pcr))})
		if err == nil || !strings.Contains(err.Error(), "eighth attested state") {
			t.Fatalf("expected rejection of unattested state, got %v", err)
		}
		if _, err = os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("unexpected output: %v", err)
		}
	})
	t.Run("VerifyTranscript", func(t *testing.T) {
		testTranscriptReplay(t, r1csPath, srsPath, evalsPath, outDir, []string{p2Step0, p2Step1, p2Step2})
	})

	// 3. Reload pk.bin and vk.bin from disk and prove + verify a real witness!
	pk := groth16.NewProvingKey(ecc.BLS12_381)
	if _, err := readReaderFromFile(filepath.Join(outDir, "pk.bin"), pk); err != nil {
		t.Fatalf("load pk: %v", err)
	}
	vk := groth16.NewVerifyingKey(ecc.BLS12_381)
	if _, err := readReaderFromFile(filepath.Join(outDir, "vk.bin"), vk); err != nil {
		t.Fatalf("load vk: %v", err)
	}
	const solName = "SP1Bls12381ProductionVerifier.sol"
	solPath := filepath.Join(outDir, solName)
	solBytes, err := os.ReadFile(solPath)
	if err != nil {
		t.Fatalf("read exported Solidity: %v", err)
	}
	const header = "/// @notice BLS12-381 verifying key constants inheriting the frozen SP1Bls12381Groth16Verifier.\n" +
		"contract SP1Bls12381ProductionVerifier is SP1Bls12381Groth16Verifier {\n"
	if !bytes.Contains(solBytes, []byte(header)) {
		t.Fatalf("unexpected exported Solidity header:\n%s", string(solBytes[:min(len(solBytes), 300)]))
	}
	t.Run("SettlementReleaseChecker", func(t *testing.T) {
		const checkerPath = "zkp-host/perp-prover/bls-wrap/verify-vk-sol.py"
		root := os.Getenv("SETTLEMENT_SERVICE_ROOT")
		if root == "" {
			// In settlement-service this module lives at ops/bls-ceremony/coordinator.
			root = "../../.."
			if _, err := os.Stat(filepath.Join(root, "zkp-host")); os.IsNotExist(err) {
				t.Skip("set SETTLEMENT_SERVICE_ROOT to run the release checker from a standalone checkout")
			}
		}
		cmd := exec.Command("python3", filepath.Join(root, checkerPath), solPath,
			"--vk-bin", filepath.Join(outDir, "vk.bin"), "--source-unit", "src/verifier/"+solName)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("settlement release checker: %v\n%s", err, output)
		}
		t.Logf("%s", output)
	})

	// Secret = 7 -> 49 + 1 + 2 + 3 + 4 = 59
	witness, err := frontend.NewWitness(&fivePublicInputCircuit{
		Secret: 7, Pub0: 59, Pub1: 1, Pub2: 2, Pub3: 3, Pub4: 4,
	}, ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(ccs, pk, witness)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}
	pub, err := witness.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof, vk, pub); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// Sanity check Phase2Evaluations round-trip matches raw Initialize.
	r1csObj := ccs.(*cs.R1CS)
	var srs mpcsetup.SrsCommons
	if _, err := readReaderFromFile(srsPath, &srs); err != nil {
		t.Fatal(err)
	}
	var freshP2 mpcsetup.Phase2
	freshEvals := freshP2.Initialize(r1csObj, &srs)
	loadedEvals, err := readPhase2EvalsFile(evalsPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedEvals.G1.VKK) != len(freshEvals.G1.VKK) || len(loadedEvals.G1.A) != len(freshEvals.G1.A) {
		t.Fatalf("evals round-trip length mismatch")
	}
}
