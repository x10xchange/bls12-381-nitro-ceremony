package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Optional local EVM test. The proof and verifier are generated in this same
// test run. No RPC connection, predeployed contract or previous key is used.
func testSolidity(t *testing.T, dir string, proof []byte) {
	solc := os.Getenv("KZG_SOLC")
	if solc == "" {
		t.Skip("set KZG_SOLC to the solc executable for offline Forge verification")
	}
	root := t.TempDir()
	for _, sub := range []string{"src", "test"} {
		if err := os.Mkdir(filepath.Join(root, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	sol, err := os.ReadFile(filepath.Join(dir, "PlonkVerifier.sol"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "PlonkVerifier.sol"), sol, 0600); err != nil {
		t.Fatal(err)
	}
	test := fmt.Sprintf(`// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;
import {PlonkVerifier} from "../src/PlonkVerifier.sol";

contract ReleaseTest {
    function testProofAndChangedInputs() public {
        PlonkVerifier verifier = new PlonkVerifier();
        bytes memory proof = hex"%x";
        uint256[] memory inputs = new uint256[](5);
        inputs[0] = 19;
        for (uint256 i = 1; i < 5; ++i) inputs[i] = i;
        require(verifier.Verify(proof, inputs), "original proof rejected");
        for (uint256 i; i < 5; ++i) {
            inputs[i]++;
            try verifier.Verify(proof, inputs) returns (bool ok) { require(!ok, "changed input accepted"); } catch {}
            inputs[i]--;
        }
        proof[0] ^= bytes1(uint8(1));
        try verifier.Verify(proof, inputs) returns (bool ok) { require(!ok, "changed proof accepted"); } catch {}
    }
}
`, proof)
	if err := os.WriteFile(filepath.Join(root, "test", "Release.t.sol"), []byte(test), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("forge", "test", "--offline", "--use", solc, "--via-ir", "--optimize", "--evm-version", "osaka", "--match-test", "testProofAndChangedInputs")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("offline verification failed: %s %v", out, err)
	}
	t.Log(string(out))
}
