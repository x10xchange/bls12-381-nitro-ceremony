package main

import (
	"fmt"
	"regexp"
	"strings"
)

var solidityConstRe = regexp.MustCompile(`(?m)^\s*uint256 constant ([A-Z0-9_]+) = ([0-9]+);$`)

var requiredVkConsts = []string{
	"ALPHA_X_HI", "ALPHA_X_LO", "ALPHA_Y_HI", "ALPHA_Y_LO",
	"BETA_NEG_X_0_HI", "BETA_NEG_X_0_LO", "BETA_NEG_X_1_HI", "BETA_NEG_X_1_LO",
	"BETA_NEG_Y_0_HI", "BETA_NEG_Y_0_LO", "BETA_NEG_Y_1_HI", "BETA_NEG_Y_1_LO",
	"GAMMA_NEG_X_0_HI", "GAMMA_NEG_X_0_LO", "GAMMA_NEG_X_1_HI", "GAMMA_NEG_X_1_LO",
	"GAMMA_NEG_Y_0_HI", "GAMMA_NEG_Y_0_LO", "GAMMA_NEG_Y_1_HI", "GAMMA_NEG_Y_1_LO",
	"DELTA_NEG_X_0_HI", "DELTA_NEG_X_0_LO", "DELTA_NEG_X_1_HI", "DELTA_NEG_X_1_LO",
	"DELTA_NEG_Y_0_HI", "DELTA_NEG_Y_0_LO", "DELTA_NEG_Y_1_HI", "DELTA_NEG_Y_1_LO",
	"CONSTANT_X_HI", "CONSTANT_X_LO", "CONSTANT_Y_HI", "CONSTANT_Y_LO",
	"PUB_0_X_HI", "PUB_0_X_LO", "PUB_0_Y_HI", "PUB_0_Y_LO",
	"PUB_1_X_HI", "PUB_1_X_LO", "PUB_1_Y_HI", "PUB_1_Y_LO",
	"PUB_2_X_HI", "PUB_2_X_LO", "PUB_2_Y_HI", "PUB_2_Y_LO",
	"PUB_3_X_HI", "PUB_3_X_LO", "PUB_3_Y_HI", "PUB_3_Y_LO",
	"PUB_4_X_HI", "PUB_4_X_LO", "PUB_4_Y_HI", "PUB_4_Y_LO",
}

// renderVkOnlyContract extracts the 52 verifying-key constants emitted by gnark's
// ExportSolidity and emits a pure-data subclass of the frozen audited
// SP1Bls12381Groth16Verifier base contract (identical format to sp1/bls12-381/main.go).
func renderVkOnlyContract(gnarkSolidity string, digest []byte, importPath, contractName string) (string, error) {
	if len(digest) != 32 {
		return "", fmt.Errorf("expected 32-byte verifier hash, got %d", len(digest))
	}
	consts := make(map[string]string, len(requiredVkConsts))
	for _, m := range solidityConstRe.FindAllStringSubmatch(gnarkSolidity, -1) {
		name, val := m[1], m[2]
		if _, dup := consts[name]; dup {
			return "", fmt.Errorf("duplicate constant %s in exported Solidity", name)
		}
		consts[name] = val
	}
	for _, name := range requiredVkConsts {
		if _, ok := consts[name]; !ok {
			return "", fmt.Errorf("missing constant %s in exported Solidity", name)
		}
	}

	g1 := func(fn, p string) string {
		return fmt.Sprintf(
			"    function %s() internal pure override returns (uint256, uint256, uint256, uint256) {\n"+
				"        return (\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s\n"+
				"        );\n"+
				"    }\n",
			fn, consts[p+"_X_HI"], consts[p+"_X_LO"], consts[p+"_Y_HI"], consts[p+"_Y_LO"],
		)
	}
	g2 := func(fn, p string) string {
		return fmt.Sprintf(
			"    function %s()\n"+
				"        internal\n"+
				"        pure\n"+
				"        override\n"+
				"        returns (uint256, uint256, uint256, uint256, uint256, uint256, uint256, uint256)\n"+
				"    {\n"+
				"        return (\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s,\n"+
				"            %s\n"+
				"        );\n"+
				"    }\n",
			fn,
			consts[p+"_X_0_HI"], consts[p+"_X_0_LO"], consts[p+"_X_1_HI"], consts[p+"_X_1_LO"],
			consts[p+"_Y_0_HI"], consts[p+"_Y_0_LO"], consts[p+"_Y_1_HI"], consts[p+"_Y_1_LO"],
		)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "// SPDX-License-Identifier: Apache-2.0\n")
	fmt.Fprintf(&b, "pragma solidity ^0.8.20;\n\n")
	fmt.Fprintf(&b, "import {SP1Bls12381Groth16Verifier} from %q;\n\n", importPath)
	fmt.Fprintf(&b, "/// @notice Production BLS12-381 verifying key constants inheriting the frozen SP1Bls12381Groth16Verifier.\n")
	fmt.Fprintf(&b, "contract %s is SP1Bls12381Groth16Verifier {\n", contractName)
	fmt.Fprintf(&b, "    function VERIFIER_HASH() public pure override returns (bytes32) {\n")
	fmt.Fprintf(&b, "        return 0x%x;\n", digest)
	fmt.Fprintf(&b, "    }\n\n")
	b.WriteString(g1("_alpha", "ALPHA"))
	b.WriteByte('\n')
	b.WriteString(g2("_betaNeg", "BETA_NEG"))
	b.WriteByte('\n')
	b.WriteString(g2("_gammaNeg", "GAMMA_NEG"))
	b.WriteByte('\n')
	b.WriteString(g2("_deltaNeg", "DELTA_NEG"))
	b.WriteByte('\n')
	b.WriteString(g1("_icConstant", "CONSTANT"))
	b.WriteByte('\n')
	b.WriteString(g1("_icPub0", "PUB_0"))
	b.WriteByte('\n')
	b.WriteString(g1("_icPub1", "PUB_1"))
	b.WriteByte('\n')
	b.WriteString(g1("_icPub2", "PUB_2"))
	b.WriteByte('\n')
	b.WriteString(g1("_icPub3", "PUB_3"))
	b.WriteByte('\n')
	b.WriteString(g1("_icPub4", "PUB_4"))
	b.WriteString("}\n")
	return b.String(), nil
}
