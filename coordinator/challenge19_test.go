package main

import (
	"bytes"
	"fmt"
	"io"
	"math/big"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestAuthenticateBellmanPrefix(t *testing.T) {
	accumulator := func(power uint, header int) []byte {
		t.Helper()
		var b bytes.Buffer
		if err := writeBellmanAccumulatorForTest(&b, power, big.NewInt(13), big.NewInt(17), big.NewInt(19), header); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	source := accumulator(4, 64)
	expected := fmt.Sprintf("%x", blake2b.Sum512(source))
	var selected bytes.Buffer
	if err := authenticateBellmanPrefix(bytes.NewReader(source), &selected, 16, 4, expected); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(selected.Bytes(), accumulator(2, 0)) {
		t.Fatal("selected bytes differ from the five expected table prefixes")
	}

	changed := bytes.Clone(source)
	changed[64+7*bellmanG1UncompressedSize] ^= 1 // first point omitted from tau G1
	for name, bad := range map[string][]byte{
		"discarded point": changed,
		"truncated":       source[:len(source)-1],
		"trailing data":   append(bytes.Clone(source), 0),
	} {
		t.Run(name, func(t *testing.T) {
			if err := authenticateBellmanPrefix(bytes.NewReader(bad), io.Discard, 16, 4, expected); err == nil {
				t.Fatal("accepted invalid challenge")
			}
		})
	}
}
