package kzgchain

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
)

func genesis(t *testing.T, n int) *State {
	t.Helper()
	s, err := kzg.NewSRS(uint64(n), big.NewInt(37))
	if err != nil {
		t.Fatal(err)
	}
	st, err := Genesis(s.Pk.G1, s.Vk.G2[:])
	if err != nil {
		t.Fatal(err)
	}
	return st
}
func encoded(t *testing.T, s *State) []byte {
	t.Helper()
	var b bytes.Buffer
	n, err := s.WriteTo(&b)
	if err != nil || n != Size(len(s.powers)) || n != int64(b.Len()) {
		t.Fatal(err, n)
	}
	return b.Bytes()
}
func decode(t *testing.T, raw []byte, n int) *State {
	t.Helper()
	s, err := Read(bytes.NewReader(raw), n)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func stock(t *testing.T, s *State) *kzg.MpcSetup {
	t.Helper()
	var g kzg.MpcSetup
	r := bytes.NewReader(encoded(t, s))
	if _, err := g.ReadFrom(r); err != nil || r.Len() != 0 {
		t.Fatal(err, r.Len())
	}
	return &g
}

func TestSingleContributionAndStockReplay(t *testing.T) {
	const n = 67
	prev := genesis(t, n)
	next := decode(t, encoded(t, prev), n)
	if err := next.Contribute(); err != nil {
		t.Fatal(err)
	}
	next = decode(t, encoded(t, next), n)
	if err := prev.Verify(next); err != nil {
		t.Fatal(err)
	}
	g := stock(t, next)
	if err := stock(t, prev).Verify(g); err != nil {
		t.Fatal(err)
	}

	// A separate stock update starts from the same original genesis.
	other := stock(t, prev)
	other.Contribute()
	var buf bytes.Buffer
	if _, err := other.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	if err := prev.Verify(decode(t, buf.Bytes(), n)); err != nil {
		t.Fatal(err)
	}

	beacon := [32]byte{17}
	expected := g.Seal(beacon[:])
	got, err := next.Seal(beacon)
	if err != nil {
		t.Fatal(err)
	}
	var x, y bytes.Buffer
	if _, err = got.WriteRawTo(&x); err != nil {
		t.Fatal(err)
	}
	if _, err = expected.WriteRawTo(&y); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x.Bytes(), y.Bytes()) {
		t.Fatal("canonical SRS differs from gnark-crypto")
	}
}

func TestRejectInvalidState(t *testing.T) {
	const n = 19
	before := genesis(t, n)
	after := decode(t, encoded(t, before), n)
	if err := after.Contribute(); err != nil {
		t.Fatal(err)
	}
	raw := encoded(t, after)
	huge := bytes.Clone(raw)
	binary.BigEndian.PutUint64(huge[proofBytes:], ^uint64(0))
	infinity := bytes.Clone(raw)
	clear(infinity[proofBytes+8 : proofBytes+8+48])
	infinity[proofBytes+8] = 0xc0
	for _, v := range [][]byte{huge, infinity, raw[:len(raw)-1], append(bytes.Clone(raw), 1)} {
		if _, err := Read(bytes.NewReader(v), n); err == nil {
			t.Fatal("invalid encoding accepted")
		}
	}
	for name, change := range map[string]func(*State){
		"middle":    func(s *State) { s.powers[8] = s.powers[9] },
		"last":      func(s *State) { s.powers[n-1] = s.powers[n-2] },
		"challenge": func(s *State) { s.parent[0] ^= 1 },
		"proof":     func(s *State) { s.proof = before.proof },
		"tau":       func(s *State) { s.tau = before.tau },
	} {
		t.Run(name, func(t *testing.T) {
			s := decode(t, raw, n)
			change(s)
			if before.Verify(s) == nil {
				t.Fatal("invalid transition accepted")
			}
		})
	}
}
