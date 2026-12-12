package kzgchain

import (
	"errors"
	"math/big"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	"github.com/consensys/gnark-crypto/parallel"
)

// Match the domain separator, proof and exact predecessor binding in
// gnark-crypto kzg.MpcSetup. The signed Nitro policy separately identifies
// the continuation, its step, genesis, parent host and image.
const dst = "KZG Setup"

// UpdateMonomialsG1 is serial upstream. Give each worker its own starting
// power and disjoint range, leaving the canonical generator untouched.
func (s *State) scale(x fr.Element) {
	parallel.Execute(len(s.powers)-1, func(start, end int) {
		var power fr.Element
		var scalar big.Int
		power.Exp(x, big.NewInt(int64(start+1)))
		for i := start + 1; i <= end; i++ {
			power.BigInt(&scalar)
			s.powers[i].ScalarMultiplication(&s.powers[i], &scalar)
			power.Mul(&power, &x)
		}
		power.SetZero()
		clear(scalar.Bits())
	})
}

// Contribute is called only after the authenticated input has been consumed,
// with the enclave entropy mixer installed. Never serialize the scalar.
func (s *State) Contribute() error {
	s.parent = s.Digest()
	var x fr.Element
	defer x.SetZero()
	if _, err := x.SetRandom(); err != nil {
		return err
	}
	if x.IsZero() || x.IsOne() {
		return errors.New("degenerate KZG contribution")
	}
	s.proof = mpcsetup.UpdateValues(&x, append([]byte(dst), s.parent[:]...), 0, &s.tau)
	s.scale(x)
	return nil
}

// Verify expects subgroup-checked states and a previously validated predecessor.
func (s *State) Verify(next *State) error {
	if len(s.powers) != len(next.powers) || s.Digest() != next.parent {
		return errors.New("KZG predecessor mismatch")
	}
	if s.tau == next.tau {
		return errors.New("unchanged KZG tau")
	}
	if err := next.proof.Verify(append([]byte(dst), next.parent[:]...), 0,
		mpcsetup.ValueUpdate{Previous: s.powers[1], Next: next.powers[1]},
		mpcsetup.ValueUpdate{Previous: s.tau, Next: next.tau}); err != nil {
		return err
	}
	return next.validate()
}

// Seal consumes this state. As in kzg.MpcSetup.Seal, the beacon is public and
// deterministic and is never counted as a secret contribution.
func (s *State) Seal(beacon [32]byte) (*kzg.SRS, error) {
	tip := s.Digest()
	x := mpcsetup.BeaconContributions(tip[:], []byte(dst), beacon[:], 1)[0]
	var scalar big.Int
	s.tau.ScalarMultiplication(&s.tau, x.BigInt(&scalar))
	s.scale(x)
	if err := s.validate(); err != nil {
		return nil, err
	}
	_, _, g1, g2 := curve.Generators()
	out := new(kzg.SRS)
	out.Pk.G1 = s.powers
	out.Vk.G1 = g1
	out.Vk.G2 = [2]curve.G2Affine{g2, s.tau}
	for i := range out.Vk.G2 {
		out.Vk.Lines[i] = curve.PrecomputeLines(out.Vk.G2[i])
	}
	return out, nil
}
