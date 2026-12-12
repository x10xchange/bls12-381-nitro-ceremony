// Package kzgchain implements the bounded Filecoin continuation using the
// gnark-crypto KZG MPC wire format and update proofs. It never initializes
// a new trapdoor. The genesis has a null proof and a 32-byte zero parent.
package kzgchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	"github.com/consensys/gnark-crypto/parallel"
)

const (
	Domain     = 1 << 25
	Powers     = Domain + 3
	proofBytes = 48 + 96
	chunk      = 1 << 16
)

type State struct {
	proof  mpcsetup.UpdateProof
	powers []curve.G1Affine
	tau    curve.G2Affine
	parent [sha256.Size]byte
}

func Size(n int) int64 { return proofBytes + 8 + int64(n-1)*48 + 96 + sha256.Size }

// Genesis checks both source generators and all powers, not only the endpoints.
// The caller has already decoded every input with subgroup checks enabled.
func Genesis(g1 []curve.G1Affine, g2 []curve.G2Affine) (*State, error) {
	_, _, a, b := curve.Generators()
	if len(g1) < 4 || len(g1) > Powers || len(g2) != 2 || g1[0] != a || g2[0] != b {
		return nil, errors.New("invalid KZG generators or length")
	}
	s := &State{powers: g1, tau: g2[1]}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *State) validate() error {
	_, _, a, b := curve.Generators()
	if len(s.powers) < 4 || s.powers[0] != a || s.powers[1] == a || s.tau.IsInfinity() || s.tau == b {
		return errors.New("degenerate KZG parameters")
	}
	for i := range s.powers {
		if s.powers[i].IsInfinity() {
			return fmt.Errorf("infinity at power %d", i)
		}
	}
	return mpcsetup.SameRatioMany(s.powers, []curve.G2Affine{b, s.tau})
}

func (s *State) WriteTo(w io.Writer) (int64, error) {
	n, err := s.proof.WriteTo(w)
	if err != nil {
		return n, err
	}
	write := func(buf []byte) error {
		m, e := w.Write(buf)
		n += int64(m)
		if e == nil && m != len(buf) {
			return io.ErrShortWrite
		}
		return e
	}
	if err = write(binary.BigEndian.AppendUint64(nil, uint64(len(s.powers)))); err != nil {
		return n, err
	}
	buf := make([]byte, 48*min(chunk, len(s.powers)-1))
	for lo := 1; lo < len(s.powers); lo += chunk {
		count := min(chunk, len(s.powers)-lo)
		parallel.Execute(count, func(start, end int) {
			for i := start; i < end; i++ {
				b := s.powers[lo+i].Bytes()
				copy(buf[i*48:], b[:])
			}
		})
		if err = write(buf[:count*48]); err != nil {
			return n, err
		}
	}
	b := s.tau.Bytes()
	if err = write(b[:]); err != nil {
		return n, err
	}
	err = write(s.parent[:])
	return n, err
}

func (s *State) Digest() [32]byte {
	h := sha256.New()
	if _, err := s.WriteTo(h); err != nil {
		panic(err)
	}
	return [32]byte(h.Sum(nil))
}

// Read expects exactly the externally selected size. Do not let the wire
// length control allocation. The production callers only pass Powers.
func Read(r io.Reader, n int) (*State, error) {
	if n < 4 || n > Powers {
		return nil, errors.New("invalid expected length")
	}
	var head [proofBytes + 8]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint64(head[proofBytes:]) != uint64(n) {
		return nil, errors.New("KZG power count mismatch")
	}
	s := new(State)
	if _, err := s.proof.ReadFrom(bytes.NewReader(head[:proofBytes])); err != nil {
		return nil, err
	}
	var enc bytes.Buffer
	if _, err := s.proof.WriteTo(&enc); err != nil || !bytes.Equal(enc.Bytes(), head[:proofBytes]) {
		return nil, errors.New("noncanonical update proof")
	}
	_, _, gen, _ := curve.Generators()
	s.powers = make([]curve.G1Affine, n)
	s.powers[0] = gen
	buf := make([]byte, 48*min(chunk, n-1))
	for lo := 1; lo < n; lo += chunk {
		count := min(chunk, n-lo)
		if _, err := io.ReadFull(r, buf[:48*count]); err != nil {
			return nil, err
		}
		var once sync.Once
		var first error
		parallel.Execute(count, func(start, end int) {
			for i := start; i < end; i++ {
				p := &s.powers[lo+i]
				if size, err := p.SetBytes(buf[i*48 : (i+1)*48]); err != nil || size != 48 || p.IsInfinity() {
					once.Do(func() { first = fmt.Errorf("invalid KZG power %d", lo+i) })
					return
				}
			}
		})
		if first != nil {
			return nil, first
		}
	}
	var tail [96 + sha256.Size]byte
	if _, err := io.ReadFull(r, tail[:]); err != nil {
		return nil, err
	}
	if size, err := s.tau.SetBytes(tail[:96]); err != nil || size != 96 || s.tau.IsInfinity() {
		return nil, errors.New("invalid KZG tau G2")
	}
	copy(s.parent[:], tail[96:])
	if _, err := io.ReadFull(r, tail[:1]); err != io.EOF {
		return nil, errors.New("trailing KZG data")
	}
	return s, nil
}
