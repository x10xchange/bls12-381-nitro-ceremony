package main

import (
	"encoding/binary"
	"fmt"
	"io"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

var evalsMagic = [8]byte{'B', 'L', 'S', 'E', 'V', '0', '0', '1'}

// WritePhase2Evaluations serializes mpcsetup.Phase2Evaluations deterministically
// so `init-phase2` and `seal-phase2` can run as separate steps without recomputing
// the expensive Lagrange FFTs over the 2^24 domain.
func WritePhase2Evaluations(w io.Writer, e *mpcsetup.Phase2Evaluations) error {
	if _, err := w.Write(evalsMagic[:]); err != nil {
		return err
	}
	enc := curve.NewEncoder(w)
	for _, v := range []any{
		e.G1.A,
		e.G1.B,
		e.G1.VKK,
		e.G2.B,
	} {
		if err := enc.Encode(v); err != nil {
			return fmt.Errorf("encode evals slice: %w", err)
		}
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(e.G1.CKK))); err != nil {
		return err
	}
	for i := range e.G1.CKK {
		if err := enc.Encode(e.G1.CKK[i]); err != nil {
			return fmt.Errorf("encode evals CKK[%d]: %w", i, err)
		}
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(e.PublicAndCommitmentCommitted))); err != nil {
		return err
	}
	for i := range e.PublicAndCommitmentCommitted {
		row := e.PublicAndCommitmentCommitted[i]
		if err := binary.Write(w, binary.BigEndian, uint32(len(row))); err != nil {
			return err
		}
		for _, idx := range row {
			if err := binary.Write(w, binary.BigEndian, int64(idx)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadPhase2Evaluations decodes a Phase2Evaluations file written by WritePhase2Evaluations.
func ReadPhase2Evaluations(r io.Reader) (*mpcsetup.Phase2Evaluations, error) {
	var magic [8]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, fmt.Errorf("read evals magic: %w", err)
	}
	if magic != evalsMagic {
		return nil, fmt.Errorf("invalid evals magic %q", string(magic[:]))
	}
	var e mpcsetup.Phase2Evaluations
	dec := curve.NewDecoder(r)
	for _, dst := range []any{
		&e.G1.A,
		&e.G1.B,
		&e.G1.VKK,
		&e.G2.B,
	} {
		if err := dec.Decode(dst); err != nil {
			return nil, fmt.Errorf("decode evals slice: %w", err)
		}
	}
	var ckkLen uint32
	if err := binary.Read(r, binary.BigEndian, &ckkLen); err != nil {
		return nil, err
	}
	e.G1.CKK = make([][]curve.G1Affine, ckkLen)
	for i := range e.G1.CKK {
		if err := dec.Decode(&e.G1.CKK[i]); err != nil {
			return nil, fmt.Errorf("decode evals CKK[%d]: %w", i, err)
		}
	}
	var pccLen uint32
	if err := binary.Read(r, binary.BigEndian, &pccLen); err != nil {
		return nil, err
	}
	e.PublicAndCommitmentCommitted = make([][]int, pccLen)
	for i := range e.PublicAndCommitmentCommitted {
		var rowLen uint32
		if err := binary.Read(r, binary.BigEndian, &rowLen); err != nil {
			return nil, err
		}
		row := make([]int, rowLen)
		for j := range row {
			var v int64
			if err := binary.Read(r, binary.BigEndian, &v); err != nil {
				return nil, err
			}
			row[j] = int(v)
		}
		e.PublicAndCommitmentCommitted[i] = row
	}
	return &e, nil
}
