package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

// Pinned drand quicknet, scheme bls-unchained-g1-rfc9380.
// https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/info
const quicknetHash = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
const quicknetKey = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"

func quicknetTime(round uint64) (time.Time, error) {
	if round == 0 || round > 1<<32 {
		return time.Time{}, fmt.Errorf("invalid quicknet round")
	}
	return time.Unix(1692803367+3*int64(round-1), 0).UTC(), nil
}

func verifyQuicknet(round uint64, signature string) ([32]byte, error) {
	var zero [32]byte
	if _, err := quicknetTime(round); err != nil {
		return zero, err
	}
	var pub curve.G2Affine
	key, err := hex.DecodeString(quicknetKey)
	if err != nil {
		return zero, err
	}
	if n, err := pub.SetBytes(key); err != nil || n != len(key) || pub.IsInfinity() {
		return zero, fmt.Errorf("invalid pinned quicknet key")
	}
	var sig curve.G1Affine
	raw, err := hex.DecodeString(signature)
	if err != nil || len(raw) != 48 || hex.EncodeToString(raw) != signature {
		return zero, fmt.Errorf("expected canonical 48-byte quicknet signature")
	}
	if n, err := sig.SetBytes(raw); err != nil || n != 48 || sig.IsInfinity() || sig.Bytes() != [48]byte(raw) {
		return zero, fmt.Errorf("invalid quicknet signature point")
	}
	digest := sha256.Sum256(binary.BigEndian.AppendUint64(nil, round))
	msg, err := curve.HashToG1(digest[:], []byte("BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"))
	if err != nil {
		return zero, err
	}
	_, _, _, g2 := curve.Generators()
	sig.Neg(&sig)
	ok, err := curve.PairingCheck([]curve.G1Affine{msg, sig}, []curve.G2Affine{pub, g2})
	if err != nil || !ok {
		return zero, fmt.Errorf("drand quicknet signature does not match round %d", round)
	}
	return sha256.Sum256(raw), nil
}
