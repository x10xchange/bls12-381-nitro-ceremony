package main

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

const (
	// Bellman/Zcash/Filecoin Powers of Tau accumulator layout constants (BLS12-381):
	//   [0..64)                                      : 64-byte BLAKE2b hash of previous file (present in response/challenge files)
	//   tau_powers_g1       : (2*sourceN - 1) * 96 B (uncompressed G1)
	//   tau_powers_g2       : sourceN         * 192 B (uncompressed G2)
	//   alpha_tau_powers_g1 : sourceN         * 96 B (uncompressed G1)
	//   beta_tau_powers_g1  : sourceN         * 96 B (uncompressed G1)
	//   beta_g2             : 1               * 192 B (uncompressed G2)
	bellmanG1UncompressedSize = 96
	bellmanG2UncompressedSize = 192
)

type rangeSource interface {
	ReadRange(offset, length int64) (io.ReadCloser, error)
	Close() error
}

type fileRangeSource struct {
	f *os.File
}

func (s *fileRangeSource) ReadRange(offset, length int64) (io.ReadCloser, error) {
	return io.NopCloser(io.NewSectionReader(s.f, offset, length)), nil
}

func (s *fileRangeSource) Close() error { return s.f.Close() }

type httpRangeSource struct {
	url    string
	client *http.Client
}

func (s *httpRangeSource) ReadRange(offset, length int64) (io.ReadCloser, error) {
	req, err := http.NewRequest(http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusPartialContent {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("expected HTTP 206 Partial Content for range %d-%d, got %d", offset, offset+length-1, resp.StatusCode)
	}
	return resp.Body, nil
}

func (s *httpRangeSource) Close() error { return nil }

func openRangeSource(source string) (rangeSource, error) {
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		return &httpRangeSource{url: source, client: &http.Client{}}, nil
	}
	f, err := os.Open(source)
	if err != nil {
		return nil, err
	}
	return &fileRangeSource{f: f}, nil
}

// ImportBellmanPhase1 reads the exact monomial-basis slices needed for targetPower
// (e.g. 24 -> N = 2^24) from a Zcash/Filecoin powersoftau accumulator of size
// sourcePower (e.g. 27 -> 2^27), validating every point's curve + prime-order
// subgroup membership and verifying pairing consistency across all 5 tables.
//
// headerBytes is typically 64 for Filecoin/Zcash `challenge` / `response` files
// (which start with a 64-byte BLAKE2b hash) or 0 for raw accumulators without a header.
func ImportBellmanPhase1(source string, sourcePower, targetPower uint, headerBytes int64) (*mpcsetup.SrsCommons, error) {
	if targetPower == 0 || targetPower > sourcePower || sourcePower > 28 {
		return nil, fmt.Errorf("invalid powers: sourcePower=%d targetPower=%d", sourcePower, targetPower)
	}
	src, err := openRangeSource(source)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	return importBellmanRanges(src, sourcePower, targetPower, headerBytes)
}

func importBellmanRanges(src rangeSource, sourcePower, targetPower uint, headerBytes int64) (*mpcsetup.SrsCommons, error) {
	sourceN := int64(1) << sourcePower
	targetN := int64(1) << targetPower

	offTauG1 := headerBytes
	offTauG2 := offTauG1 + (2*sourceN-1)*bellmanG1UncompressedSize
	offAlphaG1 := offTauG2 + sourceN*bellmanG2UncompressedSize
	offBetaG1 := offAlphaG1 + sourceN*bellmanG1UncompressedSize
	offBetaG2 := offBetaG1 + sourceN*bellmanG1UncompressedSize

	var commons mpcsetup.SrsCommons
	var errLoad error

	if commons.G1.Tau, errLoad = readUncompressedG1Slice(src, offTauG1, 2*targetN-1); errLoad != nil {
		return nil, fmt.Errorf("read tau_powers_g1: %w", errLoad)
	}
	if commons.G2.Tau, errLoad = readUncompressedG2Slice(src, offTauG2, targetN); errLoad != nil {
		return nil, fmt.Errorf("read tau_powers_g2: %w", errLoad)
	}
	if commons.G1.AlphaTau, errLoad = readUncompressedG1Slice(src, offAlphaG1, targetN); errLoad != nil {
		return nil, fmt.Errorf("read alpha_tau_powers_g1: %w", errLoad)
	}
	if commons.G1.BetaTau, errLoad = readUncompressedG1Slice(src, offBetaG1, targetN); errLoad != nil {
		return nil, fmt.Errorf("read beta_tau_powers_g1: %w", errLoad)
	}
	betaG2Slice, errLoad := readUncompressedG2Slice(src, offBetaG2, 1)
	if errLoad != nil {
		return nil, fmt.Errorf("read beta_g2: %w", errLoad)
	}
	commons.G2.Beta = betaG2Slice[0]

	if err := VerifySrsCommons(&commons); err != nil {
		return nil, fmt.Errorf("SRS pairing consistency check failed: %w", err)
	}
	return &commons, nil
}

func readUncompressedG1Slice(src rangeSource, offset, count int64) ([]curve.G1Affine, error) {
	rc, err := src.ReadRange(offset, count*bellmanG1UncompressedSize)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	out := make([]curve.G1Affine, count)
	const batchPoints = 4096
	raw := make([]byte, batchPoints*bellmanG1UncompressedSize)
	workers := runtime.NumCPU()

	var idx int64
	for idx < count {
		n := count - idx
		if n > batchPoints {
			n = batchPoints
		}
		chunk := raw[:n*bellmanG1UncompressedSize]
		if _, err := io.ReadFull(rc, chunk); err != nil {
			return nil, fmt.Errorf("point %d: %w", idx, err)
		}
		if err := decodeG1Chunk(chunk, out[idx:idx+n], workers); err != nil {
			return nil, fmt.Errorf("offset %d: %w", idx, err)
		}
		idx += n
	}
	return out, nil
}

func decodeG1Chunk(chunk []byte, dst []curve.G1Affine, workers int) error {
	n := len(dst)
	if workers > n {
		workers = n
	}
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		start := w * n / workers
		end := (w + 1) * n / workers
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for i := start; i < end; i++ {
				b := chunk[i*bellmanG1UncompressedSize : (i+1)*bellmanG1UncompressedSize]
				if used, err := dst[i].SetBytes(b); err != nil || used != len(b) {
					errCh <- fmt.Errorf("G1[%d] invalid encoding or subgroup (consumed %d bytes): %v", i, used, err)
					return
				}
			}
		}(start, end)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	return nil
}

func readUncompressedG2Slice(src rangeSource, offset, count int64) ([]curve.G2Affine, error) {
	rc, err := src.ReadRange(offset, count*bellmanG2UncompressedSize)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	out := make([]curve.G2Affine, count)
	const batchPoints = 2048
	raw := make([]byte, batchPoints*bellmanG2UncompressedSize)
	workers := runtime.NumCPU()

	var idx int64
	for idx < count {
		n := count - idx
		if n > batchPoints {
			n = batchPoints
		}
		chunk := raw[:n*bellmanG2UncompressedSize]
		if _, err := io.ReadFull(rc, chunk); err != nil {
			return nil, fmt.Errorf("point %d: %w", idx, err)
		}
		if err := decodeG2Chunk(chunk, out[idx:idx+n], workers); err != nil {
			return nil, fmt.Errorf("offset %d: %w", idx, err)
		}
		idx += n
	}
	return out, nil
}

func decodeG2Chunk(chunk []byte, dst []curve.G2Affine, workers int) error {
	n := len(dst)
	if workers > n {
		workers = n
	}
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		start := w * n / workers
		end := (w + 1) * n / workers
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for i := start; i < end; i++ {
				b := chunk[i*bellmanG2UncompressedSize : (i+1)*bellmanG2UncompressedSize]
				if used, err := dst[i].SetBytes(b); err != nil || used != len(b) {
					errCh <- fmt.Errorf("G2[%d] invalid encoding or subgroup (consumed %d bytes): %v", i, used, err)
					return
				}
			}
		}(start, end)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	return nil
}

// VerifySrsCommons performs cryptographic well-formedness and randomized
// batch-pairing consistency checks on an imported SrsCommons:
//  1. Generators match canonical BLS12-381 G1/G2 generators and key points are non-zero.
//  2. Same-ratio checks across Tau G1, Tau G2, AlphaTau G1, and BetaTau G1 using
//     random linear combinations (Schwartz-Zippel soundness ~2^-255).
func VerifySrsCommons(c *mpcsetup.SrsCommons) error {
	n := len(c.G2.Tau)
	if n < 2 || len(c.G1.Tau) != 2*n-1 || len(c.G1.AlphaTau) != n || len(c.G1.BetaTau) != n {
		return fmt.Errorf("inconsistent SRS lengths: tauG1=%d tauG2=%d alpha=%d beta=%d",
			len(c.G1.Tau), len(c.G2.Tau), len(c.G1.AlphaTau), len(c.G1.BetaTau))
	}
	_, _, g1Gen, g2Gen := curve.Generators()
	if !c.G1.Tau[0].Equal(&g1Gen) {
		return fmt.Errorf("G1.Tau[0] is not canonical BLS12-381 G1 generator")
	}
	if !c.G2.Tau[0].Equal(&g2Gen) {
		return fmt.Errorf("G2.Tau[0] is not canonical BLS12-381 G2 generator")
	}
	if c.G1.Tau[1].IsInfinity() || c.G2.Tau[1].IsInfinity() || c.G1.AlphaTau[0].IsInfinity() || c.G1.BetaTau[0].IsInfinity() || c.G2.Beta.IsInfinity() {
		return fmt.Errorf("degenerate infinity point in SRS base elements")
	}

	// Check 1: e(TauG1[1], g2) == e(g1, TauG2[1])
	if err := checkSameRatio(c.G1.Tau[1], g1Gen, g2Gen, c.G2.Tau[1], "tau G1 vs G2"); err != nil {
		return err
	}
	// Check 2: e(BetaTau[0], g2) == e(g1, BetaG2)
	if err := checkSameRatio(c.G1.BetaTau[0], g1Gen, g2Gen, c.G2.Beta, "beta G1 vs G2"); err != nil {
		return err
	}

	// Check 3: Random linear combination for TauG1 powers:
	// sum_i r_i * TauG1[i+1] vs sum_i r_i * TauG1[i] with ratio TauG2[1] / g2.
	if err := checkPowerChainG1(c.G1.Tau, g2Gen, c.G2.Tau[1], "G1.Tau"); err != nil {
		return err
	}
	// Check 4: AlphaTau power chain: e(sum r_i AlphaTau[i+1], g2) == e(sum r_i AlphaTau[i], TauG2[1])
	if err := checkPowerChainG1(c.G1.AlphaTau, g2Gen, c.G2.Tau[1], "G1.AlphaTau"); err != nil {
		return err
	}
	// Check 5: BetaTau power chain: e(sum r_i BetaTau[i+1], g2) == e(sum r_i BetaTau[i], TauG2[1])
	if err := checkPowerChainG1(c.G1.BetaTau, g2Gen, c.G2.Tau[1], "G1.BetaTau"); err != nil {
		return err
	}
	// Check 6: TauG2 power chain: e(TauG1[1], sum r_i TauG2[i]) == e(g1, sum r_i TauG2[i+1])
	if err := checkPowerChainG2(c.G2.Tau, g1Gen, c.G1.Tau[1], "G2.Tau"); err != nil {
		return err
	}
	return nil
}

func randomScalars(n int) ([]fr.Element, error) {
	scalars := make([]fr.Element, n)
	// Generate one random 255-bit seed r and use powers r^i (Fiat-Shamir / Schwartz-Zippel),
	// which avoids millions of syscalls while keeping soundness <= n / |Fr| (~2^-230 for n=2^25).
	var r fr.Element
	var buf [32]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return nil, err
	}
	r.SetBytes(buf[:])
	if r.IsZero() {
		r.SetOne()
	}
	scalars[0].SetOne()
	for i := 1; i < n; i++ {
		scalars[i].Mul(&scalars[i-1], &r)
	}
	return scalars, nil
}

func checkPowerChainG1(pts []curve.G1Affine, g2Gen, tauG2 curve.G2Affine, label string) error {
	m := len(pts) - 1
	scalars, err := randomScalars(m)
	if err != nil {
		return err
	}
	var lhs, rhs curve.G1Affine
	if _, err := lhs.MultiExp(pts[1:], scalars, ecc.MultiExpConfig{}); err != nil {
		return fmt.Errorf("%s lhs msm: %w", label, err)
	}
	if _, err := rhs.MultiExp(pts[:m], scalars, ecc.MultiExpConfig{}); err != nil {
		return fmt.Errorf("%s rhs msm: %w", label, err)
	}
	return checkSameRatio(lhs, rhs, g2Gen, tauG2, label)
}

func checkPowerChainG2(pts []curve.G2Affine, g1Gen, tauG1 curve.G1Affine, label string) error {
	m := len(pts) - 1
	scalars, err := randomScalars(m)
	if err != nil {
		return err
	}
	var lhs, rhs curve.G2Affine
	if _, err := lhs.MultiExp(pts[1:], scalars, ecc.MultiExpConfig{}); err != nil {
		return fmt.Errorf("%s lhs msm: %w", label, err)
	}
	if _, err := rhs.MultiExp(pts[:m], scalars, ecc.MultiExpConfig{}); err != nil {
		return fmt.Errorf("%s rhs msm: %w", label, err)
	}
	return checkSameRatio(g1Gen, tauG1, lhs, rhs, label)
}

// checkSameRatio verifies e(p1, q1) == e(p2, q2) via multi-pairing e(p1, q1) * e(-p2, q2) == 1.
func checkSameRatio(p1, p2 curve.G1Affine, q1, q2 curve.G2Affine, label string) error {
	var negP2 curve.G1Affine
	negP2.Neg(&p2)
	ok, err := curve.PairingCheck(
		[]curve.G1Affine{p1, negP2},
		[]curve.G2Affine{q1, q2},
	)
	if err != nil {
		return fmt.Errorf("%s pairing error: %w", label, err)
	}
	if !ok {
		return fmt.Errorf("%s pairing check failed", label)
	}
	return nil
}

// Helper used in tests to synthesize a valid Bellman-format monomial accumulator.
func writeBellmanAccumulatorForTest(w io.Writer, power uint, tau, alpha, beta *big.Int, headerBytes int) error {
	if headerBytes > 0 {
		if _, err := w.Write(make([]byte, headerBytes)); err != nil {
			return err
		}
	}
	n := int64(1) << power
	_, _, g1Gen, g2Gen := curve.Generators()

	var tauFr, alphaFr, betaFr fr.Element
	tauFr.SetBigInt(tau)
	alphaFr.SetBigInt(alpha)
	betaFr.SetBigInt(beta)

	pow := make([]fr.Element, 2*n-1)
	pow[0].SetOne()
	for i := int64(1); i < 2*n-1; i++ {
		pow[i].Mul(&pow[i-1], &tauFr)
	}

	var bi big.Int
	var g1 curve.G1Affine
	var g2 curve.G2Affine

	// 1. tau_powers_g1 (2N-1)
	for i := int64(0); i < 2*n-1; i++ {
		pow[i].BigInt(&bi)
		g1.ScalarMultiplication(&g1Gen, &bi)
		raw := g1.RawBytes()
		if _, err := w.Write(raw[:]); err != nil {
			return err
		}
	}
	// 2. tau_powers_g2 (N)
	for i := int64(0); i < n; i++ {
		pow[i].BigInt(&bi)
		g2.ScalarMultiplication(&g2Gen, &bi)
		raw := g2.RawBytes()
		if _, err := w.Write(raw[:]); err != nil {
			return err
		}
	}
	// 3. alpha_tau_powers_g1 (N)
	for i := int64(0); i < n; i++ {
		var t fr.Element
		t.Mul(&alphaFr, &pow[i])
		t.BigInt(&bi)
		g1.ScalarMultiplication(&g1Gen, &bi)
		raw := g1.RawBytes()
		if _, err := w.Write(raw[:]); err != nil {
			return err
		}
	}
	// 4. beta_tau_powers_g1 (N)
	for i := int64(0); i < n; i++ {
		var t fr.Element
		t.Mul(&betaFr, &pow[i])
		t.BigInt(&bi)
		g1.ScalarMultiplication(&g1Gen, &bi)
		raw := g1.RawBytes()
		if _, err := w.Write(raw[:]); err != nil {
			return err
		}
	}
	// 5. beta_g2 (1)
	betaFr.BigInt(&bi)
	g2.ScalarMultiplication(&g2Gen, &bi)
	raw := g2.RawBytes()
	_, err := w.Write(raw[:])
	return err
}
