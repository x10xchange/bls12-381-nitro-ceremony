package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

type testCubicCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *testCubicCircuit) Define(api frontend.API) error {
	x3 := api.Mul(c.X, c.X, c.X)
	api.AssertIsEqual(c.Y, api.Add(x3, c.X, 5))
	return nil
}

type mockNSMBackend struct {
	lastUserData []byte
	lastNonce    []byte
	hwUsed       bool
}

type countingReader struct {
	r    io.Reader
	flag *bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	*c.flag = true
	return c.r.Read(p)
}

func (m *mockNSMBackend) Listen(_ string, _ uint32) (net.Listener, error) { return nil, nil }
func (m *mockNSMBackend) HardwareEntropy() io.Reader {
	return &countingReader{r: rand.Reader, flag: &m.hwUsed}
}
func (m *mockNSMBackend) IsHardwareNSM() bool { return true }
func (m *mockNSMBackend) Attest(userData, nonce []byte) ([]byte, error) {
	m.lastUserData = append([]byte(nil), userData...)
	m.lastNonce = append([]byte(nil), nonce...)
	// Deterministic synthetic CBOR marker for test verification.
	h := sha256.Sum256(append(append([]byte("mock-cose:"), userData...), nonce...))
	return h[:], nil
}
func (m *mockNSMBackend) Close() error { return nil }

func runPipeContribution(t *testing.T, srv *ceremonyServer, phase string, inputBytes []byte, r1csSHA string) (protocol.ResponseHeader, []byte) {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.handleConn(serverConn)
	}()

	nonce := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	extra := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, extra); err != nil {
		t.Fatalf("extra entropy: %v", err)
	}

	req := protocol.RequestHeader{
		Phase:           phase,
		PayloadBytes:    int64(len(inputBytes)),
		R1CSSHA256:      r1csSHA,
		NonceHex:        hex.EncodeToString(nonce),
		ExtraEntropyHex: hex.EncodeToString(extra),
	}

	writeErrCh := make(chan error, 1)
	go func() {
		if err := protocol.WriteFrame(clientConn, protocol.RequestMagic, &req); err != nil {
			writeErrCh <- err
			return
		}
		_, err := io.Copy(clientConn, bytes.NewReader(inputBytes))
		writeErrCh <- err
	}()

	var resp protocol.ResponseHeader
	if err := protocol.ReadFrame(clientConn, protocol.ResponseMagic, &resp); err != nil {
		t.Fatalf("read response frame: %v", err)
	}
	if resp.Status != "ok" {
		t.Fatalf("enclave returned error: %s", resp.Error)
	}
	outBytes, err := io.ReadAll(io.LimitReader(clientConn, resp.OutputBytes))
	if err != nil {
		t.Fatalf("read output stream: %v", err)
	}
	_ = clientConn.Close()

	if err := <-writeErrCh; err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handleConn: %v", err)
	}

	if int64(len(outBytes)) != resp.OutputBytes {
		t.Fatalf("output size mismatch: got %d, header %d", len(outBytes), resp.OutputBytes)
	}

	inSum := sha256.Sum256(inputBytes)
	outSum := sha256.Sum256(outBytes)
	if resp.InputSHA256 != hex.EncodeToString(inSum[:]) {
		t.Fatalf("input sha mismatch: resp=%s actual=%x", resp.InputSHA256, inSum)
	}
	if resp.OutputSHA256 != hex.EncodeToString(outSum[:]) {
		t.Fatalf("output sha mismatch: resp=%s actual=%x", resp.OutputSHA256, outSum)
	}

	rawUserData, err := base64.StdEncoding.DecodeString(resp.UserDataB64)
	if err != nil {
		t.Fatalf("decode user_data_b64: %v", err)
	}
	var ud protocol.AttestationUserData
	if err := json.Unmarshal(rawUserData, &ud); err != nil {
		t.Fatalf("unmarshal user_data: %v", err)
	}
	if ud.Protocol != protocol.ProtocolVersion || ud.Phase != phase ||
		ud.InputSHA256 != resp.InputSHA256 || ud.OutputSHA256 != resp.OutputSHA256 ||
		ud.R1CSSHA256 != r1csSHA || !ud.NSMHardwareRNG {
		t.Fatalf("unexpected attestation user_data: %+v", ud)
	}
	return resp, outBytes
}

func TestEndToEndEnclavePhase1AndPhase2Ceremony(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &testCubicCircuit{})
	if err != nil {
		t.Fatalf("compile circuit: %v", err)
	}
	r1csObj := ccs.(*cs.R1CS)
	var r1csBuf bytes.Buffer
	if _, err := r1csObj.WriteTo(&r1csBuf); err != nil {
		t.Fatalf("serialize r1cs: %v", err)
	}
	r1csSum := sha256.Sum256(r1csBuf.Bytes())
	r1csSHA := hex.EncodeToString(r1csSum[:])

	// Domain size N >= nbConstraints (power of 2)
	const N uint64 = 16

	backend := &mockNSMBackend{}
	srv := &ceremonyServer{backend: backend}

	// Phase 1: initialize + 1 enclave contribution + seal
	p1Init := mpcsetup.NewPhase1(N)
	var p1InitBuf bytes.Buffer
	if _, err := p1Init.WriteTo(&p1InitBuf); err != nil {
		t.Fatalf("write p1 init: %v", err)
	}
	_, p1OutBytes := runPipeContribution(t, srv, protocol.Phase1, p1InitBuf.Bytes(), "")
	if !backend.hwUsed {
		t.Fatal("expected hardware NSM RNG to be sampled during Phase 1")
	}

	var p1Contrib mpcsetup.Phase1
	if _, err := p1Contrib.ReadFrom(bytes.NewReader(p1OutBytes)); err != nil {
		t.Fatalf("read p1 contrib: %v", err)
	}
	if err := p1Init.Verify(&p1Contrib); err != nil {
		t.Fatalf("verify p1 contrib: %v", err)
	}
	srsCommons := p1Contrib.Seal([]byte("test-phase1-beacon"))

	// Phase 2: initialize + 2 sequential enclave contributions + verify + seal + prove/verify
	var p2Init mpcsetup.Phase2
	evals := p2Init.Initialize(r1csObj, &srsCommons)
	var p2InitBuf bytes.Buffer
	if _, err := p2Init.WriteTo(&p2InitBuf); err != nil {
		t.Fatalf("write p2 init: %v", err)
	}

	backend.hwUsed = false
	_, p2Step1Bytes := runPipeContribution(t, srv, protocol.Phase2, p2InitBuf.Bytes(), r1csSHA)
	if !backend.hwUsed {
		t.Fatal("expected hardware NSM RNG to be sampled during Phase 2 step 1")
	}
	var p2Step1 mpcsetup.Phase2
	if _, err := p2Step1.ReadFrom(bytes.NewReader(p2Step1Bytes)); err != nil {
		t.Fatalf("read p2 step 1: %v", err)
	}
	if err := p2Init.Verify(&p2Step1); err != nil {
		t.Fatalf("verify p2 step 1: %v", err)
	}

	_, p2Step2Bytes := runPipeContribution(t, srv, protocol.Phase2, p2Step1Bytes, r1csSHA)
	var p2Step2 mpcsetup.Phase2
	if _, err := p2Step2.ReadFrom(bytes.NewReader(p2Step2Bytes)); err != nil {
		t.Fatalf("read p2 step 2: %v", err)
	}
	if err := p2Step1.Verify(&p2Step2); err != nil {
		t.Fatalf("verify p2 step 2: %v", err)
	}

	// Seal into final proving and verifying keys and prove a real BLS12-381 witness!
	pk, vk := p2Step2.Seal(&srsCommons, &evals, []byte("test-phase2-beacon"))

	witness, err := frontend.NewWitness(&testCubicCircuit{X: 3, Y: 35}, ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatalf("new witness: %v", err)
	}
	proof, err := groth16.Prove(ccs, pk, witness)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}
	pubWitness, err := witness.Public()
	if err != nil {
		t.Fatalf("public witness: %v", err)
	}
	if err := groth16.Verify(proof, vk, pubWitness); err != nil {
		t.Fatalf("verify proof with ceremony keys: %v", err)
	}
}

func (*mockNSMBackend) ChainPolicy() (*protocol.Ceremony, string, string) { return nil, "", "" }
