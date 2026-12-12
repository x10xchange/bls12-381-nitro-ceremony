package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/kzgchain"
	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

const ioBufSize = 4 << 20 // 4 MiB buffered file/socket I/O

type ContributionReceipt struct {
	TimestampUTC       string `json:"timestamp_utc"`
	Mode               string `json:"mode"` // "nitro-enclave" | "local"
	Phase              string `json:"phase"`
	ContributorLabel   string `json:"contributor_label,omitempty"`
	R1CSSHA256         string `json:"r1cs_sha256,omitempty"`
	InputPath          string `json:"input_path"`
	InputSHA256        string `json:"input_sha256"`
	OutputPath         string `json:"output_path"`
	OutputSHA256       string `json:"output_sha256"`
	OutputBytes        int64  `json:"output_bytes"`
	NonceHex           string `json:"nonce_hex,omitempty"`
	AttestationPath    string `json:"attestation_path,omitempty"`
	AttestationSHA256  string `json:"attestation_sha256,omitempty"`
	UserDataB64        string `json:"user_data_b64,omitempty"`
	TransitionVerified bool   `json:"transition_verified"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "verify-kzg-pin":
		err = cmdVerifyKZGPin(args)
	case "verify-kzg-evidence":
		err = verifyKZGAudit(args, os.Stdout, true)
	case "verify-kzg-attestation":
		err = cmdVerifyKZGAttestation(args, os.Stdout)
	case "lock-kzg", "seal-kzg", "verify-kzg":
		err = cmdKZGRelease(sub, args)
	case "init-kzg":
		err = cmdInitKZG(args)
	case "import-filecoin-challenge19":
		err = cmdImportChallenge19(args)
	case "import-filecoin-phase1":
		err = cmdImportFilecoinPhase1(args)
	case "init-phase1":
		err = cmdInitPhase1(args)
	case "seal-phase1":
		err = cmdSealPhase1(args)
	case "init-phase2":
		err = cmdInitPhase2(args)
	case "contribute-enclave":
		err = cmdContributeEnclave(args)
	case "contribute-local":
		err = cmdContributeLocal(args)
	case "verify-chain":
		err = cmdVerifyChain(args)
	case "verify-transcript":
		err = cmdVerifyTranscript(args)
	case "seal-phase2":
		err = cmdSealPhase2(args)
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error (%s): %v\n", sub, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: ceremony-cli <command> [flags]

Commands:
  init-kzg                 Derive verified KZG genesis from complete Filecoin challenge_19
  lock-kzg                 Commit one Nitro output and a future drand quicknet round
  seal-kzg                 Replay from Filecoin, verify drand and derive PLONK keys
  verify-kzg-pin           Check the committed KZG image and policy before launch
  verify-kzg-evidence      Check production Git pin, Nitro evidence and RFC 3161 lock timestamp
  verify-kzg-attestation   Authenticate the locked Nitro contribution and its state files offline
  verify-kzg               Recompute the KZG release and compare all artifacts
  import-filecoin-challenge19  Authenticate the final Filecoin challenge and derive the frozen circuit's SRS
  import-filecoin-phase1       Generic Bellman import with mathematical checks only by default
  init-phase1              Initialize a native gnark Phase 1 state (power of 2)
  seal-phase1              Seal a native gnark Phase 1 chain with a public beacon into SrsCommons
  init-phase2              Initialize Phase 2 state + evaluations from r1cs.bin and SrsCommons
  contribute-enclave       Stream Groth16 or KZG into AWS Nitro Enclave over AF_VSOCK, verify & save attestation
  contribute-local         Perform a local/air-gapped Phase 1 or Phase 2 contribution and verify transition
  verify-chain             Verify mathematical continuity of Groth16 or KZG states
  verify-transcript        Independently replay Phase 2 and check the released proving and verifying keys
  seal-phase2              Apply public randomness beacon, emit pk.bin, vk.bin, and Solidity VK contract

Note: To compile the frozen SP1 BLS12-381 wrap circuit into r1cs.bin on the SP1 build host,
use sp1-r1cs/ (requires git submodule update --init sp1 + CGO + libsp1_recursion_gnark_ffi).`)
}

func cmdImportFilecoinPhase1(args []string) error {
	fs := flag.NewFlagSet("import-filecoin-phase1", flag.ExitOnError)
	source := fs.String("source", "", "Local path or HTTP(S) URL of Bellman/Filecoin monomial Phase 1 accumulator")
	sourcePower := fs.Uint("source-power", 27, "Power of 2 of source accumulator (Filecoin challenge_19 = 27)")
	targetPower := fs.Uint("target-power", 24, "Target power of 2 for our circuit (SP1 BLS12-381 wrap = 24)")
	headerBytes := fs.Int64("header-bytes", 64, "Leading header bytes in source accumulator (64 for Zcash/Filecoin response/challenge)")
	expectedSHA512 := fs.String("expected-sha512", "", "Optional expected SHA-512 hex digest (verified for local files)")
	outPath := fs.String("out", "phase1_srs.bin", "Output gnark SrsCommons path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *source == "" {
		return fmt.Errorf("--source is required")
	}
	if *expectedSHA512 != "" {
		if _, err := os.Stat(*source); err != nil {
			return fmt.Errorf("--expected-sha512 requires a local file source: %w", err)
		}
		got, err := fileSHA512(*source)
		if err != nil {
			return err
		}
		if got != *expectedSHA512 {
			return fmt.Errorf("source SHA-512 mismatch: got %s, expected %s", got, *expectedSHA512)
		}
	}

	commons, err := ImportBellmanPhase1(*source, *sourcePower, *targetPower, *headerBytes)
	if err != nil {
		return err
	}
	sha, nBytes, err := writeWriterToFile(*outPath, commons)
	if err != nil {
		return err
	}
	fmt.Printf("imported verified Phase 1 SrsCommons: path=%s domain=2^%d bytes=%d sha256=%s\n",
		*outPath, *targetPower, nBytes, sha)
	return nil
}

func cmdInitPhase1(args []string) error {
	fs := flag.NewFlagSet("init-phase1", flag.ExitOnError)
	power := fs.Uint("power", 24, "FFT domain power of 2 (e.g. 24 for 2^24)")
	outPath := fs.String("out", "phase1_0000.bin", "Output Phase 1 state path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *power == 0 || *power > 28 {
		return fmt.Errorf("invalid power %d", *power)
	}
	p1 := mpcsetup.NewPhase1(uint64(1) << *power)
	sha, nBytes, err := writeWriterToFile(*outPath, p1)
	if err != nil {
		return err
	}
	fmt.Printf("initialized phase1: path=%s domain=2^%d bytes=%d sha256=%s\n", *outPath, *power, nBytes, sha)
	return nil
}

func cmdSealPhase1(args []string) error {
	fs := flag.NewFlagSet("seal-phase1", flag.ExitOnError)
	inPath := fs.String("in", "", "Final Phase 1 contribution file")
	beaconHex := fs.String("beacon-hex", "", "Public randomness beacon hex (e.g. drand / future ETH block hash)")
	outPath := fs.String("out", "phase1_srs.bin", "Output SrsCommons path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" || *beaconHex == "" {
		return fmt.Errorf("--in and --beacon-hex are required")
	}
	beacon, err := hex.DecodeString(*beaconHex)
	if err != nil || len(beacon) < 16 {
		return fmt.Errorf("--beacon-hex must be valid hex of at least 16 bytes")
	}
	var p1 mpcsetup.Phase1
	if _, err := readReaderFromFile(*inPath, &p1); err != nil {
		return err
	}
	srs := p1.Seal(beacon)
	if err := VerifySrsCommons(&srs); err != nil {
		return fmt.Errorf("sealed SrsCommons failed self-check: %w", err)
	}
	sha, nBytes, err := writeWriterToFile(*outPath, &srs)
	if err != nil {
		return err
	}
	fmt.Printf("sealed phase1 SrsCommons: path=%s bytes=%d sha256=%s\n", *outPath, nBytes, sha)
	return nil
}

func cmdInitPhase2(args []string) error {
	fs := flag.NewFlagSet("init-phase2", flag.ExitOnError)
	r1csPath := fs.String("r1cs", "", "Compiled r1cs.bin path")
	srsPath := fs.String("srs", "", "Finalized SrsCommons path")
	outPhase2 := fs.String("out-phase2", "phase2_0000.bin", "Output initial Phase 2 state path")
	outEvals := fs.String("out-evals", "phase2_evals.bin", "Output Phase 2 evaluations path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *r1csPath == "" || *srsPath == "" {
		return fmt.Errorf("--r1cs and --srs are required")
	}

	r1csObj, r1csSHA, err := loadR1CS(*r1csPath)
	if err != nil {
		return err
	}
	var srs mpcsetup.SrsCommons
	if _, err := readReaderFromFile(*srsPath, &srs); err != nil {
		return err
	}

	var p2 mpcsetup.Phase2
	evals := p2.Initialize(r1csObj, &srs)

	p2SHA, p2Bytes, err := writeWriterToFile(*outPhase2, &p2)
	if err != nil {
		return err
	}
	evalsSHA, evalsBytes, err := writePhase2EvalsFile(*outEvals, &evals)
	if err != nil {
		return err
	}
	fmt.Printf("initialized phase2:\n  r1cs_sha256=%s\n  phase2=%s (%d bytes, sha256=%s)\n  evals=%s (%d bytes, sha256=%s)\n",
		r1csSHA, *outPhase2, p2Bytes, p2SHA, *outEvals, evalsBytes, evalsSHA)
	return nil
}

func cmdContributeEnclave(args []string) error {
	fs := flag.NewFlagSet("contribute-enclave", flag.ExitOnError)
	nitro := registerNitro(fs)
	image := registerImage(fs)
	step := fs.Int("step", 0, "Nitro contribution number (KZG 1, Phase 2 1 through 8)")
	phase := fs.String("phase", protocol.Phase2, "Ceremony phase: phase1, phase2 or kzg")
	inPath := fs.String("in", "", "Previous contribution file")
	outPath := fs.String("out", "", "Output contribution file")
	attestPath := fs.String("attestation", "", "Output raw AWS Nitro CBOR attestation file")
	receiptPath := fs.String("receipt", "", "Output JSON receipt file")
	cid := fs.Uint("cid", 0, "AWS Nitro Enclave CID (from nitro-cli describe-enclaves)")
	port := fs.Uint("port", uint(protocol.DefaultVsockPort), "AF_VSOCK port")
	tcpAddr := fs.String("tcp", "", "Optional TCP host:port (ONLY for local devmode testing)")
	r1csSHA := fs.String("r1cs-sha256", "", "Expected r1cs.bin SHA-256 (bound into Nitro attestation user_data)")
	label := fs.String("label", "aws-nitro-enclave", "Human-readable contributor label")
	allowEmptyAttest := fs.Bool("allow-empty-attestation", false, "ONLY for devmode local tests without Nitro hardware")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("--in and --out are required")
	}
	if *phase != protocol.Phase1 && *phase != protocol.Phase2 && *phase != protocol.PhaseKZG {
		return fmt.Errorf("--phase must be phase1, phase2 or kzg")
	}

	p := enclaveContribParams{
		phase:            *phase,
		inPath:           *inPath,
		outPath:          *outPath,
		attestPath:       *attestPath,
		receiptPath:      *receiptPath,
		cid:              uint32(*cid),
		port:             uint32(*port),
		tcpAddr:          *tcpAddr,
		r1csSHA:          *r1csSHA,
		label:            *label,
		allowEmptyAttest: *allowEmptyAttest,
	}
	if *phase == protocol.PhaseKZG && (*allowEmptyAttest || *tcpAddr != "" || *r1csSHA != "" || *cid == 0) {
		return fmt.Errorf("KZG requires an attested vsock enclave and no Groth16 circuit")
	}
	if *allowEmptyAttest && *tcpAddr == "" {
		return fmt.Errorf("devmode requires TCP transport")
	}
	if !*allowEmptyAttest {
		if *phase == protocol.PhaseKZG && *step != 1 {
			return fmt.Errorf("KZG requires --step 1")
		}
		if *attestPath == "" || *receiptPath == "" {
			return fmt.Errorf("production requires --receipt and --attestation")
		}
		policy, err := nitro.loadPolicy()
		if err != nil {
			return err
		}
		if policy.Circuit != *r1csSHA || policy.Phase() != *phase {
			return fmt.Errorf("phase or circuit differs from approved policy")
		}
		if *step < 1 || *step > policy.ContributionCount() {
			return fmt.Errorf("invalid step for %s", *phase)
		}
		history, err := nitro.readDocs(*step - 1)
		if err != nil {
			return err
		}
		p.policy, p.history, p.pcr0 = &policy, history, nitro.pcr0
		if p.phase == protocol.PhaseKZG {
			p.imagePin, err = image.verify(nitro.pcr0, policy)
			if err != nil {
				return err
			}
		}
	}
	receipt, err := runEnclaveContribution(p)
	if err != nil {
		return err
	}
	fmt.Printf("enclave contribution verified:\n  phase=%s\n  input_sha256=%s\n  output_sha256=%s\n  bytes=%d\n  attestation=%s\n",
		receipt.Phase, receipt.InputSHA256, receipt.OutputSHA256, receipt.OutputBytes, receipt.AttestationPath)
	return nil
}

type enclaveContribParams struct {
	imagePin         [32]byte
	policy           *protocol.Ceremony
	history          [][]byte
	pcr0             string
	phase            string
	inPath           string
	outPath          string
	attestPath       string
	receiptPath      string
	cid              uint32
	port             uint32
	tcpAddr          string
	r1csSHA          string
	label            string
	allowEmptyAttest bool
}

func runEnclaveContribution(p enclaveContribParams) (*ContributionReceipt, error) {
	paths := map[string]bool{}
	for _, name := range []string{p.inPath, p.outPath, p.receiptPath, p.attestPath} {
		if name == "" {
			continue
		}
		abs, err := filepath.Abs(name)
		if err != nil {
			return nil, err
		}
		if paths[abs] {
			return nil, fmt.Errorf("state and evidence paths must be distinct")
		}
		paths[abs] = true
	}
	inInfo, err := os.Stat(p.inPath)
	if err != nil {
		return nil, fmt.Errorf("stat input: %w", err)
	}

	if p.phase == protocol.PhaseKZG {
		if p.policy == nil || p.policy.Phase() != p.phase || inInfo.Size() != kzgchain.Size(kzgchain.Powers) {
			return nil, fmt.Errorf("expected fixed-size state and KZG policy")
		}
		if len(p.history) != 0 {
			return nil, fmt.Errorf("KZG accepts only the pinned genesis without prior attestations")
		}
		if _, err := p.policy.VerifyHistory(nil, p.pcr0); err != nil {
			return nil, err
		}
		if err := checkFileDigest(p.inPath, protocol.KZGGenesis); err != nil {
			return nil, err
		}
	}
	extraEntropy := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, extraEntropy); err != nil {
		return nil, fmt.Errorf("generate extra entropy: %w", err)
	}

	nonce := make([]byte, 32)
	if p.phase == protocol.PhaseKZG {
		if p.imagePin == ([32]byte{}) {
			return nil, fmt.Errorf("missing KZG Git image pin")
		}
		challenge := imageNonce(p.imagePin, sha256.Sum256(extraEntropy))
		nonce = challenge[:]
	} else if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	conn, err := dialEnclave(p.tcpAddr, p.cid, p.port)
	if err != nil {
		return nil, fmt.Errorf("dial enclave: %w", err)
	}
	closeConn := sync.OnceFunc(func() { _ = conn.Close() })
	defer closeConn()

	br := bufio.NewReaderSize(conn, ioBufSize)
	bw := bufio.NewWriterSize(conn, ioBufSize)

	req := protocol.RequestHeader{
		History:         p.history,
		Phase:           p.phase,
		PayloadBytes:    inInfo.Size(),
		R1CSSHA256:      p.r1csSHA,
		NonceHex:        hex.EncodeToString(nonce),
		ExtraEntropyHex: hex.EncodeToString(extraEntropy),
	}
	if err := protocol.WriteFrame(bw, protocol.RequestMagic, &req); err != nil {
		return nil, fmt.Errorf("write request header: %w", err)
	}

	inFile, err := os.Open(p.inPath)
	if err != nil {
		return nil, err
	}
	inHasher := sha256.New()
	copiedIn, err := io.Copy(bw, io.TeeReader(bufio.NewReaderSize(inFile, ioBufSize), inHasher))
	_ = inFile.Close()
	if err != nil {
		return nil, fmt.Errorf("stream input to enclave: %w", err)
	}
	if copiedIn != inInfo.Size() {
		return nil, fmt.Errorf("input size changed during streaming: %d != %d", copiedIn, inInfo.Size())
	}
	if err := bw.Flush(); err != nil {
		return nil, fmt.Errorf("flush request stream: %w", err)
	}
	inputSHA := hex.EncodeToString(inHasher.Sum(nil))

	var resp protocol.ResponseHeader
	if err := protocol.ReadFrame(br, protocol.ResponseMagic, &resp); err != nil {
		return nil, fmt.Errorf("read response header: %w", err)
	}
	if resp.Status != "ok" {
		return nil, fmt.Errorf("enclave rejected request: %s", resp.Error)
	}
	if p.phase == protocol.PhaseKZG && resp.OutputBytes != inInfo.Size() {
		return nil, fmt.Errorf("wrong KZG response length")
	}
	if resp.InputSHA256 != inputSHA {
		return nil, fmt.Errorf("enclave input_sha256 mismatch: enclave=%s local=%s", resp.InputSHA256, inputSHA)
	}

	attestDoc, err := base64.StdEncoding.DecodeString(resp.AttestationCBORB64)
	if err != nil {
		return nil, fmt.Errorf("decode attestation_cbor_b64: %w", err)
	}
	if len(attestDoc) == 0 && !p.allowEmptyAttest {
		return nil, fmt.Errorf("enclave returned empty attestation document (refusing without --allow-empty-attestation)")
	}

	// Stream updated contribution to temporary file and rename atomically after hash check.
	if err := os.MkdirAll(filepath.Dir(p.outPath), 0755); err != nil {
		return nil, err
	}
	outFile, err := os.CreateTemp(filepath.Dir(p.outPath), ".pending-state-*")
	if err != nil {
		return nil, err
	}
	tmpOut := outFile.Name()
	defer os.Remove(tmpOut)
	outBuf := bufio.NewWriterSize(outFile, ioBufSize)
	outHasher := sha256.New()
	copiedOut, err := io.Copy(io.MultiWriter(outBuf, outHasher), io.LimitReader(br, resp.OutputBytes))
	if err != nil {
		_ = outFile.Close()
		_ = os.Remove(tmpOut)
		return nil, fmt.Errorf("stream output from enclave: %w", err)
	}
	if err := outBuf.Flush(); err != nil {
		_ = outFile.Close()
		_ = os.Remove(tmpOut)
		return nil, err
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(tmpOut)
		return nil, err
	}
	if copiedOut != resp.OutputBytes {
		_ = os.Remove(tmpOut)
		return nil, fmt.Errorf("truncated output stream: got %d, expected %d", copiedOut, resp.OutputBytes)
	}
	// Close the enclave connection as soon as all response bytes are received so
	// a oneshot enclave observes peer EOF and exits immediately rather than
	// waiting while the host runs verifyStepPair.
	closeConn()
	outputSHA := hex.EncodeToString(outHasher.Sum(nil))
	if outputSHA != resp.OutputSHA256 {
		_ = os.Remove(tmpOut)
		return nil, fmt.Errorf("output SHA-256 mismatch vs enclave response: got %s, expected %s", outputSHA, resp.OutputSHA256)
	}
	if p.phase == protocol.PhaseKZG {
		err = verifyKZGPair(p.inPath, tmpOut, inputSHA, outputSHA)
	} else {
		err = verifyStepPair(p.phase, p.inPath, tmpOut)
	}
	if err != nil {
		return nil, fmt.Errorf("cryptographic verification of enclave output failed: %w", err)
	}
	if p.policy != nil {
		history, err := p.policy.VerifyHistory(append(p.history, attestDoc), p.pcr0)
		if err != nil {
			return nil, err
		}
		last := history[len(history)-1]
		if last.InputSHA256 != inputSHA || last.OutputSHA256 != outputSHA || !bytes.Equal(last.Nonce, nonce) {
			return nil, fmt.Errorf("signed contribution differs from transferred state or request nonce")
		}
		if p.phase == protocol.PhaseKZG && last.ExtraEntropySHA256 != fmt.Sprintf("%x", sha256.Sum256(extraEntropy)) {
			return nil, fmt.Errorf("signed caller entropy digest differs from KZG request")
		}
		// The receipt mirrors the verified, canonical signed claims.
		claims, err := json.Marshal(last.AttestationUserData)
		if err != nil {
			return nil, err
		}
		resp.UserDataB64 = base64.StdEncoding.EncodeToString(claims)
		if err := checkFileDigest(tmpOut, outputSHA); err != nil {
			return nil, err
		}
		if err := checkFileDigest(p.inPath, inputSHA); err != nil {
			return nil, err
		}
	}

	// Remove this attempt's evidence on a publication error. An abrupt host
	// shutdown can leave verified evidence without its state; the state path is
	// the commit point, and existing files are never overwritten on retry.
	var published []string
	defer func() {
		for _, path := range published {
			_ = os.Remove(path)
		}
	}()
	var attestSHA string
	if p.attestPath != "" && len(attestDoc) > 0 {
		if err := os.MkdirAll(filepath.Dir(p.attestPath), 0755); err != nil {
			return nil, err
		}
		if err := publishMetadata(p.attestPath, attestDoc); err != nil {
			return nil, err
		}
		published = append(published, p.attestPath)
		sum := sha256.Sum256(attestDoc)
		attestSHA = hex.EncodeToString(sum[:])
	}

	receipt := &ContributionReceipt{
		TimestampUTC:       time.Now().UTC().Format(time.RFC3339),
		Mode:               "nitro-enclave",
		Phase:              p.phase,
		ContributorLabel:   p.label,
		R1CSSHA256:         p.r1csSHA,
		InputPath:          p.inPath,
		InputSHA256:        inputSHA,
		OutputPath:         p.outPath,
		OutputSHA256:       outputSHA,
		OutputBytes:        copiedOut,
		NonceHex:           req.NonceHex,
		AttestationPath:    p.attestPath,
		AttestationSHA256:  attestSHA,
		UserDataB64:        resp.UserDataB64,
		TransitionVerified: true,
	}
	if p.allowEmptyAttest {
		receipt.Mode = "devmode"
	}
	if p.receiptPath != "" {
		if err := os.MkdirAll(filepath.Dir(p.receiptPath), 0755); err != nil {
			return nil, err
		}
		data, err := json.MarshalIndent(receipt, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := publishMetadata(p.receiptPath, append(data, '\n')); err != nil {
			return nil, err
		}
		published = append(published, p.receiptPath)
	}
	// Publish the accepted state last. Hard links avoid replacing a concurrent winner.
	if err := os.Link(tmpOut, p.outPath); err != nil {
		return nil, err
	}
	published = nil
	return receipt, nil
}

func cmdContributeLocal(args []string) error {
	fs := flag.NewFlagSet("contribute-local", flag.ExitOnError)
	phase := fs.String("phase", protocol.Phase2, "Ceremony phase: phase1 or phase2")
	inPath := fs.String("in", "", "Previous contribution file")
	outPath := fs.String("out", "", "Output contribution file")
	receiptPath := fs.String("receipt", "", "Optional output JSON receipt")
	label := fs.String("label", "local-contributor", "Human-readable contributor label")
	r1csSHA := fs.String("r1cs-sha256", "", "Optional r1cs.bin SHA-256 recorded in receipt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("--in and --out are required")
	}

	var inSHA, outSHA string
	var outBytes int64
	var err error

	switch *phase {
	case protocol.Phase1:
		var p1 mpcsetup.Phase1
		inSHA, err = readReaderFromFile(*inPath, &p1)
		if err != nil {
			return err
		}
		p1.Contribute()
		outSHA, outBytes, err = writeWriterToFile(*outPath, &p1)
		if err != nil {
			return err
		}
	case protocol.Phase2:
		var p2 mpcsetup.Phase2
		inSHA, err = readReaderFromFile(*inPath, &p2)
		if err != nil {
			return err
		}
		p2.Contribute()
		outSHA, outBytes, err = writeWriterToFile(*outPath, &p2)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported phase %q", *phase)
	}

	if err := verifyStepPair(*phase, *inPath, *outPath); err != nil {
		return fmt.Errorf("self-verification failed: %w", err)
	}

	receipt := &ContributionReceipt{
		TimestampUTC:       time.Now().UTC().Format(time.RFC3339),
		Mode:               "local",
		Phase:              *phase,
		ContributorLabel:   *label,
		R1CSSHA256:         *r1csSHA,
		InputPath:          *inPath,
		InputSHA256:        inSHA,
		OutputPath:         *outPath,
		OutputSHA256:       outSHA,
		OutputBytes:        outBytes,
		TransitionVerified: true,
	}
	if *receiptPath != "" {
		if err := writeJSONFile(*receiptPath, receipt); err != nil {
			return err
		}
	}
	fmt.Printf("local contribution verified:\n  phase=%s\n  input_sha256=%s\n  output_sha256=%s\n  bytes=%d\n",
		*phase, inSHA, outSHA, outBytes)
	return nil
}

func cmdVerifyChain(args []string) error {
	fs := flag.NewFlagSet("verify-chain", flag.ExitOnError)
	phase := fs.String("phase", protocol.Phase2, "Ceremony phase: phase1, phase2 or kzg")
	if err := fs.Parse(args); err != nil {
		return err
	}
	files := fs.Args()
	if len(files) < 2 {
		return fmt.Errorf("provide at least two sequential step files: <step0.bin> <step1.bin> [...]")
	}
	if *phase == protocol.PhaseKZG {
		if len(files) != 2 {
			return fmt.Errorf("KZG requires exactly the genesis and one contribution")
		}
		if err := verifyKZGPair(files[0], files[1], protocol.KZGGenesis, ""); err != nil {
			return err
		}
		fmt.Println("verified single KZG transition from pinned genesis (math only, use verify-kzg for release checks)")
		return nil
	}
	for i := 0; i < len(files)-1; i++ {
		if err := verifyStepPair(*phase, files[i], files[i+1]); err != nil {
			return fmt.Errorf("step %d -> %d (%s -> %s): %w", i, i+1, files[i], files[i+1], err)
		}
		fmt.Printf("OK step %d -> %d: %s -> %s\n", i, i+1, files[i], files[i+1])
	}
	fmt.Printf("verified full %s chain (%d transitions)\n", *phase, len(files)-1)
	return nil
}

func cmdSealPhase2(args []string) error { return sealPhase2(args, true) }

func sealPhase2(args []string, requireNitro bool) error {
	fs := flag.NewFlagSet("seal-phase2", flag.ExitOnError)
	nitro := registerNitro(fs)
	phase2Path := fs.String("phase2", "", "Final Phase 2 contribution file")
	srsPath := fs.String("srs", "", "Finalized Phase 1 SrsCommons file")
	evalsPath := fs.String("evals", "", "Phase 2 evaluations file from init-phase2")
	beaconHex := fs.String("beacon-hex", "", "Pre-committed public randomness beacon hex (drand / future ETH block hash)")
	outDir := fs.String("out-dir", "final-keys", "Output directory for pk.bin, vk.bin, and Solidity verifier")
	contractName := fs.String("contract-name", "SP1Bls12381ProductionVerifier", "Solidity concrete verifier contract name")
	baseImport := fs.String("base-import", "./SP1Bls12381Groth16Verifier.sol", "Import path for frozen SP1Bls12381Groth16Verifier.sol")
	skipSolidity := fs.Bool("skip-solidity", false, "Skip VK-only Solidity contract export (e.g. non-SP1 test circuits)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *phase2Path == "" || *srsPath == "" || *evalsPath == "" || *beaconHex == "" {
		return fmt.Errorf("--phase2, --srs, --evals, and --beacon-hex are required")
	}
	beacon, err := hex.DecodeString(*beaconHex)
	if err != nil || len(beacon) < 16 {
		return fmt.Errorf("--beacon-hex must be valid hex of at least 16 bytes")
	}

	var p2 mpcsetup.Phase2
	tip, err := readReaderFromFile(*phase2Path, &p2)
	if err != nil {
		return err
	}
	if requireNitro {
		policy, links, err := nitro.completed()
		if err != nil {
			return err
		}
		if policy.Phase() != protocol.Phase2 || links[len(links)-1].OutputSHA256 != tip {
			return fmt.Errorf("seal requires the eighth attested state")
		}
	}
	var srs mpcsetup.SrsCommons
	if _, err := readReaderFromFile(*srsPath, &srs); err != nil {
		return err
	}
	evals, err := readPhase2EvalsFile(*evalsPath)
	if err != nil {
		return err
	}

	pk, vk := p2.Seal(&srs, evals, beacon)

	if err := os.MkdirAll(*outDir, 0755); err != nil {
		return err
	}
	pkPath := filepath.Join(*outDir, "pk.bin")
	pkSHA, pkBytes, err := writeWriterToFile(pkPath, pk)
	if err != nil {
		return err
	}

	var vkBuf bytes.Buffer
	if _, err := vk.WriteTo(&vkBuf); err != nil {
		return err
	}
	vkBytes := vkBuf.Bytes()
	vkPath := filepath.Join(*outDir, "vk.bin")
	if err := os.WriteFile(vkPath, vkBytes, 0644); err != nil {
		return err
	}
	vkDigest := sha256.Sum256(vkBytes)
	vkHashHex := "0x" + hex.EncodeToString(vkDigest[:])
	if err := os.WriteFile(filepath.Join(*outDir, "VERIFIER_HASH"), []byte(vkHashHex+"\n"), 0644); err != nil {
		return err
	}

	if !*skipSolidity {
		var exported bytes.Buffer
		if err := vk.ExportSolidity(&exported); err != nil {
			return fmt.Errorf("export solidity: %w", err)
		}
		solSrc, err := renderVkOnlyContract(exported.String(), vkDigest[:], *baseImport, *contractName)
		if err != nil {
			return err
		}
		solPath := filepath.Join(*outDir, *contractName+".sol")
		if err := os.WriteFile(solPath, []byte(solSrc), 0644); err != nil {
			return err
		}
		fmt.Printf("wrote Solidity verifier: %s\n", solPath)
	}

	fmt.Printf("sealed production keys:\n  pk=%s (%d bytes, sha256=%s)\n  vk=%s (%d bytes)\n  VERIFIER_HASH=%s\n",
		pkPath, pkBytes, pkSHA, vkPath, len(vkBytes), vkHashHex)
	return nil
}

func verifyStepPair(phase, prevPath, nextPath string) error {
	switch phase {
	case protocol.Phase1:
		var prev, next mpcsetup.Phase1
		if _, err := readReaderFromFile(prevPath, &prev); err != nil {
			return fmt.Errorf("read prev phase1: %w", err)
		}
		if _, err := readReaderFromFile(nextPath, &next); err != nil {
			return fmt.Errorf("read next phase1: %w", err)
		}
		return prev.Verify(&next)
	case protocol.Phase2:
		var prev, next mpcsetup.Phase2
		if _, err := readReaderFromFile(prevPath, &prev); err != nil {
			return fmt.Errorf("read prev phase2: %w", err)
		}
		if _, err := readReaderFromFile(nextPath, &next); err != nil {
			return fmt.Errorf("read next phase2: %w", err)
		}
		return prev.Verify(&next)
	default:
		return fmt.Errorf("unsupported phase %q", phase)
	}
}

func loadR1CS(path string) (*cs.R1CS, string, error) {
	ccs := groth16.NewCS(ecc.BLS12_381)
	sha, err := readReaderFromFile(path, ccs)
	if err != nil {
		return nil, "", err
	}
	r1csObj, ok := ccs.(*cs.R1CS)
	if !ok {
		return nil, "", fmt.Errorf("expected *cs.R1CS, got %T", ccs)
	}
	return r1csObj, sha, nil
}

func writeWriterToFile(path string, w io.WriterTo) (string, int64, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", 0, err
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return "", 0, err
	}
	bw := bufio.NewWriterSize(f, ioBufSize)
	h := sha256.New()
	n, err := w.WriteTo(io.MultiWriter(bw, h))
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func readReaderFromFile(path string, r io.ReaderFrom) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	br := bufio.NewReaderSize(f, ioBufSize)
	if _, err := r.ReadFrom(io.TeeReader(br, h)); err != nil {
		return "", err
	}
	// Drain any remaining unread bytes (should be 0) so SHA-256 covers the full file.
	if _, err := io.Copy(h, br); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writePhase2EvalsFile(path string, evals *mpcsetup.Phase2Evaluations) (string, int64, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", 0, err
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return "", 0, err
	}
	bw := bufio.NewWriterSize(f, ioBufSize)
	h := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(bw, h)}
	if err := WritePhase2Evaluations(cw, evals); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), cw.n, nil
}

func readPhase2EvalsFile(path string) (*mpcsetup.Phase2Evaluations, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadPhase2Evaluations(bufio.NewReaderSize(f, ioBufSize))
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func writeJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0644)
}

func fileSHA512(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha512.New()
	if _, err := io.Copy(h, bufio.NewReaderSize(f, ioBufSize)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
