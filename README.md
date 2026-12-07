# AWS Nitro Enclave TEE Infrastructure for BLS12-381 Groth16 Ceremony

Reproducible, hardware-attested AWS Nitro Enclave infrastructure and coordinator CLI for executing the **BLS12-381 Groth16 trusted setup ceremony** for `PerpSettlement`'s `SP1Bls12381Groth16Verifier`.

## Architecture & Security Properties

```
  Filecoin Public Phase 1 (2^27 -> truncated & pairing-checked to 2^24)
                  │
                  ▼
       [ init-phase2 ]  (r1cs.bin + phase1_srs.bin -> phase2_0000.bin + phase2_evals.bin)
                  │
                  ▼
       Eight one-shot enclaves on four EC2 parents across at least three AZs.
       All use one EIF. Each pair of steps is assigned to a specific parent.
                  │
                  ▼
       [ seal-phase2 ]  (pre-committed drand / future ETH block hash beacon)
                  │
                  ▼
       pk.bin + vk.bin + VERIFIER_HASH + SP1Bls12381ProductionVerifier.sol
```

Key design properties:
- **Zero private-repo dependency in the enclave**: [`enclave/`](enclave/) depends only on public `consensys/gnark v0.16.5`, `consensys/gnark-crypto`, `hf/nsm`, `hf/nitrite`, and `mdlayher/vsock`. Anyone can rebuild the Docker image and `.eif` from public source and verify the exact **`PCR0`** measurement.
- **No dev fallback compiled into production EIF**: `backend_dev.go` is strictly behind `//go:build devmode`. Production EIF binaries only compile `backend_nitro.go` (fail-closed `/dev/nsm` + `AF_VSOCK`).
- **Defense-in-depth hardware entropy**: Inside the enclave, `entropy.go` installs a SHA-512 ratcheting extractor into `crypto/rand.Reader` (used by `gnark-crypto`'s `fr.Element.SetRandom()`) mixing **AWS Nitro Security Module (`/dev/nsm` `GetRandom`)** + **Linux OS CSPRNG** + **caller-supplied entropy**.
- **O(1) extra memory streaming**: Multi-GB $2^{24}$ Phase-1/Phase-2 files stream directly over buffered `AF_VSOCK` (4 MiB buffers) without double-buffering in RAM. `output_sha256` is computed via a streaming `WriteTo(sha256)` pass before signing the Nitro attestation.
- **Hardware-signed transcript binding**: Every Nitro contribution produces an AWS-signed COSE_Sign1 CBOR attestation document binding `PCR0`, caller `nonce`, `input_sha256`, `output_sha256`, `r1cs_sha256`, and `nsm_hardware_rng: true`.
- **One-shot lifecycle**. With `-oneshot=true`, the enclave closes its listener on the first accepted connection and exits after that attempt. Handler failures return a nonzero exit status. Secret erasure relies on Nitro tearing down the enclave. The default socket limits are 30 seconds for the header, 2 minutes per payload I/O operation, 2 hours for upload and decoding, and 1 hour for sending the response. Error writes and the final socket drain each have a 5-second limit. Contribution computation, output hashing, and attestation run outside these socket deadlines.
- **Zero SSH**: The EC2 parent host runs in an outbound-only security group with swap disabled, IMDSv2 required, encrypted GP3 EBS, and SSM Session Manager access only.

## Directory Layout

- [`enclave/`](enclave/) — Reproducible Nitro Enclave Go contributor (`enclave-contributor`), `Dockerfile`, `build-eif.sh`, and unit tests.
- [`coordinator/`](coordinator/) — Pure-Go (`CGO_ENABLED=0`) operator CLI (`ceremony-cli`) for Filecoin Phase-1 import, Phase-2 init, Nitro vsock streaming, local/air-gapped contributions, chain verification, and sealing.
- [`sp1-r1cs/`](sp1-r1cs/) — Go exporter for the frozen SP1 BLS12-381 wrap circuit (`15,973,406` constraints, domain $2^{24}$). It links against the pinned SP1 KoalaBear hint library.
- [`terraform/`](terraform/) — Terraform stack provisioning the Nitro Enclave-enabled Amazon Linux 2023 EC2 host (`r7i.8xlarge`, 192 GiB enclave RAM / 24 enclave vCPUs), isolated VPC, IAM role, and versioned encrypted S3 bucket.
- [`scripts/run-nitro-step.sh`](scripts/run-nitro-step.sh) — End-to-end Nitro step runner (launch enclave → stream → verify gnark proof → verify AWS Nitro attestation → terminate).
- [`scripts/verify-attestation.py`](scripts/verify-attestation.py) — Standalone Python verifier for AWS Nitro COSE_Sign1 CBOR attestations against `AWS_NitroEnclaves_Root-G1`.

---

## Step-by-Step Runbook

### 1. Provision the AWS Nitro Enclave Host(s)

Terraform provisions four Nitro-capable EC2 instances in one region. By default hosts A and D share a zone, with B and C in two other zones. Set `host_zones` to four ordered AZ names to choose another allocation.

```bash
export AWS_REGION=us-east-1
cd terraform
terraform init
terraform apply \
  -var="region=us-east-1" \
  -var="account_id=<YOUR_AWS_ACCOUNT_ID>" \
  -var="instance_type=r7i.8xlarge" \
  -var="enclave_memory_mib=196608" \
  -var="enclave_cpu_count=24"
```

*(For a quick small-circuit dry run before the real $2^{24}$ ceremony, you can use `instance_type=m7i.2xlarge`, `enclave_memory_mib=16384`, `enclave_cpu_count=4`.)*

Record the four IDs in order and connect to each host via SSM. Run the setup checks below on each parent.

```bash
mapfile -t HOST_IDS < <(terraform output -json host_ids | jq -r '.[]')
aws ssm start-session --region "$AWS_REGION" --target "${HOST_IDS[0]}"
```

Verify bootstrap finished cleanly on the host:

```bash
tail -n 30 /var/log/bls-ceremony-bootstrap.log
source /opt/bls-ceremony/env.sh
nitro-cli --version
```

### 2. Build the coordinator CLI

Use the reviewed ceremony checkout for these steps. The eight-enclave image is built after the genesis digest is available in step 5. The older [image record](enclave/image-build.json) identifies the single-step rehearsal image and cannot authorize this chain.

```bash
# Build pure-Go coordinator CLI (inside pinned Go 1.26 container or native Go 1.26)
docker run --rm \
  -v "$PWD:/work" -w /work/coordinator \
  golang@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 \
  sh -c 'GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -mod=readonly -trimpath -o /work/out/ceremony-cli .'
```

### 3. Rebuild and verify the frozen SP1 BLS12-381 circuit

[The circuit freeze record](sp1-r1cs/freeze.json) contains the SHA-256 of the serialized `r1cs.bin`, the source revisions, toolchains and build input digests. Two clean EC2 builders in different availability zones of the same AWS account produced byte-identical files. On each builder, gnark deserialized the circuit and solved it with that builder's separately generated witness.

Start in the ceremony checkout containing the approved freeze record, with its pinned SP1 submodule and the recorded toolchains installed. Regenerate the wrap inputs from the recorded aggregate, aggregator ELF and journal, then link the Go exporter against the SP1 shared library.

```bash
set -euo pipefail
git submodule update --init -- sp1
wrap_work=$(mktemp -d)
mkdir -p out
cargo_target=$(realpath -m "${CARGO_TARGET_DIR:-$PWD/sp1/target}")
(cd sp1 && cargo build --release --locked --target-dir "$cargo_target" \
  -p sp1-sdk --features terminal-bls12-381 --example bls12_381_terminal)
"$cargo_target/release/examples/bls12_381_terminal" \
  /path/to/aggregate.bin /path/to/perp-aggregator "$wrap_work/wrapped" /path/to/journal.bin
(cd sp1 && cargo rustc --release --locked --target-dir "$cargo_target" \
  -p sp1-recursion-gnark-ffi --lib --crate-type cdylib)
lib="$cargo_target/release"
CGO_ENABLED=1 CGO_LDFLAGS="-L$lib -lsp1_recursion_gnark_ffi -Wl,-rpath,$lib" \
  go -C sp1-r1cs build -mod=readonly -trimpath -o ../out/sp1-r1cs .

./out/sp1-r1cs --witness-dir "$wrap_work/wrapped" --out "$wrap_work/r1cs.bin"
R1CS_SHA256=$(jq -er '.r1cs_sha256' sp1-r1cs/freeze.json)
printf '%s  %s\n' "$R1CS_SHA256" "$wrap_work/r1cs.bin" | sha256sum --check -
```

Transfer the verified `$wrap_work/r1cs.bin` to the ceremony host as `/opt/bls-ceremony/work/r1cs.bin`.

### 4. Import & Cryptographically Verify Filecoin Public Phase 1 ($2^{27} \to 2^{24}$)

Filecoin identifies `challenge_19` as the final monomial accumulator. Golem Factory signed the BLAKE2b-512 digest of the complete decompressed file (77,309,411,488 bytes). Its IPFS file CID is `QmaPEHMKooHQLQ85HWbT2Lb9xDjojxadYavL6ggCxZyATY`. [Filecoin ceremony record](https://github.com/filecoin-project/phase2-attestations/blob/6ac8deac2e817f182628d1cd15ff2f525f44fc6b/README.md#phase1) · [Signed digest](https://github.com/arielgabizon/perpetualpowersoftau/tree/b6c79904b0e8d535df6410027bc7ed7daf9f441b/0018_GolemFactory_response) · [Archived file listing](https://web.archive.org/web/20260212000631/https://trusted-setup.filecoin.io/phase1/)

The [Phase 1 freeze record](coordinator/filecoin-phase1.json) pins both the source accumulator and the derived gnark SRS. Avail publishes a mirror of the complete `challenge_19` and its SHA-256. [Avail download record](https://github.com/availproject/avail-srs/blob/565fad3ea5ed0bf6579f09f2cd5633fac88c8383/README.md#download)

Run the production importer on a machine with space for the input, about 9 GiB of scratch, and the serialized SRS. It hashes every byte against the signed digest compiled into the CLI, retains the five table prefixes from that same stream, and checks the points and pairing relations before writing the output.

```bash
set -euo pipefail
./out/ceremony-cli import-filecoin-challenge19 \
  --source /path/to/challenge_19 \
  --out /opt/bls-ceremony/work/phase1_srs.bin
SRS_SHA256=$(jq -er '.srs_sha256' coordinator/filecoin-phase1.json)
printf '%s  %s\n' "$SRS_SHA256" /opt/bls-ceremony/work/phase1_srs.bin | sha256sum --check -
```

Independent verifiers can repeat the import with the source and importer revision in the freeze record. Use the pinned SRS digest for Phase 2 initialization and transcript replay.

### 5. Initialize Phase 2

On the ceremony host, verify the transferred circuit and SRS against the approved freeze records before initialization.

```bash
set -euo pipefail
R1CS_SHA256=$(jq -er '.r1cs_sha256' sp1-r1cs/freeze.json)
SRS_SHA256=$(jq -er '.srs_sha256' coordinator/filecoin-phase1.json)
printf '%s  %s\n' "$R1CS_SHA256" /opt/bls-ceremony/work/r1cs.bin | sha256sum --check -
printf '%s  %s\n' "$SRS_SHA256" /opt/bls-ceremony/work/phase1_srs.bin | sha256sum --check -
./out/ceremony-cli init-phase2 \
  --r1cs /opt/bls-ceremony/work/r1cs.bin \
  --srs /opt/bls-ceremony/work/phase1_srs.bin \
  --out-phase2 /opt/bls-ceremony/work/phase2_0000.bin \
  --out-evals /opt/bls-ceremony/work/phase2_evals.bin
```

### 6. Build one image and run eight Nitro contributions

Independently reproduce the genesis and circuit digests. Create one public policy for this ceremony, distribute the identical policy to both builders, and retain it with the transcript. Generate a new ceremony ID for every run, including rehearsals. The approved genesis record below is the result of comparing the two independent initializations.

```bash
work=/opt/bls-ceremony/work
export CEREMONY_POLICY="$work/ceremony-policy.json"
# HOST_IDS is the Terraform output above, in A/B/C/D order.
scripts/host-roster.py --region "$AWS_REGION" "${HOST_IDS[@]}" > "$work/hosts.json"
jq --slurpfile roster "$work/hosts.json" --arg id "$(openssl rand -hex 32)" \
  '{ceremony_id:$id, genesis_sha256:.outputs["phase2_0000.bin"].sha256, r1cs_sha256:.inputs_sha256["r1cs.bin"], hosts:$roster[0]}' \
  "$work/genesis.json" > "$CEREMONY_POLICY"
```

Before approving the image, the release reviewer independently queries EC2 using read-only credentials and compares the resulting ordered roster with the policy:

```bash
scripts/host-roster.py --region "$AWS_REGION" "${HOST_IDS[@]}" > "$work/hosts-review.json"
jq -e --slurpfile reviewed "$work/hosts-review.json" '.hosts == $reviewed[0]' "$CEREMONY_POLICY"
```

Archive the reviewed roster with the build record. Nitro signs PCR4, derived from the EC2 instance ID. EC2 supplies the mapping to a stable Availability Zone ID. A replacement instance requires a new approved roster, image and run. [AWS PCR4 documentation](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html#PCR4) · [AWS Availability Zone IDs](https://docs.aws.amazon.com/global-infrastructure/latest/regions/az-ids.html)

On both builders, check out the same reviewed commit, set `CEREMONY_POLICY` to the agreed file, and run `./enclave/build-eif.sh`. Compare the binary and PCR0/1/2, then record the approved measurements in `$work/image-reference.json`. The policy is embedded in the binary. The expected PCR0 comes from locked register zero of the local NSM inside each enclave and from the independent build record on the verifier.

Each step launches a fresh one-shot enclave from this EIF. Step 1 hashes the incoming state and requires the approved genesis. Steps 2–8 verify all earlier AWS-signed documents, including the ceremony ID, step numbers, state digests, predecessor document hashes, and distinct module IDs. The host supplies the archived documents and the previous state. The enclave checks that the received bytes match the authenticated tip before drawing its contribution secret. It also checks its own locked PCR4 against the scheduled parent and verifies the signed PCR4 on every preceding step.

```bash
set -euo pipefail
# Execute on each assigned host, setting HOST_SLOT to 1 (A), 2 (B), 3 (C), or 4 (D).
: "${HOST_SLOT:?set to the assigned host slot}"
[[ "$HOST_SLOT" =~ ^[1-4]$ ]]
first=$((2*HOST_SLOT-1))
for step in "$first" "$((first+1))"; do
  prev=$(printf '%04d' "$((step-1))")
  next=$(printf '%04d' "$step")
  ./scripts/run-nitro-step.sh \
    --eif enclave/out/ceremony-enclave.eif --measurements "$work/image-reference.json" \
    --ceremony-cli out/ceremony-cli --step "$step" --ceremony-policy "$CEREMONY_POLICY" \
    --attestations-dir "$work" --in "$work/phase2_$prev.bin" --out "$work/phase2_$next.bin" \
    --attestation "$work/attestation_$next.cbor" --receipt "$work/receipt_$next.json" \
    --r1cs-sha256 "$R1CS_SHA256"
done
```

A runs steps 1–2, B runs 3–4, C runs 5–6, and D runs 7–8. After each pair, archive both states, receipts and attestations. Transfer the latest state and every preceding attestation to the next host's work directory alongside the same EIF, approved policy, and measurement record. Keep all nine states for independent replay. The final verifier requires eight distinct module IDs and checks each signed parent PCR4 against its assigned slot. All eight rely on the same measured program and AWS Nitro. A coordinator can start competing branches from an earlier valid state. Publish the selected tip and ordered transcript before the beacon.

### 7. Verify Full Chain & Seal with Pre-Committed Public Beacon

After the last contribution, write the ordered SHA-256 list from genesis through the agreed final state. Include each contributed file exactly once. The filenames in the list are relative to the list itself.

```bash
(
  cd /opt/bls-ceremony/work || exit 1
  sha256sum phase2_{0000..0008}.bin > phase2.sha256 &&
    sha256sum phase2.sha256
)
```

Before the beacon is known, publish the list and its digest together with the chosen future Ethereum block or drand round. Contributors should confirm their input and output digests against that list. After the beacon is published, verify its source and record its raw value as hex (`BEACON_HEX`). From the ceremony repository, verify the transitions and seal the candidate keys:

```bash
nitro_args=(--ceremony-policy "$CEREMONY_POLICY" --attestations-dir "$work"
            --pcr0 "$(jq -er '.Measurements.PCR0' "$work/image-reference.json")")
./out/ceremony-cli verify-chain --phase phase2 "$work"/phase2_{0000..0008}.bin

./out/ceremony-cli seal-phase2 "${nitro_args[@]}" \
  --phase2 "$work/phase2_0008.bin" \
  --srs /opt/bls-ceremony/work/phase1_srs.bin \
  --evals /opt/bls-ceremony/work/phase2_evals.bin \
  --beacon-hex "$BEACON_HEX" \
  --out-dir /opt/bls-ceremony/work/final-keys \
  --contract-name SP1Bls12381ProductionVerifier \
  --base-import ./SP1Bls12381Groth16Verifier.sol
```

### 8. Independent Cross-Check & Teardown

1. Replay the ceremony on an independent machine before accepting either key. Use the SHA-256 of an independently rebuilt SP1 `r1cs.bin` for `R1CS_SHA256`, the SHA-256 of the truncated SRS derived from an authenticated Filecoin accumulator for `SRS_SHA256`, and the pre-beacon publication for `STATES_SHA256`. Verify the beacon value against the announced round or block. Copy the transcript to a read-only directory on the verifier and run a reviewed build from the ceremony repository:

   ```bash
   CEREMONY_CLI="$PWD/out/ceremony-cli"
   cd /opt/bls-ceremony/work
   "$CEREMONY_CLI" verify-transcript --ceremony-policy ceremony-policy.json --attestations-dir . \
     --pcr0 "$(jq -er '.Measurements.PCR0' image-reference.json)" \
     --r1cs-sha256 "$R1CS_SHA256" --srs-sha256 "$SRS_SHA256" \
     --states-sha256 "$STATES_SHA256" --beacon-hex "$BEACON_HEX"
   ```

   The default inputs are `r1cs.bin`, `phase1_srs.bin`, `phase2_evals.bin`, `phase2.sha256` and `final-keys/{pk,vk}.bin`. The command checks the SRS, regenerates the initial state and evaluations, verifies the ordered contributions, and seals with the supplied beacon. Success requires both released files to match the regenerated SHA-256 digests. Record both digests. The verifier authenticates all eight Nitro documents and checks every signed state digest against the published list. Verify the beacon separately.
2. From the settlement-service checkout used for the release, cross-check the sealed Solidity contract against `vk.bin`. The source unit is the contract's deployment path relative to `zkp/contracts`, even when reading the file directly from the ceremony output directory.
   ```bash
   keys=/opt/bls-ceremony/work/final-keys
   python3 zkp-host/perp-prover/bls-wrap/verify-vk-sol.py \
     "$keys/SP1Bls12381ProductionVerifier.sol" \
     --vk-bin "$keys/vk.bin" \
     --source-unit src/verifier/SP1Bls12381ProductionVerifier.sol
   ```
   To rehearse this check on a small five-public-input circuit, run `go -C ops/bls-ceremony/coordinator test -count=1 -v ./...` from the settlement-service checkout. For a standalone ceremony checkout, set `SETTLEMENT_SERVICE_ROOT` to the absolute path of the settlement-service checkout and run `go -C coordinator test -count=1 -v ./...`.
3. Publish retrievable copies of the replay inputs and outputs before teardown: the circuit/ceremony source revisions and build inputs, `r1cs.bin`, Phase 1 source and provenance record, `phase1_srs.bin`, `phase2_evals.bin`, `phase2.sha256` and every named state, receipts, image measurements and attestations, the pre-beacon commitment and beacon evidence, both key files and their verified digests, `VERIFIER_HASH`, and the Solidity subclass.
4. Destroy the temporary Nitro EC2 host(s):
   ```bash
   cd terraform && terraform destroy ...
   ```
