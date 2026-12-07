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
     ┌──────────────────────────────────────────────────────────────┐
     │ Sequential 1-of-N Phase 2 Chain (every step verified):       │
     │  1. AWS Nitro Enclave (Region A, reproducible PCR0, /dev/nsm)│
     │  2. Air-gapped local Linux live-USB (team member 1)          │
     │  3. AWS Nitro Enclave (Region B, reproducible PCR0, /dev/nsm)│
     │  4. Independent external contributor(s) (`contribute-local`) │
     └──────────────────────────────────────────────────────────────┘
                  │
                  ▼
       [ seal-phase2 ]  (pre-committed drand / future ETH block hash beacon)
                  │
                  ▼
       pk.bin + vk.bin + VERIFIER_HASH + SP1Bls12381ProductionVerifier.sol
```

Key design properties:
- **Zero private-repo dependency in the enclave**: [`enclave/`](enclave/) depends only on public `consensys/gnark v0.16.5`, `consensys/gnark-crypto`, `hf/nsm`, and `mdlayher/vsock`. Anyone can rebuild the Docker image and `.eif` from public source and verify the exact **`PCR0`** measurement.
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

Deploy in 1–2 distinct AWS regions (e.g., `us-east-1` and `eu-central-1`):

```bash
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

Connect via SSM Session Manager (no SSH key needed):

```bash
$(terraform output -raw ssm_command)
```

Verify bootstrap finished cleanly on the host:

```bash
tail -n 30 /var/log/bls-ceremony-bootstrap.log
source /opt/bls-ceremony/env.sh
nitro-cli --version
```

### 2. Build the Reproducible Enclave EIF & Coordinator CLI

The [candidate build record](enclave/image-build.json) identifies the source revision, builder packages, executable digest and PCR0/1/2. Two clean Amazon Linux builders in separate availability zones reproduced these measurements. The EIF also includes build-specific metadata, so each build has its own file digest. Hardware attestation and one-shot teardown still require a Nitro rehearsal.

Start in a checkout of the reviewed ceremony release. Copy the expected measurements from that release before switching to the image source revision. Use the reference record from the release reviewer for verification on a contribution host.

```bash
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
record="$repo/enclave/image-build.json"
# Keep the reference outside the image build outputs.
cp "$record" /opt/bls-ceremony/work/image-reference.json
reference=/opt/bls-ceremony/work/image-reference.json
src=$(jq -er '.source_revision' "$reference")
git worktree add --detach /opt/bls-ceremony/image-source "$src"
cd /opt/bls-ceremony/image-source
./enclave/build-eif.sh
printf '%s  %s\n' "$(jq -er '.binary_sha256' "$reference")" enclave/out/enclave-contributor.amd64 | sha256sum --check -
jq -e --slurpfile ref "$reference" '.Measurements == $ref[0].Measurements' enclave/out/eif-measurements.json
cd "$repo"
```

The build script uses committed source from its checkout. It starts a fresh digest-pinned BuildKit builder, exports and loads a timestamp-normalized image archive, and checks the Nitro CLI and boot files before packaging the EIF. The builder needs Docker access, Git, and enough temporary space for the build. Use `--docker-only` to check the executable on a machine without Nitro tooling.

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

### 6. Execute Sequential Contributions (Nitro Enclaves + Air-Gapped Local + External)

**AWS Nitro Enclave step (repeat in a second AWS region for hardware/region diversity):**

For a production contribution, the release reviewer must approve the reference measurements used for the hardware rehearsal. The candidate build record alone records reproducibility.

```bash
./scripts/run-nitro-step.sh \
  --eif /opt/bls-ceremony/image-source/enclave/out/ceremony-enclave.eif \
  --measurements /opt/bls-ceremony/work/image-reference.json \
  --ceremony-cli out/ceremony-cli \
  --phase phase2 \
  --in /opt/bls-ceremony/work/phase2_0000.bin \
  --out /opt/bls-ceremony/work/phase2_0001.bin \
  --attestation /opt/bls-ceremony/work/attestation_0001.cbor \
  --receipt /opt/bls-ceremony/work/receipt_0001.json \
  --r1cs-sha256 "$R1CS_SHA256" \
  --label "aws-nitro-us-east-1"
```

**Air-gapped live-USB / external contributor step:**

```bash
./ceremony-cli contribute-local \
  --phase phase2 \
  --in phase2_0001.bin \
  --out phase2_0002.bin \
  --receipt receipt_0002.json \
  --r1cs-sha256 "$R1CS_SHA256" \
  --label "contributor-2-airgapped"
```

### 7. Verify Full Chain & Seal with Pre-Committed Public Beacon

After the last contribution, write the ordered SHA-256 list from genesis through the agreed final state. Include each contributed file exactly once. The filenames in the list are relative to the list itself.

```bash
(
  cd /opt/bls-ceremony/work || exit 1
  sha256sum phase2_0000.bin phase2_0001.bin phase2_0002.bin > phase2.sha256 &&
    sha256sum phase2.sha256
)
```

Before the beacon is known, publish the list and its digest together with the chosen future Ethereum block or drand round. Contributors should confirm their input and output digests against that list. After the beacon is published, verify its source and record its raw value as hex (`BEACON_HEX`). From the ceremony repository, verify the transitions and seal the candidate keys:

```bash
./out/ceremony-cli verify-chain --phase phase2 \
  /opt/bls-ceremony/work/phase2_0000.bin \
  /opt/bls-ceremony/work/phase2_0001.bin \
  /opt/bls-ceremony/work/phase2_0002.bin

./out/ceremony-cli seal-phase2 \
  --phase2 /opt/bls-ceremony/work/phase2_0002.bin \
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
   "$CEREMONY_CLI" verify-transcript \
     --r1cs-sha256 "$R1CS_SHA256" --srs-sha256 "$SRS_SHA256" \
     --states-sha256 "$STATES_SHA256" --beacon-hex "$BEACON_HEX"
   ```

   The default inputs are `r1cs.bin`, `phase1_srs.bin`, `phase2_evals.bin`, `phase2.sha256` and `final-keys/{pk,vk}.bin`. The command checks the SRS, regenerates the initial state and evaluations, verifies the ordered contributions, and seals with the supplied beacon. Success requires both released files to match the regenerated SHA-256 digests. Record both digests. Verify contributor identities, Nitro attestations and beacon evidence separately against the same archived state hashes.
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
