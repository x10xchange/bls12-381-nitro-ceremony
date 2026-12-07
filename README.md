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
- [`sp1-r1cs/`](sp1-r1cs/) — Minimal helper run once on the SP1 build host (where `libsp1_recursion_gnark_ffi.a` exists) to export deterministic `r1cs.bin` for the frozen SP1 BLS12-381 wrap circuit (`15,973,406` constraints, domain $2^{24}$).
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
  sh -c 'GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o /work/out/ceremony-cli .'
```

### 3. Export Frozen SP1 BLS12-381 `r1cs.bin` (Once, on SP1 Build Host)

On the machine that built the BLS12-381 SP1 wrap (`zkp-host/perp-prover/bls-wrap/wrap-dev`):

```bash
git submodule update --init sp1
cd sp1-r1cs
go run . --witness-dir /path/to/wrapped-dir --out /tmp/r1cs.bin
# Confirm: constraints=15973406, domain=2^24 (16777216)
# Upload r1cs.bin + record its SHA-256 into your S3 ceremony bucket.
```

### 4. Import & Cryptographically Verify Filecoin Public Phase 1 ($2^{27} \to 2^{24}$)

On the Nitro host (supports local file or HTTP Range URL — fetches only the 5 exact slices needed for $2^{24}$, ~9.6 GB instead of 77 GB, and checks every point's subgroup membership + randomized multi-pairing equations):

```bash
./out/ceremony-cli import-filecoin-phase1 \
  --source <LOCAL_PATH_OR_HTTPS_URL_TO_FILECOIN_PHASE1_ACCUMULATOR> \
  --source-power 27 \
  --target-power 24 \
  --header-bytes 64 \
  --out /opt/bls-ceremony/work/phase1_srs.bin
```

### 5. Initialize Phase 2

```bash
./out/ceremony-cli init-phase2 \
  --r1cs /opt/bls-ceremony/work/r1cs.bin \
  --srs /opt/bls-ceremony/work/phase1_srs.bin \
  --out-phase2 /opt/bls-ceremony/work/phase2_0000.bin \
  --out-evals /opt/bls-ceremony/work/phase2_evals.bin
```

Record `R1CS_SHA256=$(sha256sum /opt/bls-ceremony/work/r1cs.bin | awk '{print $1}')`.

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

Announce a future Ethereum block number or `drand` round **before** it is mined, then seal once published:

```bash
./out/ceremony-cli verify-chain --phase phase2 \
  /opt/bls-ceremony/work/phase2_0000.bin \
  /opt/bls-ceremony/work/phase2_0001.bin \
  /opt/bls-ceremony/work/phase2_0002.bin

./out/ceremony-cli seal-phase2 \
  --phase2 /opt/bls-ceremony/work/phase2_0002.bin \
  --srs /opt/bls-ceremony/work/phase1_srs.bin \
  --evals /opt/bls-ceremony/work/phase2_evals.bin \
  --beacon-hex "<PRE_COMMITTED_DRAND_OR_ETH_BLOCK_HASH_HEX>" \
  --out-dir /opt/bls-ceremony/work/final-keys \
  --contract-name SP1Bls12381ProductionVerifier \
  --base-import ./SP1Bls12381Groth16Verifier.sol
```

### 8. Independent Cross-Check & Teardown

1. From the settlement-service checkout used for the release, cross-check the sealed Solidity contract against `vk.bin`. The source unit is the contract's deployment path relative to `zkp/contracts`, even when reading the file directly from the ceremony output directory.
   ```bash
   keys=/opt/bls-ceremony/work/final-keys
   python3 zkp-host/perp-prover/bls-wrap/verify-vk-sol.py \
     "$keys/SP1Bls12381ProductionVerifier.sol" \
     --vk-bin "$keys/vk.bin" \
     --source-unit src/verifier/SP1Bls12381ProductionVerifier.sol
   ```
   To rehearse this check on a small five-public-input circuit, run `go -C ops/bls-ceremony/coordinator test -count=1 -v ./...` from the settlement-service checkout. For a standalone ceremony checkout, set `SETTLEMENT_SERVICE_ROOT` to the absolute path of the settlement-service checkout and run `go -C coordinator test -count=1 -v ./...`.
2. Upload the full public transcript (`r1cs_sha256`, `eif-measurements.json`, all `receipt_*.json`, all `attestation_*.cbor`, beacon proof, `vk.bin`, `VERIFIER_HASH`, `SP1Bls12381ProductionVerifier.sol`) to S3 / GitHub.
3. Destroy the temporary Nitro EC2 host(s):
   ```bash
   cd terraform && terraform destroy ...
   ```
