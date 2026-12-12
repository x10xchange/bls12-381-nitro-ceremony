# Extending Filecoin powers for SP1 PLONK

This branch prepares a private X10 continuation of the tau powers in the final Filecoin `challenge_19`. X10 adds **one Nitro contribution on one parent host** to the prefix used by PLONK. The result is an X10 KZG transcript. Filecoin’s original accumulator remains unchanged. The prior Groth16 Phase 2 contributions apply only to that Groth16 circuit. They cannot be carried over to KZG.

The [input record](coordinator/kzg-inputs.json) identifies the starting state and the SP1 sparse circuit. No new image, parent roster, secret contribution, beacon round or production key has been approved by this record.

For a read-only audit of the signed contribution, see [public verification](KZG-VERIFY.md). The [rehearsal fixture](coordinator/testdata/kzg-rehearsal/README.md) is a compact example.

## What is being trusted

The initial state uses G1 powers 0 through 33,554,434 and G2 powers 0 and 1. The 27,324,730-gate SP1 circuit needs a domain of 2²⁵ and gnark needs three additional canonical powers for blinded openings. The X10 update changes the universal tau. The circuit-specific PLONK keys are then derived deterministically.

Under the usual setup assumptions, secrecy survives if the original tau is unknown or the single X10 update remains secret and unpredictable. The additional assurance from X10 depends on AWS Nitro and the reviewed enclave image. Attestation authenticates the measurements and signed claims. It cannot demonstrate erasure, entropy quality or a lack of side channels. The public beacon adds no secrecy. The power-chain checks use randomized pairings. Independent replay reruns them with fresh randomness and the same gnark dependencies.

## Prepare the inputs

Use a clean checkout of the reviewed commit. Keep large files on a dedicated volume, separate from the Groth16 archive. The complete Filecoin source alone occupies 77,309,411,488 bytes. Each KZG state occupies 1,610,613,112 bytes. Allow room for a 3.23 GB temporary prefix, two states, two basis files and the proving key. The examples below use Bash. Set `work` to a fresh absolute directory on that volume.

```bash
set -euo pipefail
mkdir -p "$work"/{states,docs,receipts,tmp} out
export TMPDIR="$work/tmp"
cli="$PWD/out/ceremony-cli"
CGO_ENABLED=0 go -C coordinator build -mod=readonly -trimpath -buildvcs=false -o "$cli" .
"$cli" init-kzg --source "$work/challenge_19" --out "$work/states/kzg_0000.bin"
python3 scripts/check-kzg-genesis.py "$work/challenge_19" "$work/states/kzg_0000.bin"
```

Source provenance and retrieval are in the [Filecoin record](coordinator/filecoin-phase1.json) and [signed Golem attestation](https://github.com/arielgabizon/perpetualpowersoftau/tree/b6c79904b0e8d535df6410027bc7ed7daf9f441b/0018_GolemFactory_response). The CLI hashes every byte with BLAKE2b-512 and SHA-256 while copying the selected ranges from that same stream. It checks the generators, subgroup membership and power relations. The Python 3.11+ tool independently reconstructs the compressed encoding from those ranges. Run both on separately obtained copies before approving genesis.

Use Go 1.26.8, the pinned SP1 submodule and the [existing wrap and native library build](README.md). After generating `wrapped/constraints.json` and `wrapped/witness.json`, set `lib` to the directory holding `libsp1_recursion_gnark_ffi.so` and `wrapped` to that input directory.

```bash
git submodule update --init -- sp1
CGO_ENABLED=1 CGO_LDFLAGS="-L$lib -lsp1_recursion_gnark_ffi -Wl,-rpath,$lib" \
  go -C sp1-r1cs run -mod=readonly . --plonk --witness-dir "$wrapped" --out "$work/plonk.scs"
```

The exporter selects gnark's sparse builder and clears `GROTH16`. Require independent reproduction of the pinned circuit SHA-256. The KZG update itself is universal. The release commands separately require the exact SP1 circuit with five public inputs and one commitment.

## Introduce a fresh Nitro policy

Use a fresh, isolated Terraform working directory and state for KZG. Applying this smaller layout to existing Groth16 state could destroy hosts. The default remains the four-host Groth16 layout. Set `ceremony = "kzg"` explicitly for all KZG Terraform operations. Review the plan for exactly one Nitro parent before applying it.

```bash
terraform -chdir=terraform init
terraform -chdir=terraform plan -var=ceremony=kzg -var=name_prefix=x10-kzg \
  -var="region=$AWS_REGION" -var="account_id=$AWS_ACCOUNT_ID" -out="$work/kzg.tfplan"
# After reviewing the plan in the isolated workspace
terraform -chdir=terraform apply "$work/kzg.tfplan"
```

Complete the [host bootstrap checks](README.md). Generate a fresh ceremony ID and policy for each rehearsal or production run. KZG policy v2 requires exactly one host. The previous multi-host KZG policy is incompatible.

```bash
mapfile -t ids < <(terraform -chdir=terraform output -json host_ids | jq -r '.[]')
python3 scripts/host-roster.py --phase kzg --region "$AWS_REGION" "${ids[@]}" > "$work/hosts.json"
export CEREMONY_POLICY="$work/ceremony-policy.json"
jq -eS --slurpfile hosts "$work/hosts.json" --arg id "$(openssl rand -hex 32)" \
  '{scheme, genesis_sha256, ceremony_id:$id, hosts:$hosts[0]}' \
  coordinator/kzg-inputs.json > "$CEREMONY_POLICY"
```

## Pin the image in Git

Build the reviewed source revision and policy on two clean builders with `./enclave/build-eif.sh`. Compare the complete `image-pin.json` records, executable hashes and PCR0/1/2. Keep both EIF hashes separately. Metadata may vary between builds. Only the assigned parent contributes.

Commit the matching record as `kzg-transcript/image-pin.json` alongside `kzg-transcript/ceremony-policy.json` in a separate Git history that contains the build source. Stage the candidate privately. Have the reviewer check the parent assignment and reproduce the image before accepting the full Git commit ID and PCR0. Record both outside the host. A branch name can move. A Git author date proves neither approval nor publication time. No personal signing key is required. Preserve the exact commit IDs when publishing the KZG history later. Do not squash, rebase or publish the Groth16 history.

Set `PIN_REPO` to a local clone with the pin commit, `IMAGE_COMMIT` to its independently recorded full ID and `APPROVED_PCR0` to the independently reproduced measurement. Any change to the source, policy or measurement requires a fresh review. Run on the operator and the parent before launching.

```bash
cmp "$BUILD_A/image-pin.json" "$BUILD_B/image-pin.json"
git --no-replace-objects -C "$PIN_REPO" cat-file blob "$IMAGE_COMMIT:kzg-transcript/image-pin.json" > "$work/image-pin.json"
cmp "$work/image-pin.json" "$BUILD_A/image-pin.json"
image_args=(--pin-repo "$PIN_REPO" --image-commit "$IMAGE_COMMIT")
"$cli" verify-kzg-pin "${image_args[@]}" --ceremony-policy "$CEREMONY_POLICY" --pcr0 "$APPROVED_PCR0"
```

The runner checks the local EIF against the measurements before launch. The request nonce binds the exact Git commit and record to the signed Nitro document. [Offline verification](KZG-VERIFY.md) checks this binding again.

## Response timing

The measured KZG image enforces a **10-minute minimum** per accepted contribution. The clock starts after the enclave validates the pinned genesis and parent assignment, immediately before sampling. Upload and validation time cannot consume this interval. Computation and output hashing count toward it. The enclave waits out any remaining time before requesting the timestamped Nitro attestation or returning a processing error. Invalid requests rejected before sampling can fail immediately. Socket write deadlines start after the wait.

The step runner reports the final result after checking that the enclave has disappeared. Expect silence during a normal run. Allow at least 10 minutes for the single contribution, plus input transfer and validation, attestation, output transfer and host verification. Keep the host job timeout above the full step duration.

This floor limits information in response timing. It does not make the arithmetic constant-time or cover abnormal process termination. A computation longer than ten minutes finishes without additional delay. Check the margin on a full-size Nitro rehearsal before approving PCR0. Changing the floor requires a rebuild and new measurement approval. Replay and Groth16 operations have no added wait.

## Run the single contribution

On the approved parent, supply the policy, approved build and exact genesis. Start with an empty attestation directory. The only valid transition is `kzg_0000.bin` → `kzg_0001.bin`.

```bash
./scripts/run-nitro-step.sh --phase kzg --step 1 "${image_args[@]}" \
  --ceremony-cli "$cli" --ceremony-policy "$CEREMONY_POLICY" \
  --eif enclave/out/ceremony-enclave.eif --measurements enclave/out/eif-measurements.json \
  --approved-pcr0 "$APPROVED_PCR0" --attestations-dir "$work/docs" \
  --in "$work/states/kzg_0000.bin" --out "$work/states/kzg_0001.bin" \
  --attestation "$work/docs/attestation_0001.cbor" --receipt "$work/receipts/receipt_0001.json"
```

The enclave checks its locked PCR4 against the assigned host, requires the exact pinned genesis and rejects prior attestations. The host verifies the update proof, power relations and AWS signature, including the approved PCR0, PCR4, ceremony ID, step 1, nonce and both state hashes. Archive the accepted result. If an invocation fails, confirm termination and inspect evidence before retrying. Keep failed attempts separate. Extra numbered states or attestations invalidate the release archive.

For a math-only check, use `"$cli" verify-chain --phase kzg "$work"/states/kzg_*.bin`. Release acceptance requires the full replay below.

## Commit the tip before the beacon

Choose a fresh [drand quicknet](https://docs.drand.love/docs/specification/) round, allowing time for independent timestamping. The CLI requires at least ten minutes of lead time at lock creation. The signature and round used in regression tests belong to an earlier ceremony.

```bash
common=("${image_args[@]}" --ceremony-policy "$CEREMONY_POLICY" --pcr0 "$APPROVED_PCR0"
        --states-dir "$work/states" --attestations-dir "$work/docs" --lock "$work/lock.json")
"$cli" lock-kzg "${common[@]}" --round "$FUTURE_ROUND"
```

Commit the exact lock and record its SHA-256 independently before the round. Keep the transcript private until publication. Obtain an independent [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html) timestamp over the lock digest. Choose the TSA endpoint, policy and trusted CA file independently of the archive before the run. Require published accuracy better than one minute, including if the token omits its accuracy. Use a dedicated trust file. Allow at least one minute on each side of the timestamp between the signed Nitro time and scheduled beacon time.

```bash
sha256sum "$work/lock.json"
openssl ts -query -data "$work/lock.json" -sha256 -cert -out "$work/lock.tsq"
curl --fail --silent --show-error --proto '=https' -H 'Content-Type: application/timestamp-query' \
  --data-binary @"$work/lock.tsq" "${TSA_URL:?}" -o "$work/lock.json.tsr"
openssl ts -verify -queryfile "$work/lock.tsq" -in "$work/lock.json.tsr" -CAfile "${TSA_CA:?}"
"$cli" verify-kzg-evidence "${image_args[@]}" --transcript "$work" --tsa-ca "$TSA_CA" \
  --pcr0 "$APPROVED_PCR0" --lock-sha256 "${LOCK_SHA256:?}"
```

The request discloses a digest and query metadata. The response provides evidence of existence by the signed time. It cannot prove public dissemination or that only one lock was made. If the deadline passes without a witnessed commitment and a valid timestamp, stop. Never choose among known rounds.

Use an allowlist when staging `kzg-transcript/`. Include the committed image record, policy, lock, query, timestamp response, independent trust reference, raw CBOR, both states and receipt. Keep compact evidence as Git blobs and states in Git LFS. Exclude Terraform state, credentials and operational logs. Check a fresh restore before relying on the archive.

## Derive and replay

After the chosen round, use its lowercase 48-byte signature in hex. Take `LOCK_SHA256` from the independently witnessed commitment. The CLI checks the signature against the pinned quicknet public key and derives randomness as SHA-256 of the signature. It rejects any transcript that fails to recreate the lock byte for byte.

```bash
release_args=("${common[@]}" --tsa-ca "$TSA_CA" --lock-sha256 "$LOCK_SHA256" --signature "$SIGNATURE"
              --source "$work/challenge_19" --scs "$work/plonk.scs" --release "$work/release")
"$cli" seal-kzg "${release_args[@]}"
# On a separate verifier, restore the evidence and reconstruct the arguments there.
"$cli" verify-kzg "${release_args[@]}"
```

Both commands regenerate genesis, authenticate one Nitro attestation, replay the single update and apply the verified beacon to that output. They derive both KZG bases, the raw gnark proving key, compressed verification key and generated Solidity. Verification hashes independently regenerated bytes and compares every file, including `release.json`.

Archive both states, the single attestation and receipt, policy, image builds, approvals, circuit, lock, timestamp evidence, signed beacon, release and replay log on a separate KZG transcript branch. Use Git LFS for the large files. Split the raw proving key into ordered 2 GiB pieces for transport, reassemble and check its whole-file digest before replay. Test a fresh restore.

The prover consumes `plonk.scs`, `pk.bin` and `vk.bin` with their approved hashes. `PlonkVerifier.sol` is gnark's verifier. The settlement adapter still needs the new selector and the same SP1 public-input checks. Before cutover, prove a real aggregate on the GPU and verify it with the regenerated keys and the settlement adapter on a local fork. Report deployment checks separately.

## Local tests

```bash
(cd enclave && go test -race -count=1 ./... && go test -race -tags devmode -count=1 ./...)
KZG_SOLC="$SOLC_ABSOLUTE_PATH" SP1_PLONK_SCS="$work/plonk.scs" KZG_GENESIS="$work/states/kzg_0000.bin" \
  go -C coordinator test -count=1 -timeout 30m -v ./...
```

With Forge and solc 0.8.36, the small test checks Solidity on a local Osaka EVM. The optional full-input tests decode and reserialize the production-sized genesis and inspect the pinned sparse circuit. These checks do not exercise hardware or constitute production approval.
