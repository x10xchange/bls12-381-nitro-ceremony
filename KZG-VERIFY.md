# Verify the PLONK KZG contribution

Anyone with the public files can verify which Nitro image signed the input and output digests. The Go verifier runs offline once built. No AWS account, private API, prover, submodule or running enclave is required. [Try the small hardware rehearsal](coordinator/testdata/kzg-rehearsal/README.md).

## Establish the expected image and contribution

Use Linux with Git, jq, OpenSSL 3 and Go 1.26.8. Independently obtain the accepted full image commit ID, reproduced PCR0, pre-beacon lock SHA-256 and trusted timestamping CA. A personal reviewer key is unnecessary. A Git commit identifies an exact record. It does not identify who reviewed it or establish when it was published.

Set `PIN_REPO` to a local clone of the KZG history, `TRANSCRIPT` to the absolute path of its `kzg-transcript/` directory, and `TSA_CA` to an independently trusted PEM file. Use the recorded values for `IMAGE_COMMIT`, `APPROVED_PCR0` and `LOCK_SHA256`. Reject an unexpected policy, parent or source revision. Never copy expectations from the result being checked.

```bash
set -euo pipefail
git -C "$PIN_REPO" fsck --strict
git --no-replace-objects -C "$PIN_REPO" cat-file blob "$IMAGE_COMMIT:kzg-transcript/image-pin.json" |
  cmp - "$TRANSCRIPT/image-pin.json"
jq -e --arg pcr "$APPROVED_PCR0" --slurpfile policy "$TRANSCRIPT/ceremony-policy.json" \
  '.pcr0 == $pcr and [.policy] == $policy' "$TRANSCRIPT/image-pin.json" >/dev/null
SOURCE_REVISION=$(jq -er .source_revision "$TRANSCRIPT/image-pin.json")
```

## Run the offline check

Use a reviewed checkout and Go 1.26.8. Set `TRANSCRIPT` to the directory holding the published KZG files, `APPROVED_PCR0` to the 96 lowercase hex digits and `LOCK_SHA256` to the 64 lowercase hex digits. The historical Groth16 files in `transcript/` belong to a different ceremony.

```bash
set -euo pipefail
mkdir -p out
CGO_ENABLED=0 go -C coordinator build -mod=readonly -trimpath -buildvcs=false -o ../out/ceremony-cli .
verify=(./out/ceremony-cli verify-kzg-evidence
        --pin-repo "$PIN_REPO" --image-commit "$IMAGE_COMMIT" --tsa-ca "$TSA_CA"
        --transcript "${TRANSCRIPT:?}" --pcr0 "${APPROVED_PCR0:?}"
        --lock-sha256 "${LOCK_SHA256:?}")
"${verify[@]}" --claims-only
```

The compact check reads these records. It skips the two large states. The legacy `verify-kzg-attestation` command remains available for the earlier rehearsal and does not check the Git pin or timestamp.

| File relative to the transcript | What is checked |
|---|---|
| `image-pin.json` at the recorded Git commit | Exact image record and Git commit bound to the signed nonce |
| `lock.json.tsr` | [OpenSSL](https://docs.openssl.org/3.5/man1/openssl-ts/) verifies the RFC 3161 signature and SHA-256 of the lock at the signed time. Require a one-minute margin after Nitro and before the locked round. |
| `ceremony-policy.json` | KZG v2, one assigned parent, ceremony ID and pinned Filecoin genesis |
| `docs/attestation_0001.cbor` | Raw Nitro COSE signature, certificate chain, PCR0, PCR4, nonce length, signed step and both state digests |
| `lock.json` | External hash and byte-for-byte reconstruction from the validated policy, authenticated claims, document digest and locked quicknet round |

To identify the actual bytes produced by the enclave, also download `states/kzg_0000.bin` and `states/kzg_0001.bin` (1,610,613,112 bytes each). In a checkout of the KZG transcript branch, initialize Git LFS locally before pulling. Run from the repository root. Both lines from `ls-files` should have a star indicating that the actual bytes are checked out.

```bash
git lfs install --local
git lfs pull --include='kzg-transcript/states/*.bin'
git lfs ls-files --include='kzg-transcript/states/*.bin'
```

Run the default check in the same shell as the compact check.

```bash
"${verify[@]}"
```

Require a zero exit code and `image_commit_verified`, `lock_timestamp_verified`, `nitro_attestation_verified` and `state_files_verified` set to `true`. The verifier hashes both files. Missing files and LFS pointers fail. The optional operator receipt is never trusted. Archive the raw CBOR exactly as emitted.

## Rebuild the pinned image

Use a clean checkout at the independently authenticated source commit and the exact approved policy. Use Docker with Buildx, jq and the x86-64 Amazon Linux 2023 Nitro CLI and devel packages `1.5.3-0.amzn2023`. The build checks the [CLI and boot files](enclave/nitro-tools.sha256) and uses Docker images pinned by digest. On Linux you can set `NITRO_TOOLS_ROOT` to a directory containing the extracted `usr/bin/nitro-cli` and `usr/share/nitro_enclaves/blobs/`. No enclave is launched.

```bash
OUT_SRC=$(mktemp -d)
git --no-replace-objects clone --quiet --no-local --no-checkout "$PIN_REPO" "$OUT_SRC"
git -C "$OUT_SRC" checkout --detach "$SOURCE_REVISION"
export CEREMONY_POLICY="$TRANSCRIPT/ceremony-policy.json"
export OUT_DIR="$(mktemp -d)"
"$OUT_SRC/enclave/build-eif.sh"
cmp "$TRANSCRIPT/image-pin.json" "$OUT_DIR/image-pin.json"
test "$(jq -er .pcr0 "$OUT_DIR/image-pin.json")" = "$APPROVED_PCR0"
```

The build record binds the source commit, canonical policy, executable SHA-256 and PCR0/1/2. Whole EIF hashes may vary with metadata. Rebuilding checks that the reviewed source yields the measured image. Nitro signs the measurements, nonce and user data. The signed nonce ties the contribution to the record as follows. Concatenate raw bytes, using one zero byte for each `00` separator and raw 32-byte SHA-256 digests.

```text
pin   = SHA256(ASCII("x10-kzg-image-commit-v1") || 00 || ASCII(full lowercase commit ID) || 00 || exact image-pin.json bytes)
nonce = SHA256(pin || hex_decode(signed extra_entropy_sha256))
```

This binding does not attest reviewer identity, Git publication time or an availability zone. Obtain a timestamping authority's trust anchor and accuracy policy independently. The timestamp proves existence by a time under that authority's trust assumptions. It cannot prove uniqueness of the commitment. Preserve the pin commit and its ancestors when publishing the archive.

## What the checks establish

The [protocol verifier](enclave/protocol/chain.go) uses the pinned nitrite dependency and its embedded [AWS Nitro root](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html). The SHA-256 fingerprint of the DER root certificate is `641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b`. It validates the certificate chain at the signed document time and checks the ES384 signature. Offline verification does not perform online revocation checks. [PCR0 measures the image and PCR4 identifies the parent](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html). A zero debug measurement fails.

The [measured program](enclave/server.go) authenticates the starting state, makes the update, hashes its serialized output and requests the signed document. The caller cannot supply the output digest. The host-chosen nonce is not an independent freshness witness. Attestation alone cannot prove erasure, entropy quality, uniqueness of execution, or the timing of external publication.

For an independent mathematical check, run the command below. To reproduce the final keys and Solidity, follow [release replay](KZG.md#derive-and-replay) with the complete Filecoin source, SP1 circuit, witnessed lock and verified beacon. Neither attestation mode performs these computations.

```bash
./out/ceremony-cli verify-chain --phase kzg \
  "$TRANSCRIPT/states/kzg_0000.bin" "$TRANSCRIPT/states/kzg_0001.bin"
```
