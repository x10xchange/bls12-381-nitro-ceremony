# BLS12-381 KZG ceremony for SP1 PLONK

This history contains the KZG source and evidence for one AWS Nitro update to the authenticated Filecoin powers. It can be cloned and mirrored separately. Preserve commit IDs, including the original image pin, and transfer all Git LFS objects when mirroring.

* [Verify the measured program, signed contribution and pre-beacon lock](KZG-VERIFY.md).
* [Reconstruct the inputs and replay the release](KZG.md).
* [Try the compact hardware rehearsal](coordinator/testdata/kzg-rehearsal/README.md). The rehearsal has its own policy and predates the Git pin.

The [completed transcript](kzg-transcript/README.md) ends at `006bcf863dc179f5047aff1ddbfbff97bb328ceb`. Its [replay record](kzg-transcript/replay.json) describes a fresh Git LFS restore and full verification by the original operator. Later commits update the SP1 checkout and reproduction tools while preserving that transcript.

## Reproduce the released circuit

The [original release](https://github.com/x10xchange/bls12-381-nitro-ceremony/commit/3bc03901aa7416b3286e0ac8f2b1f2f0e60677c4) used SP1 `399488b53cec6e6455feec5528641dfaa4f53ed7`. The rollout pins [SP1 v6.4 with the BLS terminal](https://github.com/x10xchange/sp1/commit/6e362e9966ded20d4f02ebb55a57c283b90be04a). The [input record](coordinator/kzg-inputs.json) preserves both revisions. Their common output is the same 27,324,730-gate sparse circuit.

Use a clean, full-history checkout. For a circuit-only rebuild, clone with `GIT_LFS_SKIP_SMUDGE=1` to skip the large transcript files. On x86-64 Linux use Bash, jq, Git, Rust 1.97.1 via rustup, Go 1.26.8, a C/C++ toolchain, pkg-config, OpenSSL development files and protoc. Choose a new output directory on a large volume.

```bash
set -euo pipefail
git submodule update --init -- sp1
out=/path/to/new-output-directory
scripts/reproduce-plonk-circuit.sh "$out"
```

The CPU build uses SP1's bundled Fibonacci example to generate a fresh proof and witness. It checks the wrap key, the verifier instructions and the serialized circuit against their pinned SHA-256 digests. The private settlement inputs and a GPU are unnecessary. The proof and witness can vary. The circuit must match the release exactly.

## Verify the archive or replay the full release

Independently check the image commit, PCR0, lock hash and Sigstore timestamp root [as described here](KZG-VERIFY.md). The helper uses the references from the pinned transcript commit. Restoring the release requires Git LFS, OpenSSL 3 and space for the LFS cache, checkout and reassembled proving key.

```bash
git lfs install --local
git lfs pull --include='kzg-transcript/**' --exclude=''
scripts/verify-plonk-release.sh "$out" --artifacts-only
```

This checks the Nitro evidence, state digests, both timestamp signatures, rebuilt circuit and release files. To also verify the mathematics, supply the full, uncompressed 77,309,411,488-byte [Filecoin challenge](coordinator/filecoin-phase1.json) in place of `--artifacts-only`.

```bash
scripts/verify-plonk-release.sh "$out" /path/to/challenge_19
```

Full replay authenticates the Filecoin input, checks the update and drand round, and derives both KZG bases, both keys and Solidity for comparison. It uses scratch space under the output directory. Neither command makes a contribution or writes to the transcript. Image reproduction and the limits of attestation are covered in [KZG-VERIFY.md](KZG-VERIFY.md).

## Verify a GitHub replay

Run [Verify production PLONK release](.github/workflows/verify-production-release.yml) manually on `main`. Both jobs use `ubuntu-latest-8-cores`. While the repositories are private, configure the existing GitHub App via `APP_ID` and `APP_PEM` with read access to `x10xchange/sp1`. Allow several hours.

The first job restores the pinned transcript via Git LFS and [rebuilds the enclave image](KZG-VERIFY.md#rebuild-the-pinned-image) from the original source revision and ceremony policy. It checks the rebuilt binary digest and PCR0/1/2 against the [approved image record](kzg-transcript/image-pin.json). It then rebuilds the SP1 circuit, downloads all of `challenge_19` and runs the full verification above. The original AWS signature must authenticate the same PCR0 and the exact state hashes used in the replay. No enclave is launched. The second job signs the successful report on a fresh runner.

Download the `production-verification-<attempt>` artifact and keep both files together. Obtain the full workflow commit from the reviewed merge on `main` independently of the report. From the extracted directory, verify the signature and the workflow identity with GitHub CLI.

```bash
repo=x10xchange/bls12-381-nitro-ceremony
gh attestation verify verification.json --bundle verification.sigstore.json \
  --repo "$repo" --deny-self-hosted-runners \
  --signer-workflow "$repo/.github/workflows/verify-production-release.yml" \
  --source-ref refs/heads/main --source-digest "${WORKFLOW_COMMIT:?}" --signer-digest "$WORKFLOW_COMMIT"
```

Require `nitro_attestation_verified`, `kzg_math_verified` and `release_verified` to be true. Compare `rebuilt_image` with the approved image record and `rebuilt_image.pcr0` with `lock.pcr0`. Compare the input, lock and release records with the independently pinned versions, including the circuit, proving key, verification key and Solidity digests. The signature identifies the GitHub workflow that ran the replay. The replay uses this organization's code and the same gnark implementation. It cannot establish secret erasure or circuit soundness.

## Host bootstrap

Check `cloud-init status --wait`, the completion message in `/var/log/bls-ceremony-bootstrap.log`, and `systemctl is-active docker nitro-enclaves-allocator`. Confirm the pinned Nitro CLI and tools, allocator configuration and an empty `nitro-cli describe-enclaves` response.
