# BLS12-381 KZG ceremony for SP1 PLONK

This history contains the KZG source and evidence for one AWS Nitro update to the authenticated Filecoin powers. It can be cloned and mirrored separately. Preserve commit IDs, including the original image pin, and transfer all Git LFS objects when mirroring.

* [Verify the measured program, signed contribution and pre-beacon lock](KZG-VERIFY.md).
* [Reconstruct the inputs and replay the release](KZG.md).
* [Try the compact hardware rehearsal](coordinator/testdata/kzg-rehearsal/README.md). The rehearsal has its own policy and predates the Git pin.

The first commit supplies the build source. A later commit records the candidate image and policy under `kzg-transcript/`. The approved image commit and PCR0 must be obtained independently. A candidate alone is insufficient evidence of a contribution or a completed ceremony.

## Host bootstrap

Check `cloud-init status --wait`, the completion message in `/var/log/bls-ceremony-bootstrap.log`, and `systemctl is-active docker nitro-enclaves-allocator`. Confirm the pinned Nitro CLI and tools, allocator configuration and an empty `nitro-cli describe-enclaves` response.

## SP1 inputs for key derivation

Only full release replay needs the SP1 checkout. These steps generate the wrap inputs and native library for the sparse circuit exporter. Verify the [pinned input digests](coordinator/kzg-inputs.json) before accepting the result.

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
wrapped="$wrap_work/wrapped"
```
