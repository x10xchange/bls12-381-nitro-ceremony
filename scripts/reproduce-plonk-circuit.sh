#!/usr/bin/env bash
# Rebuild the terminal verifier from an ordinary SP1 example on CPU.
set -euo pipefail
[[ $# == 1 ]] || { echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2; exit 2; }
out=$(realpath -m "$1")
cd "$(dirname "$0")/.."
export GIT_NO_REPLACE_OBJECTS=1 GOWORK=off GOTOOLCHAIN=go1.26.8 RUSTUP_TOOLCHAIN=1.97.1
CARGO_TARGET_DIR=$(realpath -m "${CARGO_TARGET_DIR:-$out/target}")
export CARGO_TARGET_DIR
pin() { jq -er ".sp1.$1" coordinator/kzg-inputs.json; }
revision=$(pin exporter_submodule)
release=$(jq -er .release_commit kzg-transcript/replay.json)
if [[ $(git rev-parse HEAD:sp1) != "$revision" || $(git -C sp1 rev-parse HEAD) != "$revision" ||
      $(git rev-parse "$release:sp1") != "$(pin original_exporter_submodule)" ]]; then
    echo "SP1 pin mismatch. Check Git history and initialize the pinned submodule." >&2
    exit 1
fi

mkdir -m 700 "$out"
mkdir "$out/sp1"
git -C sp1 archive "$revision" | tar xf - -C "$out/sp1"
git archive HEAD sp1-r1cs | tar xf - -C "$out"
printf '%s  %s\n' "$(pin wrap_vk_sha256)" "$out/sp1/crates/prover/wrap_vk.bin" | sha256sum -c -
(
    cd "$out/sp1"
    cargo build --locked --release -p sp1-sdk --features terminal --bin terminal_witness
    cargo rustc --locked --release -p sp1-recursion-gnark-ffi --lib --crate-type cdylib
)

# The pinned 64-bit Fibonacci ELF has an empty public journal. The proof
# supplies a template for the universal verifier, independent of settlement.
lib="$CARGO_TARGET_DIR/release"
: > "$out/journal.bin"
{
    jq -cn --args '$ARGS.positional' "$out/sp1/crates/eval/programs/fibonacci/input.bin" "$out/compressed.bin"
    jq -cn --args '$ARGS.positional' "$out/compressed.bin" "$out/journal.bin" "$out/witness.json"
} | "$lib/terminal_witness" \
    "$out/sp1/sp1-gpu/crates/prover_components/programs/fibonacci/riscv64im-succinct-zkvm-elf" \
    "$out/constraints.json"
printf '%s  %s\n' "$(pin constraints_json_sha256)" "$out/constraints.json" | sha256sum -c -
CGO_ENABLED=1 CGO_LDFLAGS="-L$lib -lsp1_recursion_gnark_ffi -Wl,-rpath,$lib" \
    go -C "$out/sp1-r1cs" run -mod=readonly . --plonk --witness-dir "$out" --out "$out/plonk.scs"
hash=$(pin scs_sha256)
[[ $hash == "$(jq -er .plonk_scs_sha256 kzg-transcript/release/release.json)" ]]
printf '%s  %s\n' "$hash" "$out/plonk.scs" | sha256sum -c -
