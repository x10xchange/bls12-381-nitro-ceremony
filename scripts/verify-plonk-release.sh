#!/usr/bin/env bash
# Read-only check of the archived production release, optionally including full KZG replay.
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 REBUILT_DIRECTORY (CHALLENGE_19 | --artifacts-only)" >&2; exit 2; }
out=$(realpath -e "$1")
source_file=$2
if [[ $source_file != --artifacts-only ]]; then
    source_file=$(realpath -e "$source_file")
fi
cd "$(dirname "$0")/.."
export GIT_NO_REPLACE_OBJECTS=1 GOWORK=off GOTOOLCHAIN=go1.26.8
transcript=006bcf863dc179f5047aff1ddbfbff97bb328ceb
t="$PWD/kzg-transcript"
git merge-base --is-ancestor "$transcript" HEAD
git diff --exit-code --stat "$transcript" HEAD -- kzg-transcript
git diff --exit-code --stat HEAD -- kzg-transcript
cmp "$out/plonk.scs" "$t/plonk.scs"
tmp=$(mktemp -d "$out/replay.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
export TMPDIR="$tmp"

# Take reference values from the pinned historical commit, outside the working files.
git show "$transcript:kzg-transcript/replay.json" > "$tmp/replay.json"
git show "$transcript:kzg-transcript/run-plan.json" > "$tmp/plan.json"
cmp "$tmp/plan.json" "$t/run-plan.json"
openssl x509 -in "$t/timestamp/sigstore-root.pem" -outform DER -out "$tmp/root.der"
printf '%s  %s\n' "$(jq -er .timestamp.root_der_sha256 "$tmp/plan.json")" "$tmp/root.der" | sha256sum -c -
openssl x509 -inform DER -in "$tmp/root.der" -out "$tmp/root.pem"
for name in run-plan lock; do
    openssl ts -verify -in "$t/$name.json.tsr" -data "$t/$name.json" -CAfile "$tmp/root.pem"
done
CGO_ENABLED=0 go -C coordinator build -mod=readonly -trimpath -buildvcs=false -o "$tmp/cli" .
auth=(--pin-repo "$PWD" --image-commit "$(jq -er .image_commit "$tmp/plan.json")"
      --pcr0 "$(jq -er .pcr0 "$tmp/plan.json")" --tsa-ca "$tmp/root.pem"
      --lock-sha256 "$(jq -er .lock_sha256 "$tmp/replay.json")")
"$tmp/cli" verify-kzg-evidence "${auth[@]}" --transcript "$t"

# Keep the LFS checkout unchanged. Verify the assembled PK against the whole-file digest.
mkdir "$tmp/release"
ln -s "$t"/release/{release.json,vk.bin,PlonkVerifier.sol,canonical.bin,lagrange.bin} "$tmp/release/"
(
    cd "$tmp/release"
    jq -er '.release_sha256 + "  release.json"' ../replay.json | sha256sum -c -
    printf '%s  %s\n' "$(jq -er .plonk_scs_sha256 release.json)" "$out/plonk.scs" | sha256sum -c -
    cat "$t"/release/pk.bin.part-{000,001,002,003} > pk.bin
    jq -er '.sha256 | to_entries[] | .value + "  " + .key' release.json | sha256sum --strict -c -
)
if [[ $source_file == --artifacts-only ]]; then
    echo "Evidence and artifacts verified. Skipped Filecoin and KZG mathematical replay."
    exit 0
fi

"$tmp/cli" verify-kzg "${auth[@]}" --ceremony-policy "$t/ceremony-policy.json" \
    --states-dir "$t/states" --attestations-dir "$t/docs" --lock "$t/lock.json" \
    --signature "$(jq -er .signature "$t/beacon.json")" --source "$source_file" \
    --scs "$out/plonk.scs" --release "$tmp/release"
