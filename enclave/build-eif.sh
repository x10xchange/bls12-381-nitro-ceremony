#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
out_dir=${OUT_DIR:-$script_dir/out}
image_tag=${IMAGE_TAG:-x10-bls-ceremony-enclave:v1}
case "${1:-}" in
  "") docker_only=false ;;
  --docker-only) docker_only=true ;;
  *) echo "usage: $0 [--docker-only]" >&2; exit 2 ;;
esac

revision=$(git -C "$script_dir" rev-parse HEAD)
prefix=$(git -C "$script_dir" rev-parse --show-prefix)
mkdir -p "$out_dir"
work=$(mktemp -d)
builder=""
container=""
cleanup() {
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null || true; fi
  if [[ -n "$builder" ]]; then docker buildx rm "$builder" >/dev/null || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/context" "$work/result"
# Build only the tracked enclave source at this revision.
git -C "$(git -C "$script_dir" rev-parse --show-toplevel)" archive "$revision:${prefix%/}" | tar -x -C "$work/context"
# Embed the reviewed public run policy in the measured binary. Canonicalize it
# so file formatting on independent builders cannot change the measurement.
jq -ceS '
  def digest: type=="string" and test("^[0-9a-f]{64}$") and test("[1-9a-f]");
  select((.ceremony_id|digest) and (.genesis_sha256|digest))
  | select((keys == ["ceremony_id","genesis_sha256","hosts","r1cs_sha256"] and (.r1cs_sha256|digest)
            and (.hosts | length==4 and (map(.instance_id)|unique|length)==4 and (map(.zone_id)|unique|length)>=3))
        or (keys == ["ceremony_id","genesis_sha256","hosts","scheme"] and .scheme == "x10-bls12381-kzg-nitro-v2" and (.hosts|length==1)
            and .genesis_sha256 == "e55238946be5f96453430210e724567437f7d4b7075fe538e0d5cedcf6f4ee18"))
  | select(.hosts | type=="array"
      and all(.[]; keys==["instance_id","zone_id"] and (.instance_id|test("^i-[0-9a-f]{17}$")) and (.zone_id|test("^[a-z0-9]+-az[1-9][0-9]*$"))))
' "${CEREMONY_POLICY:?set CEREMONY_POLICY to the approved run policy}" > "$work/context/protocol/ceremony.json"
if ! "$docker_only"; then
  # A reviewer can unpack the same pinned RPMs without installing them as root.
  tools_root=$(realpath "${NITRO_TOOLS_ROOT:-/}")
  (cd "$tools_root" && sed 's|  /|  |' "$work/context/nitro-tools.sha256" | sha256sum --check -)
  nitro_cli="$tools_root/usr/bin/nitro-cli"
fi

echo "Building linux/amd64 enclave from $revision"
builder=$(docker buildx create --driver docker-container \
  --driver-opt image=moby/buildkit@sha256:c457984bd29f04d6acc90c8d9e717afe3922ae14665f3187e0096976fe37b1c8)
export SOURCE_DATE_EPOCH=0
docker buildx build --builder "$builder" --platform linux/amd64 \
  --provenance=false --sbom=false --build-arg SOURCE_DATE_EPOCH=0 \
  --tag "$image_tag" --output "type=docker,dest=$work/image.tar,rewrite-timestamp=true" \
  "$work/context"
docker load --input "$work/image.tar"
container=$(docker create --platform linux/amd64 "$image_tag")
docker cp "$container:/enclave-contributor" "$work/result/enclave-contributor.amd64"
if ! "$docker_only"; then
  export NITRO_CLI_BLOBS="$tools_root/usr/share/nitro_enclaves/blobs"
  export NITRO_CLI_LOGS_PATH="$work"
  export NITRO_CLI_ARTIFACTS="$work/nitro-artifacts"
  "$nitro_cli" build-enclave --docker-uri "$image_tag" \
    --output-file "$work/result/ceremony-enclave.eif" > "$work/result/eif-measurements.json"
  "$nitro_cli" describe-eif --eif-path "$work/result/ceremony-enclave.eif" > "$work/description.json"
  jq -e --slurpfile built "$work/result/eif-measurements.json" '
    .EifVersion == 4 and .CheckCRC == true and .IsSigned == false and .Measurements == $built[0].Measurements and
    (.Measurements | .HashAlgorithm == "Sha512_48 { .. }" and
      ([.PCR0, .PCR1, .PCR2] | all(type == "string" and test("^[0-9a-f]{96}$") and test("[1-9a-f]"))))
  ' "$work/description.json" >/dev/null
  if jq -e '.scheme == "x10-bls12381-kzg-nitro-v2"' "$work/context/protocol/ceremony.json" >/dev/null; then
    # Compare this record across builders BEFORE approval. EIF build timestamps
    # and Docker metadata vary even when every measured section matches.
    binary_sha=$(sha256sum "$work/result/enclave-contributor.amd64" | cut -d' ' -f1)
    jq -Se --arg revision "$revision" --arg binary "$binary_sha" \
      --slurpfile policy "$work/context/protocol/ceremony.json" '
        select($policy | length == 1) |
        {source_revision: $revision, binary_sha256: $binary, policy: $policy[0],
         pcr0: .Measurements.PCR0, pcr1: .Measurements.PCR1, pcr2: .Measurements.PCR2}
      ' "$work/result/eif-measurements.json" > "$work/result/image-pin.json"
  fi
  cat "$work/result/eif-measurements.json"
fi
(cd "$work/result" && sha256sum *)
mv "$work/result/"* "$out_dir/"
