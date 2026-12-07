#!/usr/bin/env bash
set -euo pipefail

# Builds the reproducible Docker image and AWS Nitro Enclave Image Format (.eif)
# file, recording PCR0 / PCR1 / PCR2 measurements for public verification.
#
# Run on the Nitro EC2 host (Amazon Linux 2023 with nitro-cli + docker installed),
# or pass --docker-only locally to verify the static Go binary build.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${OUT_DIR:-$SCRIPT_DIR/out}"
IMAGE_TAG="${IMAGE_TAG:-x10-bls-ceremony-enclave:v1}"
DOCKER_ONLY=false

if [[ "${1:-}" == "--docker-only" ]]; then
  DOCKER_ONLY=true
fi

mkdir -p "$OUT_DIR"

export SOURCE_DATE_EPOCH=0

echo "==> Building reproducible linux/amd64 enclave Docker image: $IMAGE_TAG"
docker buildx build \
  --platform linux/amd64 \
  --provenance=false \
  --sbom=false \
  --output "type=docker,rewrite-timestamp=true,name=$IMAGE_TAG" \
  -f "$SCRIPT_DIR/Dockerfile" \
  "$SCRIPT_DIR"

IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE_TAG")"
echo "==> Built Docker image ID: $IMAGE_ID"

# Extract binary SHA-256 for independent cross-check.
CID="$(docker create --platform linux/amd64 "$IMAGE_TAG")"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT
docker cp "$CID:/enclave-contributor" "$OUT_DIR/enclave-contributor.amd64"
docker rm -f "$CID" >/dev/null 2>&1 || true
trap - EXIT

BIN_SHA256="$(sha256sum "$OUT_DIR/enclave-contributor.amd64" | awk '{print $1}')"
echo "==> Static binary SHA-256: $BIN_SHA256"

if [[ "$DOCKER_ONLY" == "true" ]]; then
  echo "==> --docker-only set; skipping nitro-cli build-enclave."
  exit 0
fi

if ! command -v nitro-cli >/dev/null 2>&1; then
  echo "error: nitro-cli not found (run on Amazon Linux 2023 Nitro host, or pass --docker-only)" >&2
  exit 1
fi

EIF_PATH="$OUT_DIR/ceremony-enclave.eif"
MEASUREMENTS_PATH="$OUT_DIR/eif-measurements.json"

echo "==> Building AWS Nitro EIF: $EIF_PATH"
nitro-cli build-enclave \
  --docker-uri "$IMAGE_TAG" \
  --output-file "$EIF_PATH" \
  > "$MEASUREMENTS_PATH"

EIF_SHA256="$(sha256sum "$EIF_PATH" | awk '{print $1}')"
echo "==> Built EIF SHA-256: $EIF_SHA256"
echo "==> Measurements ($MEASUREMENTS_PATH):"
cat "$MEASUREMENTS_PATH"
