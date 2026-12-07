#!/usr/bin/env bash
set -euo pipefail

# Executes a single attested AWS Nitro Enclave contribution step on the Nitro host:
#   1. Launches a fresh oneshot Nitro Enclave from the reproducible .eif image.
#   2. Streams <prev.bin> over AF_VSOCK into the enclave and saves <next.bin>,
#      <attestation.cbor>, and <receipt.json> (verifying gnark mpcsetup transition).
#   3. The coordinator verifies each AWS Nitro COSE_Sign1 CBOR attestation against
#      AWS_NitroEnclaves_Root-G1, expected PCR0, input/output SHA-256, and nonce.
#   4. Ensures the enclave has terminated (memory scrubbed by Nitro hypervisor).

usage() {
  cat >&2 <<EOF
usage: $0 \\
  --eif <ceremony-enclave.eif> \\
  --measurements <eif-measurements.json> \\
  --step <1..8> --ceremony-policy <approved.json> --attestations-dir <archive> \\
  --ceremony-cli <ceremony-cli> \\
  --phase <phase1|phase2> \\
  --in <prev.bin> \\
  --out <next.bin> \\
  --attestation <attestation.cbor> \\
  --receipt <receipt.json> \\
  [--r1cs-sha256 <hex>] \\
  [--label <contributor-label>] \\
  [--memory-mib <196608>] \\
  [--cpu-count <24>] \\
  [--port <5000>]
EOF
  exit 2
}

EIF_PATH=""
MEASUREMENTS_PATH=""
CEREMONY_CLI=""
STEP=""
POLICY=""
ARCHIVE=""
PHASE="phase2"
IN_PATH=""
OUT_PATH=""
ATTEST_PATH=""
RECEIPT_PATH=""
R1CS_SHA=""
LABEL="aws-nitro-enclave"
MEMORY_MIB="${ENCLAVE_MEMORY_MIB:-196608}"
CPU_COUNT="${ENCLAVE_CPU_COUNT:-24}"
VSOCK_PORT="5000"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --eif) EIF_PATH="$2"; shift 2 ;;
    --measurements) MEASUREMENTS_PATH="$2"; shift 2 ;;
    --ceremony-cli) CEREMONY_CLI="$2"; shift 2 ;;
    --step) STEP="$2"; shift 2 ;;
    --ceremony-policy) POLICY="$2"; shift 2 ;;
    --attestations-dir) ARCHIVE="$2"; shift 2 ;;
    --phase) PHASE="$2"; shift 2 ;;
    --in) IN_PATH="$2"; shift 2 ;;
    --out) OUT_PATH="$2"; shift 2 ;;
    --attestation) ATTEST_PATH="$2"; shift 2 ;;
    --receipt) RECEIPT_PATH="$2"; shift 2 ;;
    --r1cs-sha256) R1CS_SHA="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --memory-mib) MEMORY_MIB="$2"; shift 2 ;;
    --cpu-count) CPU_COUNT="$2"; shift 2 ;;
    --port) VSOCK_PORT="$2"; shift 2 ;;
    *) echo "unknown flag: $1" >&2; usage ;;
  esac
done

[[ -n "$EIF_PATH" && -n "$MEASUREMENTS_PATH" && -n "$CEREMONY_CLI" && -n "$IN_PATH" && -n "$OUT_PATH" && -n "$ATTEST_PATH" && -n "$RECEIPT_PATH" ]] || usage

[[ "$STEP" =~ ^[1-8]$ && -f "$POLICY" && -n "$ARCHIVE" && "$PHASE" == phase2 ]] || usage
mkdir -p "$ARCHIVE"
expected_attestation=$(printf '%s/attestation_%04d.cbor' "$ARCHIVE" "$STEP")
[[ "$(realpath -m "$ATTEST_PATH")" == "$(realpath -m "$expected_attestation")" ]] || { echo "expected $expected_attestation" >&2; exit 2; }
EXPECTED_PCR0="$(jq -r '.Measurements.PCR0' "$MEASUREMENTS_PATH")"
if [[ -z "$EXPECTED_PCR0" || "$EXPECTED_PCR0" == "null" ]]; then
  echo "error: could not read .Measurements.PCR0 from $MEASUREMENTS_PATH" >&2
  exit 1
fi

ENCLAVE_ID=""
cleanup() {
  if [[ -n "$ENCLAVE_ID" ]]; then
    nitro-cli terminate-enclave --enclave-id "$ENCLAVE_ID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "==> Launching fresh AWS Nitro Enclave (memory=${MEMORY_MIB}MiB, cpus=${CPU_COUNT}, PCR0=${EXPECTED_PCR0:0:16}...)"
LAUNCH_JSON="$(nitro-cli run-enclave \
  --eif-path "$EIF_PATH" \
  --memory "$MEMORY_MIB" \
  --cpu-count "$CPU_COUNT")"

ENCLAVE_ID="$(echo "$LAUNCH_JSON" | jq -r '.EnclaveID')"
ENCLAVE_CID="$(echo "$LAUNCH_JSON" | jq -r '.EnclaveCID')"
echo "==> Enclave booted: ID=$ENCLAVE_ID CID=$ENCLAVE_CID"

# Give enclave kernel + Go listener a brief moment to bind AF_VSOCK.
sleep 2

CLI_ARGS=(
  contribute-enclave
  --step "$STEP" --ceremony-policy "$POLICY" --attestations-dir "$ARCHIVE" --pcr0 "$EXPECTED_PCR0"
  --phase "$PHASE"
  --in "$IN_PATH"
  --out "$OUT_PATH"
  --attestation "$ATTEST_PATH"
  --receipt "$RECEIPT_PATH"
  --cid "$ENCLAVE_CID"
  --port "$VSOCK_PORT"
  --label "$LABEL"
)
if [[ -n "$R1CS_SHA" ]]; then
  CLI_ARGS+=(--r1cs-sha256 "$R1CS_SHA")
fi

echo "==> Streaming $PHASE state into Nitro Enclave CID=$ENCLAVE_CID..."
"$CEREMONY_CLI" "${CLI_ARGS[@]}"

echo "==> Step complete. Ensuring oneshot enclave is terminated..."
cleanup
ENCLAVE_ID=""
echo "==> Done: $OUT_PATH (attested in $ATTEST_PATH)"
