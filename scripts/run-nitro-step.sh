#!/usr/bin/env bash
set -euo pipefail

# Executes a single attested AWS Nitro Enclave contribution step on the Nitro host:
#   1. Launches a fresh oneshot Nitro Enclave from the reproducible .eif image.
#   2. Streams <prev.bin> over AF_VSOCK into the enclave and saves <next.bin>,
#      <attestation.cbor>, and <receipt.json> (verifying gnark mpcsetup transition).
#   3. The coordinator verifies each AWS Nitro COSE_Sign1 CBOR attestation against
#      AWS_NitroEnclaves_Root-G1, expected PCR0, input/output SHA-256, and nonce.
#   4. Checks that the enclave ID disappears. Memory erasure depends on Nitro.

usage() {
  cat >&2 <<EOF
usage: $0 \\
  --eif <ceremony-enclave.eif> \\
  --measurements <eif-measurements.json> \\
  --step <1 for kzg, 1..8 for phase2> --ceremony-policy <approved.json> --attestations-dir <archive> \\
  --ceremony-cli <ceremony-cli> \\
  --phase <phase2|kzg> [--approved-pcr0 <required for kzg>] \\
  [--pin-repo <clone> --image-commit <commit>] (required for kzg) \\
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
APPROVED_PCR0=""
IMAGE_ARGS=()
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
    --approved-pcr0) APPROVED_PCR0="$2"; shift 2 ;;
    --phase) PHASE="$2"; shift 2 ;;
    --pin-repo|--image-commit) IMAGE_ARGS+=("$1" "$2"); shift 2 ;;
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

[[ -f "$POLICY" && -n "$ARCHIVE" ]] || usage
[[ ( "$PHASE" == kzg && "$STEP" == 1 ) || ( "$PHASE" == phase2 && "$STEP" =~ ^[1-8]$ ) ]] || usage
mkdir -p "$ARCHIVE"
expected_attestation=$(printf '%s/attestation_%04d.cbor' "$ARCHIVE" "$STEP")
[[ "$(realpath -m "$ATTEST_PATH")" == "$(realpath -m "$expected_attestation")" ]] || { echo "expected $expected_attestation" >&2; exit 2; }
EXPECTED_PCR0="$(jq -r '.Measurements.PCR0' "$MEASUREMENTS_PATH")"
if [[ -z "$EXPECTED_PCR0" || "$EXPECTED_PCR0" == "null" ]]; then
  echo "error: could not read .Measurements.PCR0 from $MEASUREMENTS_PATH" >&2
  exit 1
fi

if [[ "$PHASE" == kzg ]]; then
  [[ "$APPROVED_PCR0" =~ ^[0-9a-f]{96}$ && "$APPROVED_PCR0" =~ [1-9a-f] && "$APPROVED_PCR0" == "$EXPECTED_PCR0" && -z "$R1CS_SHA" ]] || {
    echo "KZG requires the independently approved nonzero PCR0 matching this build and no R1CS" >&2
    exit 1
  }
  "$CEREMONY_CLI" verify-kzg-pin --ceremony-policy "$POLICY" --pcr0 "$APPROVED_PCR0" "${IMAGE_ARGS[@]}"
  nitro-cli describe-eif --eif-path "$EIF_PATH" |
    jq -e --slurpfile expected "$MEASUREMENTS_PATH" '
      .CheckCRC == true and .EifVersion == 4 and .IsSigned == false and
      .Measurements == $expected[0].Measurements
    ' >/dev/null || { echo "KZG image does not match approved measurements" >&2; exit 1; }
  jq -e '.scheme == "x10-bls12381-kzg-nitro-v2" and (.hosts | type == "array" and length == 1)' "$POLICY" >/dev/null
  if compgen -G "$ARCHIVE/attestation_*.cbor" >/dev/null || [[ -e "$OUT_PATH" || -e "$RECEIPT_PATH" ]]; then
    echo "KZG requires a fresh output and an empty attestation archive" >&2
    exit 1
  fi
fi

# KZG emits a single success message only after verified teardown. Preserve
# terminal error diagnostics and the original Groth16 operator output.
progress() {
  if [[ "$PHASE" != kzg ]]; then
    echo "$1"
  fi
}

# nitro-cli may also print progress to stderr. Keep stdout (the launch
# JSON) on its original descriptor and forward diagnostics only on failure.
# Close our saved stdout in the child. The Nitro daemon outlives run-enclave
# and would otherwise keep the LAUNCH_JSON pipe open until enclave teardown.
run_step_tool() {
  if [[ "$PHASE" != kzg ]]; then
    "$@" 3>&-
    return
  fi
  local diagnostics status
  diagnostics=$("$@" 2>&1 >&3 3>&-) || {
    status=$?
    printf '%s\n' "${diagnostics:-$1 failed}" >&2
    return "$status"
  }
} 3>&1

ENCLAVE_ID=""
cleanup() {
  if [[ -n "$ENCLAVE_ID" ]]; then
    # A one-shot enclave may already have exited before its host finishes the math.
    nitro-cli terminate-enclave --enclave-id "$ENCLAVE_ID" >/dev/null 2>&1 || true
    for attempt in {1..15}; do
      if nitro-cli describe-enclaves | jq -e --arg id "$ENCLAVE_ID" 'type=="array" and all(.[]; .EnclaveID != $id)' >/dev/null; then
        progress "==> Confirmed enclave $ENCLAVE_ID is absent"
        ENCLAVE_ID=""
        return 0
      fi
      sleep 1
    done
    echo "could not confirm termination of $ENCLAVE_ID" >&2
    return 1
  fi
}
trap cleanup EXIT

progress "==> Launching fresh AWS Nitro Enclave (memory=${MEMORY_MIB}MiB, cpus=${CPU_COUNT}, PCR0=${EXPECTED_PCR0:0:16}...)"
LAUNCH_JSON="$(run_step_tool nitro-cli run-enclave \
  --eif-path "$EIF_PATH" \
  --memory "$MEMORY_MIB" \
  --cpu-count "$CPU_COUNT")"

ENCLAVE_ID="$(echo "$LAUNCH_JSON" | jq -er '.EnclaveID | select(type=="string" and length>0)')"
ENCLAVE_CID="$(echo "$LAUNCH_JSON" | jq -r '.EnclaveCID')"
progress "==> Enclave booted: ID=$ENCLAVE_ID CID=$ENCLAVE_CID"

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

progress "==> Streaming $PHASE state into Nitro Enclave CID=$ENCLAVE_CID..."
if [[ "$PHASE" == kzg ]]; then
  run_step_tool "$CEREMONY_CLI" "${CLI_ARGS[@]}" "${IMAGE_ARGS[@]}" >/dev/null
else
  "$CEREMONY_CLI" "${CLI_ARGS[@]}"
fi

progress "==> Step complete. Ensuring oneshot enclave is terminated..."
cleanup
ENCLAVE_ID=""
echo "==> Done: $OUT_PATH (attested in $ATTEST_PATH)"
