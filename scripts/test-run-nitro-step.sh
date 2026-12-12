#!/usr/bin/env bash
# Exercise the real shell pipeline with a long-lived Nitro daemon stand-in.
set -euo pipefail
runner=${1:-$(dirname "$0")/run-nitro-step.sh}
tmp=$(mktemp -d)
cleanup() {
  if [[ -s "$tmp/pid" ]]; then kill "$(cat "$tmp/pid")" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
export TEST_DIR="$tmp" PATH="$tmp:$PATH"
cat > "$tmp/nitro-cli" <<'MOCK'
#!/usr/bin/env bash
set -eu
case "$1" in
  describe-eif)
    jq --argjson good "${CRC_OK:-true}" '. + {CheckCRC:$good,EifVersion:4,IsSigned:false}' "$TEST_DIR/measures" ;;
  run-enclave)
    # Like nitro-cli, disconnect stdio but keep all other descriptors.
    sleep 60 </dev/null >/dev/null 2>&1 &
    echo "$!" > "$TEST_DIR/pid"
    echo 'launch diagnostic' >&2
    echo '{"EnclaveID":"test","EnclaveCID":17}' ;;
  terminate-enclave) kill "$(cat "$TEST_DIR/pid")" ;;
  describe-enclaves) echo '[]' ;;
  *) exit 2 ;;
esac
MOCK
cat > "$tmp/ceremony-cli" <<'MOCK'
#!/usr/bin/env bash
set -eu
if [[ "$1" == verify-kzg-pin ]]; then
  [[ "$*" == *"--pin-repo test.git"* ]] || exit 5
  exit "${PIN_STATUS:-0}"
fi
kill -0 "$(cat "$TEST_DIR/pid")"
[[ "$1" == contribute-enclave && "$*" == *"--cid 17 "* ]] || exit 3
echo connected > "$TEST_DIR/client"
echo 'client diagnostic' >&2
exit "${CLIENT_STATUS:-0}"
MOCK
chmod +x "$tmp/nitro-cli" "$tmp/ceremony-cli"
pcr=$(printf '1%.0s' {1..96})
echo '{"scheme":"x10-bls12381-kzg-nitro-v2","hosts":[{}]}' > "$tmp/policy"
printf '{"Measurements":{"PCR0":"%s"}}\n' "$pcr" > "$tmp/measures"
args=(--eif test --measurements "$tmp/measures" --ceremony-cli "$tmp/ceremony-cli"
      --step 1 --ceremony-policy "$tmp/policy" --attestations-dir "$tmp" --in genesis
      --out "$tmp/state" --attestation "$tmp/attestation_0001.cbor" --receipt "$tmp/receipt")
args+=(--pin-repo test.git)
status=0
PIN_STATUS=6 bash "$runner" "${args[@]}" --phase kzg --approved-pcr0 "$pcr" || status=$?
[[ "$status" == 6 && ! -e "$tmp/pid" ]]
status=0
CRC_OK=false bash "$runner" "${args[@]}" --phase kzg --approved-pcr0 "$pcr" 2>"$tmp/err" || status=$?
[[ "$status" != 0 && ! -e "$tmp/pid" ]]
grep -q "image does not match" "$tmp/err"
for phase in kzg phase2; do
  rm -f "$tmp/client"
  timeout 8 bash "$runner" "${args[@]}" --phase "$phase" --approved-pcr0 "$pcr" >"$tmp/out" 2>"$tmp/err"
  grep -qx connected "$tmp/client"
  grep -q '^==> Done:' "$tmp/out"
  if [[ "$phase" == kzg ]]; then
    [[ ! -s "$tmp/err" && $(wc -l < "$tmp/out") == 1 ]]
  fi
done
status=0
CLIENT_STATUS=7 timeout 8 bash "$runner" "${args[@]}" --phase kzg --approved-pcr0 "$pcr" >"$tmp/out" 2>"$tmp/err" || status=$?
[[ "$status" == 7 && ! -s "$tmp/out" ]]
grep -qx 'client diagnostic' "$tmp/err"
