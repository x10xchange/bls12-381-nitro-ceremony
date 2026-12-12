# Single-contribution KZG transcript for SP1 PLONK

The operator ran one AWS Nitro contribution to the authenticated Filecoin prefix. [The run plan](run-plan.json) specifies the accepted [image commit](https://github.com/x10xchange/bls12-381-nitro-ceremony/commit/ed9d8ec8dc8fdd4697c4e4e963e4d9476b528b35), policy and round rule. Preserve the exact commit and its ancestors when mirroring this history. The [two builds](builds/) used different machines under one operator. The executable and all four measured sections matched byte for byte. Docker metadata and the complete EIF hashes differ.

## Evidence

* Image commit `ed9d8ec8dc8fdd4697c4e4e963e4d9476b528b35`
* PCR0 `ef826a0905f2c849bed80eca0732c066008bc2635f0918143cc751c758aaa3e94915dda15372c35ea586481a54eb0c28`
* [Nitro signature](docs/attestation_0001.cbor) at 2026-12-12T11:29:46.74Z
* [Lock](lock.json) SHA-256 `16c1bee38b9fec8fd8d50110df9187e34c30b4ed22dac4262a91d095249681d8`
* [Sigstore timestamp](lock.json.tsr) at 2026-12-12T11:49:08Z
* [Quicknet round 34758408](https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/34758408) scheduled for 2026-12-12T12:29:48+00:00
* [Generated keys and verifier hashes](release/release.json)

The round is the first with `1692803367000 + 3000 * (round - 1) >= signed_ms + 3600000`. Read `signed_ms` from the signed Nitro document. The signed plan timestamp precedes the contribution. The independent lock timestamp precedes the chosen round. These timestamps establish existence under the timestamp authority's trust assumptions. They do not establish exclusivity or public availability of the private record. The Git pin does not certify reviewer identity.

## Reproduce

Follow the [offline checks](../KZG-VERIFY.md). Obtain the expected values independently of this download. The archive includes the Sigstore trusted root snapshot for reference. Verify it against Sigstore TUF before trusting the timestamp CA. The signer and CA SHA-256 hashes in the plan refer to DER. `verified.json` covers the Nitro evidence, timestamp and state files. Its mathematical and release fields are false because that command performs neither check. Use full replay for those.

From the repository root, with Git LFS objects restored and the external `TSA_CA` set, verify both timestamp receipts and reconstruct the raw proving key in order.

```bash
set -euo pipefail
cd kzg-transcript
for name in run-plan lock; do
  openssl ts -verify -in "$name.json.tsr" -data "$name.json" -CAfile "$TSA_CA"
  openssl ts -verify -in "$name.json.tsr" -queryfile "$name.tsq" -CAfile "$TSA_CA"
done
sha256sum -c record/SHA256SUMS
cd release
sha256sum -c parts.sha256
test ! -e pk.bin
cat pk.bin.part-* > pk.bin
jq -r '.sha256|to_entries[]|.value+"  "+.key' release.json |sha256sum -c -
```

For [full verification](../KZG.md#derive-and-replay), use the restored `kzg-transcript/plonk.scs`, the original complete `challenge_19`, and the signature from `beacon.json`. No new contribution is needed. Verify against the existing `release/` directory. A successful replay reproduces both KZG bases, the raw proving key, verification key, gnark Solidity verifier and manifest. Proving a real aggregate and testing the settlement integration are separate from the ceremony.
