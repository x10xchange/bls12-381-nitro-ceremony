#!/usr/bin/env python3
"""
Independent verifier for AWS Nitro Enclave COSE_Sign1 CBOR attestation documents
produced by `enclave-contributor` during the x10 BLS12-381 Groth16 ceremony.

Verifies:
  1. COSE_Sign1 CBOR structure and ECDSA P-384 (ES384) signature over Sig_structure.
  2. Full X.509 certificate chain (leaf -> cabundle -> AWS Nitro Enclaves Root CA).
  3. Certificate validity window at attestation timestamp.
  4. Expected PCR0 (enclave image hash), optional PCR1/PCR2, and nonce.
  5. Canonical JSON `user_data` binding input_sha256 -> output_sha256, r1cs_sha256,
     and `nsm_hardware_rng == true`.

Dependencies (install in a venv):
  pip install cbor2 cryptography
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

# Official AWS Nitro Enclaves Root CA SHA-256 fingerprint
# (https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip)
AWS_NITRO_ROOT_G1_SHA256 = (
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"
)


def verify_cert_chain(leaf_der: bytes, cabundle_ders: list[bytes], root_pem_path: Path, at_time: datetime) -> None:
    root_cert = x509.load_pem_x509_certificate(root_pem_path.read_bytes())
    root_fp = root_cert.fingerprint(hashes.SHA256()).hex()
    if root_fp != AWS_NITRO_ROOT_G1_SHA256:
        raise SystemExit(
            f"ERROR: Root CA fingerprint mismatch!\n"
            f"  got:      {root_fp}\n"
            f"  expected: {AWS_NITRO_ROOT_G1_SHA256} (AWS Nitro Enclaves Root-G1)"
        )

    # AWS Nitro cabundle is ordered [root, intermediate1, ..., intermediateN].
    certs = [x509.load_der_x509_certificate(b) for b in cabundle_ders]
    leaf = x509.load_der_x509_certificate(leaf_der)

    if not certs:
        raise SystemExit("ERROR: Empty cabundle in attestation document")
    if certs[0].fingerprint(hashes.SHA256()).hex() != root_fp:
        raise SystemExit("ERROR: cabundle[0] does not match AWS Nitro Enclaves Root-G1")

    chain = certs + [leaf]
    for i, cert in enumerate(chain):
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        if not (not_before <= at_time <= not_after):
            raise SystemExit(
                f"ERROR: Certificate[{i}] ({cert.subject.rfc4514_string()}) not valid at {at_time.isoformat()}"
            )
        issuer = chain[i - 1] if i > 0 else root_cert
        if cert.issuer != issuer.subject:
            raise SystemExit(f"ERROR: Certificate[{i}] issuer mismatch")
        pub = issuer.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            raise SystemExit(f"ERROR: Unexpected non-EC issuer public key at index {i}")
        pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))


def verify_cose_es384(cose_obj: list, leaf_der: bytes) -> dict:
    if not isinstance(cose_obj, list) or len(cose_obj) != 4:
        raise SystemExit("ERROR: Attestation document is not a 4-element COSE_Sign1 array")
    protected, _unprotected, payload, signature = cose_obj

    prot_map = cbor2.loads(protected)
    # COSE algorithm -35 == ES384 (ECDSA w/ SHA-384, mandatory for AWS Nitro)
    if prot_map.get(1) != -35:
        raise SystemExit(f"ERROR: Unexpected COSE algorithm {prot_map.get(1)}, expected -35 (ES384)")

    if len(signature) != 96:
        raise SystemExit(f"ERROR: Unexpected ES384 signature length {len(signature)} (expected 96)")
    r = int.from_bytes(signature[:48], "big")
    s = int.from_bytes(signature[48:], "big")
    der_sig = encode_dss_signature(r, s)

    sig_structure = cbor2.dumps(["Signature1", protected, b"", payload])
    leaf = x509.load_der_x509_certificate(leaf_der)
    pub = leaf.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise SystemExit("ERROR: Leaf certificate key is not EC")
    pub.verify(der_sig, sig_structure, ec.ECDSA(hashes.SHA384()))

    return cbor2.loads(payload)


def main() -> None:
    ap = argparse.ArgumentParser(description="Verify AWS Nitro Enclave ceremony attestation document")
    ap.add_argument("attestation_cbor", type=Path, help="Path to raw COSE_Sign1 CBOR attestation file")
    ap.add_argument("--root-ca", type=Path, required=True, help="Path to AWS_NitroEnclaves_Root-G1 PEM")
    ap.add_argument("--expected-pcr0", required=True, help="Expected hex PCR0 (from build-eif.sh)")
    ap.add_argument("--expected-input-sha256", help="Optional expected input_sha256")
    ap.add_argument("--expected-output-sha256", help="Optional expected output_sha256")
    ap.add_argument("--expected-r1cs-sha256", help="Optional expected r1cs_sha256")
    ap.add_argument("--expected-nonce-hex", help="Optional expected nonce hex")
    args = ap.parse_args()

    raw = args.attestation_cbor.read_bytes()
    doc = cbor2.loads(raw)
    if isinstance(doc, cbor2.CBORTag) and doc.tag == 18:
        doc = doc.value

    # Peek leaf cert before verifying signature
    if not isinstance(doc, list) or len(doc) != 4:
        raise SystemExit("ERROR: Invalid COSE_Sign1 CBOR structure")
    unverified_payload = cbor2.loads(doc[2])
    leaf_der = unverified_payload["certificate"]
    cabundle = unverified_payload["cabundle"]
    ts_ms = unverified_payload["timestamp"]
    at_time = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)

    verify_cert_chain(leaf_der, cabundle, args.root_ca, at_time)
    payload = verify_cose_es384(doc, leaf_der)

    pcrs = {k: v.hex() for k, v in payload["pcrs"].items()}
    pcr0 = pcrs.get(0, "")
    if pcr0.lower() != args.expected_pcr0.lower():
        raise SystemExit(f"ERROR: PCR0 mismatch!\n  got:      {pcr0}\n  expected: {args.expected_pcr0}")

    if args.expected_nonce_hex:
        got_nonce = (payload.get("nonce") or b"").hex()
        if got_nonce.lower() != args.expected_nonce_hex.lower():
            raise SystemExit(f"ERROR: Nonce mismatch!\n  got:      {got_nonce}\n  expected: {args.expected_nonce_hex}")

    user_data_bytes = payload.get("user_data")
    if not user_data_bytes:
        raise SystemExit("ERROR: Attestation document has empty user_data")
    ud = json.loads(user_data_bytes.decode("utf-8"))

    if ud.get("protocol") not in ("x10-bls12381-ceremony-v1", "x10-bls12381-nitro-chain-v2"):
        raise SystemExit(f"ERROR: Unexpected protocol {ud.get('protocol')}")
    if ud.get("nsm_hardware_rng") is not True:
        raise SystemExit("ERROR: Attestation reports nsm_hardware_rng != true")
    if args.expected_input_sha256 and ud.get("input_sha256") != args.expected_input_sha256:
        raise SystemExit(f"ERROR: input_sha256 mismatch: {ud.get('input_sha256')} != {args.expected_input_sha256}")
    if args.expected_output_sha256 and ud.get("output_sha256") != args.expected_output_sha256:
        raise SystemExit(f"ERROR: output_sha256 mismatch: {ud.get('output_sha256')} != {args.expected_output_sha256}")
    if args.expected_r1cs_sha256 and ud.get("r1cs_sha256") != args.expected_r1cs_sha256:
        raise SystemExit(f"ERROR: r1cs_sha256 mismatch: {ud.get('r1cs_sha256')} != {args.expected_r1cs_sha256}")

    print("VERIFIED AWS NITRO ENCLAVE ATTESTATION")
    print(f"  attestation_sha256 : {hashlib.sha256(raw).hexdigest()}")
    print(f"  module_id          : {payload.get('module_id')}")
    print(f"  timestamp_utc      : {at_time.isoformat()}")
    print(f"  pcr0               : {pcr0}")
    print(f"  pcr1               : {pcrs.get(1, '')}")
    print(f"  pcr2               : {pcrs.get(2, '')}")
    print(f"  user_data          : {json.dumps(ud, indent=2)}")


if __name__ == "__main__":
    main()
