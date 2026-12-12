# Public verification example

This is a disposable rehearsal on 12 December 2026. The document came from a real AWS Nitro Enclave. The local rehearsal lock had no independent timestamp and was never used to produce keys. None of these measurements, policies or pins authorize production.

From the repository root, use Go 1.26.8. The small fixture is in Git. You can skip all Git LFS downloads and submodules.

```bash
mkdir -p out
CGO_ENABLED=0 go -C coordinator build -mod=readonly -trimpath -buildvcs=false -o ../out/ceremony-cli .
./out/ceremony-cli verify-kzg-attestation --claims-only \
  --transcript coordinator/testdata/kzg-rehearsal \
  --pcr0 41f36e25e112671788992d6087f64737d4a9ca7b7bd99073c59cfaf5ab909cea2dd81b85c79518276a8e988ce4d42652 \
  --lock-sha256 c6b5e2b8136c581080ed4c30c3af0a4054b3eda7520cd9e73381084133647ea6
```

Expect `nitro_attestation_verified: true` and `state_files_verified: false`. The signed output SHA-256 is `215b5df9a8a1b0432bc5b867baf804bc25fa1f48137c5db1fe39ca7f5287123f`. Changing just one digit of the expected PCR0 must fail without printing a success report.

The enclave was built from `6148856a003a14a0acd3510442aa2c9b1c9a8a2c` with this [policy](ceremony-policy.json). The Linux amd64 executable SHA-256 is `a2d3c42f6d286f745b21e6d8cab0d8ec19434508a516e239a9f1ac00b5cd9118`. The [launcher fix](../../../scripts/run-nitro-step.sh) ran on the parent and did not change the measured program. To verify a real contribution, start with the [public verification instructions](../../../KZG-VERIFY.md) and independently authenticated production pins.
