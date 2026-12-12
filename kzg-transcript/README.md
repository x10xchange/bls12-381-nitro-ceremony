# KZG production image candidate

This commit stages a candidate for review before any contribution. It makes no claim of reviewer identity, attestation or release. Record the full ID of this commit separately when accepting the candidate. Later commits can add evidence while preserving the original pin.

The [image record](image-pin.json) names the source revision and commits to the [single-parent policy](ceremony-policy.json), executable hash and PCR0/1/2. Review the source at that revision. Follow [the rebuild instructions](../KZG-VERIFY.md#rebuild-the-pinned-image) with the policy from this commit and compare the entire generated record. The local and EC2 builds used separate clean BuildKit builders under the same operator. The EC2 build ran on the assigned parent. No enclave contribution was requested for the build.

The [local](builds/local/build.json) and [EC2](builds/ec2/build.json) build records include SHA-256 digests for the complete images and all four measured sections. The kernel, command line, bootstrap ramdisk and application ramdisk matched byte for byte. The image file also carries build metadata, including the Docker image name and build time. Its complete file hash differs between these builds. The recorded PCRs were also recomputed from the measured sections independently of the Nitro CLI.

After a contribution, use [production evidence verification](../KZG-VERIFY.md) with the accepted pin, independent PCR0, witnessed lock digest and trusted timestamping CA. The rehearsal fixture in the source tree is unrelated to this run.
