package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"
)

// The caller supplies both trust anchors. Never take the expected measurement
// from the host, the document, the lock, or an unsigned receipt.
func cmdVerifyKZGAttestation(args []string, out io.Writer) error {
	return verifyKZGAudit(args, out, false)
}

func verifyKZGAudit(args []string, out io.Writer, production bool) error {
	name := "verify-kzg-attestation"
	if production {
		name = "verify-kzg-evidence"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	var image *imageFlags
	var tsa string
	if production {
		image = registerImage(fs)
		fs.StringVar(&tsa, "tsa-ca", "", "Independently trusted RFC 3161 CA PEM")
	}
	dir := fs.String("transcript", "", "Directory with ceremony-policy.json, lock.json, docs/ and states/")
	pcr := fs.String("pcr0", "", "Independently approved PCR0 (96 lowercase hex digits)")
	pin := fs.String("lock-sha256", "", "Independently witnessed pre-beacon lock SHA-256")
	claimsOnly := fs.Bool("claims-only", false, "Verify signed hashes without reading the state files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" || *pcr == "" || !validDigest(*pin) {
		return fmt.Errorf("expected --transcript, --pcr0 and --lock-sha256")
	}
	raw, round, err := readLock(filepath.Join(*dir, "lock.json"), *pin)
	if err != nil {
		return err
	}
	f := nitroFlags{
		policy: filepath.Join(*dir, "ceremony-policy.json"),
		dir:    filepath.Join(*dir, "docs"),
		pcr0:   *pcr,
	}
	lock, link, err := authenticateKZG(f, round)
	if err != nil {
		return err
	}
	if err := lock.match(raw); err != nil {
		return err
	}
	var stamp string
	if production {
		if err := image.verifyLink(lock, link); err != nil {
			return err
		}
		when, err := verifyTimestamp(filepath.Join(*dir, "lock.json"), tsa, raw, link.SignedAt, round)
		if err != nil {
			return err
		}
		stamp = when.UTC().Format(time.RFC3339Nano)
	}
	if !*claimsOnly {
		states := filepath.Join(*dir, "states")
		if err := checkKZGArchive(states, f.dir); err != nil {
			return err
		}
		if err := lock.checkStates(states); err != nil {
			return err
		}
	} else if err := checkKZGDocuments(f.dir); err != nil {
		return err
	}

	// Only emit a result after all requested checks have passed. Signed claims
	// are kept distinct from the externally supplied commitment and check scope.
	report := map[string]any{
		"nitro_attestation_verified": true,
		"state_files_verified":       !*claimsOnly,
		"kzg_math_verified":          false,
		"release_verified":           false,
		"lock_sha256":                *pin,
		"locked_round":               round,
		"attestation_sha256":         link.DocumentHash,
		"signed_at":                  link.SignedAt.UTC(),
		"module_id":                  link.ModuleID,
		"pcr0":                       lock.PCR0,
		"pcr4":                       link.ParentPCR4,
		"parent_instance_id":         lock.Policy.Hosts[0].InstanceID,
		"nonce_hex":                  hex.EncodeToString(link.Nonce),
		"signed_user_data":           link.AttestationUserData,
	}
	report["image_commit_verified"] = production
	report["lock_timestamp_verified"] = production
	if production {
		report["image_commit"] = image.commit
		report["timestamp_utc"] = stamp
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
