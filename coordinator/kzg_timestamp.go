package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// Require a TSA whose published maximum error is under a minute, including
// when Accuracy is omitted. Allow for that error on both sides of the stamp.
const timestampMargin = time.Minute

var stampTime = regexp.MustCompile("(?m)^Time stamp: (.+ GMT)$")
var stampHash = regexp.MustCompile("(?m)^Hash Algorithm: ([^\\n]+)$")
var stampAccuracy = regexp.MustCompile("(?m)^Accuracy: ([^\\n]+)$")
var accuracyParts = regexp.MustCompile(`^(unspecified|0x[0-9a-fA-F]+) seconds, (unspecified|0x[0-9a-fA-F]+) millis, (unspecified|0x[0-9a-fA-F]+) micros$`)

func timestampInfo(text []byte) (time.Time, error) {
	var zero time.Time
	t := stampTime.FindAllSubmatch(text, -1)
	hash := stampHash.FindAllSubmatch(text, -1)
	acc := stampAccuracy.FindAllSubmatch(text, -1)
	if len(t) != 1 || len(hash) != 1 || string(hash[0][1]) != "sha256" || len(acc) != 1 {
		return zero, fmt.Errorf("expected an unambiguous SHA-256 RFC 3161 timestamp")
	}
	if string(acc[0][1]) != "unspecified" {
		parts := accuracyParts.FindSubmatch(acc[0][1])
		if parts == nil {
			return zero, fmt.Errorf("unrecognized TSA accuracy")
		}
		for i, p := range parts[1:] {
			if string(p) == "unspecified" {
				continue
			}
			n, err := strconv.ParseUint(string(p), 0, 32)
			if err != nil || (i == 0 && n >= 60) || n > 999 {
				return zero, fmt.Errorf("TSA accuracy outside supported range")
			}
		}
	}
	return time.Parse("Jan _2 15:04:05 2006 GMT", string(t[0][1]))
}

// OpenSSL verifies the signed message imprint and time-stamping certificate
// chain. Parse the same immutable response for the certificate validation time.
// The timestamp alone cannot establish publication or uniqueness of the lock.
func verifyTimestamp(path, ca string, raw []byte, signed time.Time, round uint64) (time.Time, error) {
	var zero time.Time
	if ca == "" {
		return zero, fmt.Errorf("expected an independently trusted --tsa-ca")
	}
	ca, err := filepath.Abs(ca)
	if err != nil {
		return zero, err
	}
	data, err := os.ReadFile(path + ".tsr")
	if err != nil {
		return zero, err
	}
	ts := func(args ...string) ([]byte, error) {
		cmd := exec.Command("openssl", append([]string{"ts", "-in", "/dev/stdin"}, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.Stdin = bytes.NewReader(data)
		return cmd.Output()
	}
	text, err := ts("-reply", "-text")
	if err != nil {
		return zero, fmt.Errorf("read RFC 3161 response: %w", err)
	}
	when, err := timestampInfo(text)
	if err != nil {
		return zero, err
	}
	checked, err := ts("-verify", "-CAfile", ca, "-attime", strconv.FormatInt(when.Unix(), 10), "-digest", fmt.Sprintf("%x", sha256.Sum256(raw)))
	if err != nil || string(bytes.TrimSpace(checked)) != "Verification: OK" {
		return zero, fmt.Errorf("RFC 3161 signature, certificate or lock digest check failed")
	}
	beacon, err := quicknetTime(round)
	if err != nil {
		return zero, err
	}
	if !signed.Before(when.Add(-timestampMargin)) || !when.Add(timestampMargin).Before(beacon) {
		return zero, fmt.Errorf("timestamp must follow the Nitro attestation and precede the beacon with one minute of margin")
	}
	return when, nil
}
