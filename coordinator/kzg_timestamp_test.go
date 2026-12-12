package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKZGTimestamp(t *testing.T) {
	// All keys and responses are temporary, local test fixtures. Exercise the
	// production OpenSSL path without depending on a network or live service.
	dir := t.TempDir()
	cmd := exec.Command("bash", "-ec", `
printf 'lock' > demo
openssl req -new -newkey rsa:2048 -nodes -x509 -days 2 -subj '/CN=Test Root Only' -keyout root.key -out root.pem >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Local fixture TSA' -keyout tsa.key -out tsa.csr >/dev/null 2>&1
echo 'basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping' >ext
openssl x509 -req -in tsa.csr -CA root.pem -CAkey root.key -set_serial 1234 -extfile ext -days 1 -out tsa.pem
echo 01 > serial
cat >tsa.cnf <<'END'
[tsa]
default_tsa = local
[local]
serial = serial
signer_cert = tsa.pem
signer_key = tsa.key
certs = root.pem
signer_digest = sha256
default_policy = 1.2.3.4
digests = sha256
accuracy = secs:1, millisecs:500, microsecs:100
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
END
openssl ts -query -data demo -sha256 -cert -out demo.tsq
openssl ts -reply -config tsa.cnf -queryfile demo.tsq -out demo.tsr
openssl req -new -newkey rsa:2048 -nodes -x509 -days 2 -subj '/CN=Unrelated' -keyout other.key -out other.pem >/dev/null 2>&1
`)
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, output)
	}
	file := filepath.Join(dir, "demo")
	ca := filepath.Join(dir, "root.pem")
	now := time.Now().UTC()
	signed := now.Add(-time.Hour)
	round := uint64((now.Unix()-1692803367)/3 + 601)
	if _, err := verifyTimestamp(file, ca, []byte("lock"), signed, round); err != nil {
		t.Fatal(err)
	}
	reject := func(file, ca, lock string, signed time.Time, round uint64) {
		t.Helper()
		if _, err := verifyTimestamp(file, ca, []byte(lock), signed, round); err == nil {
			t.Fatal("accepted invalid timestamp")
		}
	}
	reject(file, "", "lock", signed, round)
	reject(file, filepath.Join(dir, "other.pem"), "lock", signed, round)
	reject(file, ca, "changed", signed, round)
	reject(file, ca, "lock", now, round)
	reject(file, ca, "lock", signed, round-600)
	reject(file+"-missing", ca, "lock", signed, round)
	doc, err := os.ReadFile(file + ".tsr")
	if err != nil {
		t.Fatal(err)
	}
	doc[len(doc)-1] ^= 1
	if err := os.WriteFile(file+".tsr", doc, 0600); err != nil {
		t.Fatal(err)
	}
	reject(file, ca, "lock", signed, round)
}

func TestKZGTimeProfile(t *testing.T) {
	text := "Hash Algorithm: sha256\nTime stamp: Dec  2 09:44:19.123 2026 GMT\nAccuracy: unspecified\n"
	if _, err := timestampInfo([]byte(text)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{text + text, strings.Replace(text, "sha256", "sha1", 1), strings.Replace(text, "unspecified", "0x3C seconds, unspecified millis, unspecified micros", 1)} {
		if _, err := timestampInfo([]byte(bad)); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
