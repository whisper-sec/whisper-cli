// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/idkey"
	"github.com/whisper-sec/whisper-cli/internal/trustverify"
)

const signAddr = "2a04:2a01:9::51"

// holdSigningKey makes this host hold kp for exactly the handles given, and no other.
func holdSigningKey(t *testing.T, kp *idkey.Keypair, handles ...string) {
	t.Helper()
	saved := identityBorrow
	identityBorrow = func(h string) (*idkey.Keypair, bool) {
		for _, want := range handles {
			if h == want {
				return kp, true
			}
		}
		return nil, false
	}
	t.Cleanup(func() { identityBorrow = saved })
}

func newKey(t *testing.T) *idkey.Keypair {
	t.Helper()
	kp, err := idkey.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// jwksOf is the key as a verifier resolves it: an EC P-256 JWK whose kid it derived itself.
func jwksOf(t *testing.T, kp *idkey.Keypair) trustverify.JWKSet {
	t.Helper()
	pub := kp.Private.PublicKey
	x, y := make([]byte, 32), make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	return trustverify.JWKSet{kp.PinDigest(): {Kty: "EC", Crv: "P-256", Kid: kp.PinDigest(),
		X: base64.RawURLEncoding.EncodeToString(x), Y: base64.RawURLEncoding.EncodeToString(y)}}
}

// freshGlobals starts a test from the root's defaults (another test may leave --quiet or --json
// set), and puts the caller's globals back afterwards.
func freshGlobals(t *testing.T) {
	t.Helper()
	saved := g
	g = globalFlags{}
	t.Cleanup(func() { g = saved })
}

func runSignMessage(t *testing.T, args ...string) (error, string, string) {
	t.Helper()
	cmd := newSignCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs(append([]string{"message"}, args...))
	var err error
	stdout, stderr := captureStd(t, func() { err = cmd.Execute() })
	return err, stdout, stderr
}

func TestSignMessage_TokenVerifiesAndShowsTheExactPayload(t *testing.T) {
	freshGlobals(t)
	kp := newKey(t)
	holdSigningKey(t, kp, signAddr)
	err, out, errOut := runSignMessage(t, "release 1.2 is mine", "--as", signAddr)
	if err != nil {
		t.Fatalf("sign message: %v (%s)", err, errOut)
	}
	payload, kid, verr := trustverify.VerifyES256(strings.TrimSpace(out), jwksOf(t, kp))
	if verr != nil {
		t.Fatalf("the token must verify under the agent's key: %v", verr)
	}
	if kid != kp.PinDigest() {
		t.Fatalf("kid %s, want the DANE pin %s", kid, kp.PinDigest())
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["address"] != signAddr || claims["message"] != "release 1.2 is mine" || claims["kid"] != kid {
		t.Fatalf("claims = %v", claims)
	}
	if _, named := claims["signer"]; named {
		t.Fatalf("no --fqdn, so no signer claim: %v", claims)
	}
	if !strings.Contains(errOut, string(payload)) || !strings.Contains(errOut, "file-held key") {
		t.Fatalf("stderr must show the exact signed bytes and the store, got %q", errOut)
	}
}

func TestSignMessage_ReadsStdinAndWritesTheTokenToAFile(t *testing.T) {
	freshGlobals(t)
	kp := newKey(t)
	holdSigningKey(t, kp, signAddr)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = saved })
	_, _ = w.WriteString("from stdin\n")
	_ = w.Close()

	path := filepath.Join(t.TempDir(), "msg.jws")
	err, out, errOut := runSignMessage(t, "-", "--as", signAddr, "--fqdn", "db-01.agents.example.", "-o", path)
	if err != nil {
		t.Fatalf("sign message: %v (%s)", err, errOut)
	}
	if out != "" {
		t.Fatalf("with -o the token goes to the file, not stdout: %q", out)
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatal(rerr)
	}
	payload, _, verr := trustverify.VerifyES256(strings.TrimSpace(string(raw)), jwksOf(t, kp))
	if verr != nil {
		t.Fatal(verr)
	}
	if !strings.Contains(string(payload), `"signer":"db-01.agents.example"`) ||
		!strings.Contains(string(payload), `"message":"from stdin\n"`) {
		t.Fatalf("payload = %s", payload)
	}
	if !strings.Contains(errOut, "whisper verify "+signAddr+" --signature "+path) {
		t.Fatalf("stderr must say how to verify, got %q", errOut)
	}
}

func TestSignMessage_JSONCarriesTokenPayloadKidAndStore(t *testing.T) {
	freshGlobals(t)
	kp := newKey(t)
	holdSigningKey(t, kp, signAddr)
	g.jsonOut = true // the root's persistent --json
	err, out, errOut := runSignMessage(t, "x", "--as", signAddr)
	if err != nil {
		t.Fatalf("%v (%s)", err, errOut)
	}
	var got map[string]string
	if jerr := json.Unmarshal([]byte(out), &got); jerr != nil {
		t.Fatalf("stdout must be one JSON object: %v\n%s", jerr, out)
	}
	if got["kid"] != kp.PinDigest() || got["store"] != idkey.StoreFile || got["token"] == "" ||
		!strings.Contains(got["payload"], `"message":"x"`) {
		t.Fatalf("json = %v", got)
	}
}

func TestSignMessage_RefusesWithAClearSentence(t *testing.T) {
	freshGlobals(t)
	kp := newKey(t)
	holdSigningKey(t, kp, signAddr, "db-01")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no --as", []string{"x"}, "--as <address> is required"},
		{"empty message", []string{"  ", "--as", signAddr}, "message is empty"},
		{"handle without --fqdn", []string{"x", "--as", "db-01"}, "is not an address"},
		{"no key held", []string{"x", "--as", "2a04:2a01:9::99"}, "holds no identity key"},
		{"v4 address", []string{"x", "--as", "192.0.2.1"}, "not an agent's IPv6 address"},
		{"binary message", []string{"\xff", "--as", signAddr}, "not UTF-8"},
		{"too large", []string{strings.Repeat("a", maxMessageBytes+1), "--as", signAddr}, "larger than"},
	}
	for _, c := range cases {
		err, out, _ := runSignMessage(t, c.args...)
		if err == nil {
			t.Errorf("%s: must be refused", c.name)
			continue
		}
		if _, ok := client.AsProblem(err); !ok || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want a problem saying %q, got %v", c.name, c.want, err)
		}
		if out != "" {
			t.Errorf("%s: nothing may reach stdout on a refusal, got %q", c.name, out)
		}
	}
	// A non-address handle is fine once --fqdn names the signer.
	if err, out, _ := runSignMessage(t, "x", "--as", "db-01", "--fqdn", "db-01.agents.example"); err != nil || out == "" {
		t.Fatalf("handle + --fqdn must sign: %v", err)
	}
}
