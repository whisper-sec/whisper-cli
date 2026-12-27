// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

// status_tunnel_key_test.go: `whisper status --json` names the key of a live tunnel by a short
// fingerprint, and shows neither half of the key.

// keyedLocal stands in for a tunnel that runs with key.
type keyedLocal struct {
	fakeLocal
	key wgtun.Keypair
}

func (k *keyedLocal) KeyFingerprint() string { return wgtun.KeyFingerprint(k.key.PublicKeyBase64) }

var _ interface{ KeyFingerprint() string } = (*wgtun.Tunnel)(nil)

func newTunnelKey(t *testing.T) wgtun.Keypair {
	t.Helper()
	kp, err := wgtun.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func keyedSession(endpoint string, kp wgtun.Keypair) *egressSession {
	s := ownedSession("2001:db8:9::abcd", endpoint, "wireguard")
	s.local = &keyedLocal{key: kp}
	return s
}

// tunnelKeyShown is the field of the only live session; the field must be there, null or not.
func tunnelKeyShown(t *testing.T) any {
	t.Helper()
	sessions, _ := statusJSON(t)["sessions"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("want one session, got %v", sessions)
	}
	v, present := sessions[0].(map[string]any)["tunnel_key_sha256_16"]
	if !present {
		t.Fatal("the field is missing; without a tunnel it is null")
	}
	return v
}

func TestStatus_NamesTheTunnelKeyAndShowsNeitherHalf(t *testing.T) {
	stubSessionsDir(t)
	stubProbe(t, true, nil)
	kp := newTunnelKey(t)
	sess := keyedSession("socks5h://127.0.0.1:41080", kp)
	writeSessionRecord(sess)

	got, _ := tunnelKeyShown(t).(string)
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(got) || got != wgtun.KeyFingerprint(kp.PublicKeyBase64) {
		t.Fatalf("tunnel_key_sha256_16 = %q, want the public key's fingerprint", got)
	}

	record, err := os.ReadFile(sess.recordPath)
	if err != nil {
		t.Fatal(err)
	}
	run := func(json bool) string {
		deepencli_globals(t, globalFlags{jsonOut: json})
		stdout, stderr := captureStd(t, func() {
			if err := deepencli_exec(t, newStatusCmd(), "--agent-file", filepath.Join(t.TempDir(), "absent")); err != nil {
				t.Errorf("status errored: %v", err)
			}
		})
		return stdout + stderr
	}
	table := run(false)
	pub, _ := base64.StdEncoding.DecodeString(kp.PublicKeyBase64)
	priv, _ := hex.DecodeString(kp.PrivateKeyHex)
	for where, text := range map[string]string{"--json": run(true), "the record": string(record), "the table": table} {
		// any run of 8 characters, so a part of a key counts as well as a whole one
		for what, secret := range map[string]string{
			"the public key": kp.PublicKeyBase64, "the public key in hex": hex.EncodeToString(pub),
			"the private key": base64.StdEncoding.EncodeToString(priv), "the private key in hex": kp.PrivateKeyHex,
		} {
			for i := 0; i+8 <= len(secret); i++ {
				if strings.Contains(text, secret[i:i+8]) {
					t.Fatalf("%s holds a part of %s", where, what)
				}
			}
		}
	}
	if strings.Contains(table, got) {
		t.Fatal("the human table shows the fingerprint; it is for --json only")
	}
}

func TestStatus_ARenewalKeepsTheTunnelKeyAndANewStartChangesIt(t *testing.T) {
	stubSessionsDir(t)
	stubProbe(t, true, nil)
	kp := newTunnelKey(t)
	first := keyedSession("socks5h://127.0.0.1:41080", kp)
	writeSessionRecord(first)
	want := tunnelKeyShown(t)

	// the holder's own state changes rewrite the record
	if !publishTunnelState(first, tunnelHandshaking, time.Now()) {
		t.Fatal("the record was not rewritten")
	}
	if got := tunnelKeyShown(t); got != want {
		t.Fatalf("a state change moved the fingerprint from %v to %v", want, got)
	}
	// a renewal brings up a new tunnel with the key it holds, on the same port
	writeSessionRecord(keyedSession("socks5h://127.0.0.1:41080", kp))
	if got := tunnelKeyShown(t); got != want {
		t.Fatalf("a renewal moved the fingerprint from %v to %v", want, got)
	}
	// a new start makes a new key
	next := newTunnelKey(t)
	writeSessionRecord(keyedSession("socks5h://127.0.0.1:41080", next))
	if got := tunnelKeyShown(t); got == want || got != wgtun.KeyFingerprint(next.PublicKeyBase64) {
		t.Fatalf("after a new start the fingerprint is %v, the old one was %v", got, want)
	}
}

func TestStatus_NoTunnelAndAnOlderRecordReadNull(t *testing.T) {
	stubSessionsDir(t)
	stubProbe(t, true, nil)
	sess := ownedSession("2001:db8:9::abcd", "socks5h://127.0.0.1:41080", "socks5")
	writeSessionRecord(sess)
	if got := tunnelKeyShown(t); got != nil {
		t.Fatalf("a session without a tunnel reads %v, want null", got)
	}
	// a wireguard session of a client from before the field, then values no client writes
	for _, field := range []string{``, `,"tunnel_key_sha256_16":""`, `,"tunnel_key_sha256_16":"ABCDEF0123456789"`,
		`,"tunnel_key_sha256_16":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="`} {
		rec := `{"addr":"2001:db8:9::abcd","endpoint":"socks5h://127.0.0.1:41080","tier":"wireguard","port":41080,"pid":1` + field + `}`
		if err := os.WriteFile(sess.recordPath, []byte(rec), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := tunnelKeyShown(t); got != nil {
			t.Fatalf("a record with %q reads %v, want null", field, got)
		}
	}
}
