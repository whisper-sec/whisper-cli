// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// Two made-up keys. Each is written in two parts, so that no scan takes the source for one that holds a key.
const (
	formOldKey = "whisper_live_" + "AAAAAAAAAAAAAAAAAAAAAAAA"
	formNewKey = "whisper_live_" + "BBBBBBBBBBBBBBBBBBBBBBBB"
)

// A word that is no key is refused, on the command line and on stdin: the key that is saved stays
// as it is, no copy is made, and the word is not repeated.
func TestLogin_RefusesWhatIsNotAKey(t *testing.T) {
	srv := listingServer(t)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(formOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	defer withGlobals(t, keyFile, srv.URL, nil)()
	const word = "SOME_NAME=a-value-of-more-than-twenty"
	for name, args := range map[string][]string{"argument": {word}, "stdin": {"-"}} {
		cmd := newLoginCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs(args)
		cmd.SetIn(strings.NewReader(word + "\n"))
		var err error
		_, stderr := captureStd(t, func() { err = cmd.Execute() })
		if err == nil || !strings.Contains(err.Error(), "that is not an API key, so nothing was changed") {
			t.Fatalf("%s: err = %v", name, err)
		}
		if strings.Contains(err.Error()+stderr, word) {
			t.Errorf("%s: the refused word is repeated: %v %s", name, err, stderr)
		}
		if b, _ := os.ReadFile(keyFile); string(b) != formOldKey || fileThere(client.ReplacedKeyFile(keyFile)) {
			t.Fatalf("%s: the saved key is now %q, or a copy was made", name, b)
		}
	}
}

// Another key replaces the saved one only after the old one is kept, the line says where, and
// logout takes the copy away too, unless it is asked to leave it. The same key again keeps nothing.
func TestLogin_KeepsTheKeyItReplaces(t *testing.T) {
	useMemKeychain(t) // logout looks there too on a Mac
	srv := listingServer(t)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	defer withGlobals(t, keyFile, srv.URL, nil)()
	login := func(key string) string {
		t.Helper()
		var err error
		_, stderr := captureStd(t, func() { err = deepencli_exec(t, newLoginCmd(), key) })
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		if b, _ := os.ReadFile(keyFile); string(b) != key {
			t.Fatalf("the key file holds %q", b)
		}
		return stderr
	}
	for range 2 {
		if out := login(formOldKey); strings.Contains(out, "it is kept in") || fileThere(client.ReplacedKeyFile(keyFile)) {
			t.Fatalf("a first key, or the same one again, was kept: %s", out)
		}
	}
	out := login(formNewKey)
	kept := client.ReplacedKeyFile(keyFile)
	if !strings.Contains(out, "it is kept in "+kept) {
		t.Fatalf("the line does not say where the old key is: %s", out)
	}
	if b, _ := os.ReadFile(kept); string(b) != formOldKey {
		t.Fatalf("the copy holds %q", b)
	}
	var err error
	_, stderr := captureStd(t, func() { err = deepencli_exec(t, newLogoutCmd(), "--keep-replaced") })
	if err != nil || fileThere(keyFile) || !fileThere(kept) || !strings.Contains(stderr, "still in "+kept) {
		t.Fatalf("logout --keep-replaced: err %v, copy there %v, said: %s", err, fileThere(kept), stderr)
	}
	_, stderr = captureStd(t, func() { err = deepencli_exec(t, newLogoutCmd()) })
	if err != nil || fileThere(kept) || !strings.Contains(stderr, "removed "+kept) || strings.Contains(stderr, formOldKey) {
		t.Fatalf("logout: err %v, copy there %v, said: %s", err, fileThere(kept), stderr)
	}
}

// Logout leaves no key in any file of the default place, and a copy that cannot be removed is an error.
func TestLogout_LeavesNoKeyBehind(t *testing.T) {
	useMemKeychain(t)
	testenv.HermeticHome(t)
	defer withGlobals(t, "", "http://127.0.0.1:9", nil)()
	path := client.DefaultKeyFile()
	kept := client.ReplacedKeyFile(path)
	files := []string{path, kept, legacyMirror(path)}
	for _, f := range files {
		writeKey(t, f, formOldKey)
	}
	var err error
	_, stderr := captureStd(t, func() { err = deepencli_exec(t, newLogoutCmd()) })
	if err != nil {
		t.Fatalf("logout: %v %s", err, stderr)
	}
	for _, f := range files {
		if fileThere(f) {
			t.Errorf("%s is still there: %s", f, stderr)
		}
	}
	writeKey(t, path, formOldKey)
	if err := os.MkdirAll(filepath.Join(kept, "x"), 0o700); err != nil { // no remove takes it away
		t.Fatal(err)
	}
	_, stderr = captureStd(t, func() { err = deepencli_exec(t, newLogoutCmd()) })
	if err == nil || !strings.Contains(err.Error(), kept) || fileThere(path) {
		t.Fatalf("a copy that stays: err %v, key file there %v, said: %s", err, fileThere(path), stderr)
	}
}

// With --keychain the promise is that no key stays in a file, so another key that was there is
// replaced without a copy, and the run says so. The same key again is no replacement.
func TestLogin_KeychainSaysThatAKeyIsReplaced(t *testing.T) {
	useMemKeychain(t)
	srv := listingServer(t)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	defer withGlobals(t, keyFile, srv.URL, nil)()
	const line = "it is replaced, and no copy of it is kept"
	for _, step := range []struct {
		file, key string
		says      bool
	}{{formOldKey, formNewKey, true}, {"", formNewKey, false}, {"", formOldKey, true}, {formOldKey, formOldKey, false}} {
		if step.file != "" {
			if err := os.WriteFile(keyFile, []byte(step.file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		_, stderr := captureStd(t, func() { err = deepencli_exec(t, newLoginCmd(), "--keychain", step.key) })
		if err != nil || strings.Contains(stderr, line) != step.says {
			t.Fatalf("file %q, key %q: err %v, said: %s", step.file, step.key, err, stderr)
		}
		if fileThere(keyFile) || fileThere(client.ReplacedKeyFile(keyFile)) {
			t.Fatal("a key stays in a file")
		}
	}
	// The copy an earlier login made goes too, and the run names it.
	kept := client.ReplacedKeyFile(keyFile)
	if err := os.WriteFile(kept, []byte(formNewKey), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	_, stderr := captureStd(t, func() { err = deepencli_exec(t, newLoginCmd(), "--keychain", formOldKey) })
	if err != nil || fileThere(kept) || !strings.Contains(stderr, "removed "+kept) {
		t.Fatalf("the earlier copy: err %v, there %v, said: %s", err, fileThere(kept), stderr)
	}
}

// On an enrolled host the key file holds the agent's own key, which agent-key keeps already: it is
// replaced without a word and without writing over an earlier copy.
func TestLogin_KeepsNoCopyOfTheAgentsOwnKey(t *testing.T) {
	srv := listingServer(t)
	defer srv.Close()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	defer withGlobals(t, keyFile, srv.URL, nil)()
	if err := saveAgentKey(dir, "ag_1", formOldKey); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(formOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	_, stderr := captureStd(t, func() { err = deepencli_exec(t, newLoginCmd(), formNewKey) })
	if err != nil || fileThere(client.ReplacedKeyFile(keyFile)) || strings.Contains(stderr, "another API key") {
		t.Fatalf("err %v, said: %s", err, stderr)
	}
}

// When the old key cannot be kept, a key somebody gave us is not saved, and one the console just
// issued is, because it is shown once.
func TestLogin_WhenTheOldKeyCannotBeKept(t *testing.T) {
	srv := listingServer(t)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	defer withGlobals(t, keyFile, srv.URL, nil)()
	if err := os.WriteFile(keyFile, []byte(formOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(client.ReplacedKeyFile(keyFile), "x"), 0o700); err != nil { // nothing can be renamed over it
		t.Fatal(err)
	}
	var err error
	captureStd(t, func() { err = saveGivenKey(formNewKey) })
	if b, _ := os.ReadFile(keyFile); err == nil || string(b) != formOldKey {
		t.Fatalf("a given key: err %v, the file holds %q", err, b)
	}
	_, stderr := captureStd(t, func() { err = saveAndVerify(formNewKey) })
	if b, _ := os.ReadFile(keyFile); err != nil || string(b) != formNewKey || !strings.Contains(stderr, "could not be kept") {
		t.Fatalf("an issued key: err %v, the file holds %q, said: %s", err, b, stderr)
	}
}
