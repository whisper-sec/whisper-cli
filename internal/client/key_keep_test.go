// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// Two made-up keys. Each is written in two parts, so that no scan takes the source for one that holds a key.
const (
	keptOldKey = "whisper_live_" + "AAAAAAAAAAAAAAAAAAAAAAAA"
	keptNewKey = "whisper_live_" + "BBBBBBBBBBBBBBBBBBBBBBBB"
)

// Every form of key that was ever issued is one; a stray word, a NAME=value and a URL are not.
func TestLooksLikeKey(t *testing.T) {
	hex := strings.Repeat("0123456789abcdef", 4)
	for _, k := range []string{
		"whisper_live_" + strings.Repeat("A", 24),
		"whisper_test_" + strings.Repeat("a", 24),
		"whisper-" + hex,
		hex,
		strings.Repeat("A", 30) + "==",
		strings.Repeat("k", 20),
		strings.Repeat("k", 256),
	} {
		if !LooksLikeKey(k) {
			t.Errorf("%q is refused, and it is a key", k)
		}
	}
	for _, k := range []string{
		"", "LC_ALL=C", "whisper", strings.Repeat("k", 19), strings.Repeat("k", 257),
		"SOME_NAME=a-value-of-more-than-twenty", "https://example.net/a/path/to/something",
		"two words that are long enough", "whisper_live_AAAAAAAAAAAA\nAAAAAAAAAA",
		"wmcp1" + strings.Repeat("A", 30),
	} {
		if LooksLikeKey(k) {
			t.Errorf("%q is taken for a key", k)
		}
	}
}

func TestKeepReplacedKey(t *testing.T) {
	const old, other = keptOldKey, keptNewKey
	path := filepath.Join(t.TempDir(), "key")
	there := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	none := func(what string) {
		t.Helper()
		if kept, err := KeepReplacedKey(path, other); err != nil || kept != "" || there(ReplacedKeyFile(path)) {
			t.Fatalf("%s: kept %q, err %v, or a copy is there", what, kept, err)
		}
	}
	none("no key file")
	for what, content := range map[string]string{"an empty file": "", "a blank file": " \n", "a junk word": "LC_ALL=C", "the same key": other, "the same key with a line end": other + "\r\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		none(what)
	}

	if err := os.WriteFile(path, []byte(old+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := KeepReplacedKey(path, other)
	if err != nil || first != ReplacedKeyFile(path) {
		t.Fatalf("another key: kept %q, err %v", first, err)
	}
	if b, _ := os.ReadFile(first); string(b) != old {
		t.Fatalf("the copy holds %q", b)
	}
	if err := secfile.Verify(first); err != nil {
		t.Fatalf("the copy is not private: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != old+"\n" {
		t.Fatalf("keeping the key changed the key file to %q", b)
	}
	// There is one copy, the last key that was replaced.
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := KeepReplacedKey(path, old)
	if b, _ := os.ReadFile(second); err != nil || second != first || string(b) != other {
		t.Fatalf("a second replacement: %q holds %q, err %v", second, b, err)
	}
}

// What stands at the key's place and is no file is neither read nor moved, and the caller hears it.
func TestKeepReplacedKeyRefusesADirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if kept, err := KeepReplacedKey(path, keptOldKey); err == nil {
		t.Fatalf("a directory was taken for a key file (kept %q)", kept)
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		t.Fatalf("the directory is gone: %v", err)
	}
}

// A file that is moved whole does not stay open to other accounts.
func TestKeepReplacedKeyClosesWhatItMoves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(keptOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o044); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("this account can read the file all the same")
	}
	if !ReplacedKeyOpen(path) {
		t.Fatal("the file is not open to others, so this shows nothing")
	}
	kept, err := KeepReplacedKey(path, keptNewKey)
	if err != nil || kept != ReplacedKeyFile(path) || ReplacedKeyOpen(kept) {
		t.Fatalf("kept %q, err %v, open to others %v", kept, err, ReplacedKeyOpen(kept))
	}
}

// A file that cannot be read is moved to the copy's place whole, so a key left there by another
// account does not block every later login.
func TestKeepReplacedKeyMovesWhatItCannotRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(keptOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("this account, or this system, reads it all the same")
	}
	kept, err := KeepReplacedKey(path, keptNewKey)
	if err != nil || kept != ReplacedKeyFile(path) {
		t.Fatalf("kept %q, err %v", kept, err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the file is still in the key's place: %v", err)
	}
	if fi, err := os.Lstat(kept); err != nil || fi.Size() == 0 {
		t.Fatalf("the file was not kept whole: %v", err)
	}
}
