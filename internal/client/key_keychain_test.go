// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/keychain"
	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// stubKeychain makes the login keychain answer (v, err) for the rest of the test and counts reads.
func stubKeychain(t *testing.T, v string, err error) *int {
	t.Helper()
	n := 0
	restore := SetKeychainReaderForTest(func() (string, error) { n++; return v, err })
	t.Cleanup(restore)
	return &n
}

func TestKeychainRungAfterTheFile(t *testing.T) {
	clearKeyEnv(t)
	privilege.SetForTest(t, privilege.None)
	reads := stubKeychain(t, "  whisper_live_fromkeychain\n", nil)
	missing := filepath.Join(t.TempDir(), "key")

	got, err := ResolveCredential(KeyLadderOptions{KeyFile: missing, AllowEnv: true, AllowFile: true, AllowKeychain: true})
	if err != nil || got.Value != "whisper_live_fromkeychain" || got.Source != SourceKeychain || got.Bearer {
		t.Fatalf("no file, keychain item: got %+v, %v; want the keychain key as X-API-Key", got, err)
	}

	// The key file, while it exists, still wins: a Mac signed in before the keychain keeps
	// working until login migrates it, and then the file is gone.
	if err := os.WriteFile(missing, []byte("whisper_live_fromfile"), 0o600); err != nil {
		t.Fatal(err)
	}
	*reads = 0
	got, _ = ResolveCredential(KeyLadderOptions{KeyFile: missing, AllowFile: true, AllowKeychain: true})
	if got.Source != SourceFile || *reads != 0 {
		t.Fatalf("file present: got %+v with %d keychain reads, want the file and no read", got, *reads)
	}

	// An env key wins over both.
	t.Setenv("WHISPER_API_KEY", "whisper_live_env")
	got, _ = ResolveCredential(KeyLadderOptions{KeyFile: missing, AllowEnv: true, AllowFile: true, AllowKeychain: true})
	if got.Source != SourceEnvKey {
		t.Fatalf("env set: got %+v", got)
	}
}

func TestKeychainRungOffUnlessAsked(t *testing.T) {
	clearKeyEnv(t)
	privilege.SetForTest(t, privilege.None)
	reads := stubKeychain(t, "whisper_live_k", nil)
	got, _ := ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(t.TempDir(), "key"), AllowFile: true})
	if !got.IsZero() || *reads != 0 {
		t.Fatalf("AllowKeychain off: got %+v with %d reads, want nothing and no read", got, *reads)
	}
}

// A process beyond its user's reach (root under sudo, an elevated or SYSTEM token on Windows)
// has a login keychain that is not the user's, so it never reads one. Each platform proves the
// reaches it can hold, the way the sibling privilege tests do (SetForTest refuses the others):
// Root on unix, the two Windows reaches on the Windows job.
func TestKeychainRungSkippedBeyondUserReach(t *testing.T) {
	ran := 0
	for _, r := range []privilege.Reach{privilege.AnyCaps, privilege.FileCaps, privilege.Root,
		privilege.WindowsElevated, privilege.LocalSystem} {
		if !r.BeyondUserReach() || !privilege.Possible(r) {
			continue
		}
		ran++
		t.Run(r.String(), func(t *testing.T) {
			clearKeyEnv(t)
			privilege.SetForTest(t, r)
			reads := stubKeychain(t, "whisper_live_k", nil)
			got, _ := ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(t.TempDir(), "key"), AllowKeychain: true})
			if !got.IsZero() || *reads != 0 {
				t.Fatalf("as %s: got %+v with %d reads, want no keychain read", r, got, *reads)
			}
		})
	}
	if ran == 0 {
		t.Fatal("no reach beyond a plain user's is possible on this platform; the property went unproven")
	}
}

func TestKeychainRungAbsenceFallsThroughToPrompt(t *testing.T) {
	clearKeyEnv(t)
	privilege.SetForTest(t, privilege.None)
	for _, absent := range []error{keychain.ErrNotFound, keychain.ErrUnsupported} {
		stubKeychain(t, "", absent)
		got, err := ResolveCredential(KeyLadderOptions{
			KeyFile: filepath.Join(t.TempDir(), "key"), AllowKeychain: true,
			Prompt: func() (string, error) { return "whisper_live_typed", nil },
		})
		if err != nil || got.Source != SourcePrompt {
			t.Fatalf("%v: got %+v, %v; want the prompt", absent, got, err)
		}
	}
}

func TestKeychainRungFailureIsReported(t *testing.T) {
	clearKeyEnv(t)
	privilege.SetForTest(t, privilege.None)
	stubKeychain(t, "", errors.New("user interaction is not allowed"))
	_, err := ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(t.TempDir(), "key"), AllowKeychain: true})
	if err == nil || !strings.Contains(err.Error(), "login keychain") || !strings.Contains(err.Error(), "whisper login") {
		t.Fatalf("a refused keychain read must be a clear error, got %v", err)
	}
	var ke *KeychainError
	if !errors.As(err, &ke) {
		t.Fatalf("a refused keychain read must be a *KeychainError (keyless callers carry on), got %T", err)
	}
}

// The default reader asks the keychain once per TTL, and ForgetKeychainRead drops the answer.
func TestKeychainReadIsCachedAndForgettable(t *testing.T) {
	ForgetKeychainRead()
	t.Cleanup(ForgetKeychainRead)
	keychainCache.Lock()
	keychainCache.at, keychainCache.v, keychainCache.err = time.Now(), "whisper_live_cached", nil
	keychainCache.Unlock()
	if v, err := cachedKeychainRead(); err != nil || v != "whisper_live_cached" {
		t.Fatalf("cached read = %q, %v; want the cached answer without asking the keychain", v, err)
	}
	ForgetKeychainRead()
	keychainCache.Lock()
	at := keychainCache.at
	keychainCache.Unlock()
	if !at.IsZero() {
		t.Fatal("ForgetKeychainRead must drop the cached answer")
	}
}
