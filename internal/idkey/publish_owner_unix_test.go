// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package idkey

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// A temporary that a crash left between the link and its removal is swept by the next Link, as
// createOnce sweeps its own: nothing else ever removes one.
func TestLinkSweepsAStaleLinkTemporary(t *testing.T) {
	withTempIdentityDir(t)
	const addr = "2a04:2a01:9::5a"
	stale := PathFor(addr) + ".link-1-2"
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := Link(addr, kp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("the stale temporary is still there: %v", err)
	}
	leftovers(t, filepath.Dir(PathFor(addr)))
}

// Both publishers leave exactly one name for the key: a second one would keep it from being
// handed to the sudo user and from being read back by a root process in a directory the user
// controls.
func TestPublishedKeysHaveOneName(t *testing.T) {
	dir := withTempIdentityDir(t)
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := Link("2a04:2a01:9::5b", kp); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureNextKey(kp); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{PathFor("2a04:2a01:9::5b"), nextPath(kp.Digest())} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if n := fi.Sys().(*syscall.Stat_t).Nlink; n != 1 {
			t.Fatalf("%s has %d names, want 1", p, n)
		}
	}
	leftovers(t, dir)
	leftovers(t, kelDirIn(dir))
}

// Run as real root under a sudo that kept the invoking user's HOME, in a disposable environment
// only: the keys Link and createOnce publish into that home are the user's afterwards.
//
//	SUDO_UID=<uid> SUDO_GID=<gid> ./idkey.test -test.run RealRoot
func TestRealRootPublishedKeysGoBackToTheSudoUser(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("SUDO_UID") == "" {
		t.Skip("needs real root under a HOME-keeping sudo; run in a disposable environment")
	}
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil || uid == 0 {
		t.Skip("SUDO_UID names no ordinary user")
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		t.Skipf("SUDO_UID %d is not in the user database: %v", uid, err)
	}
	home := u.HomeDir
	testenv.UseHome(t, home) // the hermetic test HOME is not the sudo user's; a kept HOME is
	dir := filepath.Join(home, ".config", "whisper-idkey-test-"+strconv.Itoa(os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Cleanup(SetIdentityDirForTest(dir))
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := Link("2a04:2a01:9::5c", kp); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureNextKey(kp); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{PathFor("2a04:2a01:9::5c"), nextPath(kp.Digest())} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Sys().(*syscall.Stat_t).Uid; got != uint32(uid) {
			t.Fatalf("%s owned by %d, want the sudo user %d", p, got, uid)
		}
	}
}

func leftovers(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.Contains(e.Name(), ".link-") || strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("a temporary is left: %s", e.Name())
		}
	}
}
