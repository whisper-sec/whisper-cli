// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || linux

package fleetdns

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestTheLockHasOneHolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), claimFile)
	a, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("another account could open the lock and hold it: %v %v", fi, err)
	}
	if _, err := lockFile(path); !errors.Is(err, ErrServed) {
		t.Fatalf("a held lock: %v", err)
	}
	// An uninstall takes the file away under the lock; the next holder must not lock the old one.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	b, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a.Release()
	if _, err := lockFile(path); !errors.Is(err, ErrServed) {
		t.Fatalf("the old holder let the new one's lock go: %v", err)
	}
	b.Release()
	c, err := lockFile(path)
	if err != nil {
		t.Fatalf("a released lock: %v", err)
	}
	c.Release()
}

func TestTheLockFollowsNoLink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, claimFile)
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := lockFile(path); err == nil || errors.Is(err, ErrServed) {
		t.Fatalf("a link was followed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "elsewhere")); !os.IsNotExist(err) {
		t.Fatal("a file was made behind the link")
	}
}
