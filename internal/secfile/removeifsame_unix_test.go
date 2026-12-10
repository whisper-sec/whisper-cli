// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveIfSameAsRoot(t *testing.T) {
	ActAsRootForTest(t)
	removeIfSameCases(t)
}

// As root, a link at the leaf or above it is refused by the read, so nothing is ever removed
// through one.
func TestReadFileInfoAsRootFollowsNoLink(t *testing.T) {
	ActAsRootForTest(t)
	realDir := t.TempDir()
	target := filepath.Join(realDir, "key.pem")
	if err := os.WriteFile(target, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(t.TempDir(), "key.pem")
	if err := os.Symlink(target, leaf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFileInfo(leaf); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("a leaf link: %v, want ErrSymlinkRefused", err)
	}
	parent := t.TempDir()
	if err := os.Symlink(realDir, filepath.Join(parent, "identity")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFileInfo(filepath.Join(parent, "identity", "key.pem")); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("a linked parent: %v, want ErrSymlinkRefused", err)
	}
	if _, err := os.Lstat(target); err != nil {
		t.Fatalf("the target was touched: %v", err)
	}
}
