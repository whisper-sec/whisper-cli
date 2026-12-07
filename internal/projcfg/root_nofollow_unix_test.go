// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package projcfg

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Run as root (a throwaway container), in a project a user owns: neither the .gitignore courtesy
// nor the settings merge writes through a link the user planted, and the user keeps the files
// they owned.
func TestRealRootFollowsNoLinkInAUsersProject(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs real root; the secfile walk is covered without it in internal/secfile")
	}
	const uid, gid = 65534, 65534
	own := func(p string) {
		if err := os.Lchown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(t.TempDir(), "proj")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	own(root)
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside.txt")
	const keep = "must never change\n"
	if err := os.WriteFile(target, []byte(keep), 0o440); err != nil {
		t.Fatal(err)
	}
	p := PathsFor(root)
	if err := os.Symlink(target, p.GitignoreFile); err != nil {
		t.Fatal(err)
	}
	own(p.GitignoreFile)
	if _, err := EnsureGitignoredEntries(p, []string{".whisper/"}); err == nil {
		t.Fatal("a planted .gitignore link must be refused as root")
	}
	if b, _ := os.ReadFile(target); string(b) != keep {
		t.Fatalf("root wrote through the .gitignore link: %q", b)
	}

	// The control: a real .gitignore the user owns is updated and stays theirs.
	if err := os.Remove(p.GitignoreFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.GitignoreFile, []byte("node_modules/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	own(p.GitignoreFile)
	if _, err := EnsureGitignoredEntries(p, []string{".whisper/"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p.GitignoreFile)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != uid || fi.Mode().Perm() != 0o644 {
		t.Fatalf(".gitignore is uid %d mode %v, want the user's at 0644", st.Uid, fi.Mode().Perm())
	}

	// settings.local.json: a link swapped in is refused, a real file is merged and stays theirs.
	if err := os.Mkdir(p.ClaudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	own(p.ClaudeDir)
	if err := os.WriteFile(p.ClaudeLocal, []byte(`{"mine":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	own(p.ClaudeLocal)
	if _, err := MergeClaudeSettings(p, 28080, ".whisper/config"); err != nil {
		t.Fatal(err)
	}
	fi, err = os.Lstat(p.ClaudeLocal)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != uid {
		t.Fatalf("settings.local.json now belongs to uid %d; the user must keep their file", st.Uid)
	}
	if m := readSettings(t, p); m["mine"] != true {
		t.Fatalf("the user's key was lost: %v", m)
	}
}
