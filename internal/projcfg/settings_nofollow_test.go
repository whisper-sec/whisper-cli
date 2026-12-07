// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package projcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// MergeClaudeSettings never writes through a symlink: not a linked .claude/, not a linked
// settings.local.json, and not a .claude/ that resolves outside the project. Each case checks the
// file the link names is byte-for-byte what it was.
func TestMerge_NeverFollowsASymlink(t *testing.T) {
	const keep = `{"mine": true}` + "\n"
	outside := func(t *testing.T) (dir, file string) {
		t.Helper()
		dir = t.TempDir()
		file = filepath.Join(dir, "settings.local.json")
		if err := os.WriteFile(file, []byte(keep), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir, file
	}
	untouched := func(t *testing.T, file string) {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != keep {
			t.Fatalf("the file behind the link was rewritten: %q", b)
		}
	}
	link := func(t *testing.T, target, name string) {
		t.Helper()
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("cannot create a symlink here: %v", err)
		}
	}

	t.Run("linked .claude directory", func(t *testing.T) {
		p := PathsFor(t.TempDir())
		dir, file := outside(t)
		link(t, dir, p.ClaudeDir)
		if _, err := MergeClaudeSettings(p, 28080, ".whisper/config"); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("want a symlink refusal, got %v", err)
		}
		untouched(t, file)
	})

	t.Run("linked settings.local.json", func(t *testing.T) {
		p := PathsFor(t.TempDir())
		_, file := outside(t)
		if err := os.Mkdir(p.ClaudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		link(t, file, p.ClaudeLocal)
		if _, err := MergeClaudeSettings(p, 28080, ".whisper/config"); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("want a symlink refusal, got %v", err)
		}
		untouched(t, file)
	})

	t.Run(".claude reached through a linked component resolves outside the project", func(t *testing.T) {
		// .claude itself is a real directory, so only the resolves-inside check can catch it:
		// the component above it is a link out of the project.
		root := t.TempDir()
		outside := t.TempDir()
		if err := os.Mkdir(filepath.Join(outside, ".claude"), 0o700); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(outside, ".claude", "settings.local.json")
		if err := os.WriteFile(file, []byte(keep), 0o644); err != nil {
			t.Fatal(err)
		}
		link(t, outside, filepath.Join(root, "sub"))
		p := PathsFor(root)
		p.ClaudeDir = filepath.Join(root, "sub", ".claude")
		p.ClaudeLocal = filepath.Join(p.ClaudeDir, "settings.local.json")
		if _, err := MergeClaudeSettings(p, 28080, ".whisper/config"); err == nil || !strings.Contains(err.Error(), "outside the project") {
			t.Fatalf("want an outside-the-project refusal, got %v", err)
		}
		untouched(t, file)
	})

	t.Run("control: a real file is merged in place and keeps the user's keys", func(t *testing.T) {
		p := PathsFor(t.TempDir())
		if err := os.Mkdir(p.ClaudeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.ClaudeLocal, []byte(keep), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := MergeClaudeSettings(p, 28080, ".whisper/config"); err != nil {
			t.Fatal(err)
		}
		m := readSettings(t, p)
		if m["mine"] != true || m["env"] == nil {
			t.Fatalf("merge lost the user's key or did not add ours: %v", m)
		}
		ents, _ := os.ReadDir(p.ClaudeDir)
		if len(ents) != 1 {
			t.Fatalf("the replace left a temp file behind: %v", ents)
		}
	})
}
