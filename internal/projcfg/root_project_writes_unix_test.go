// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package projcfg

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// root_project_writes_unix_test.go proves that the files init writes under .whisper/ (config,
// proxy.env, the sidecars, the self-ignore), the config read, and the .cursor directory for the
// MCP merge, acting as root, touch only the file that was checked. The Lstat checks the writers
// make first are the clear error, but a user can swap a name for a link after them, so these tests
// call the shared writer directly and plant the link where only the walk can catch it: at the
// leaf, in a parent or in a grandparent. The tests act as root through secfile's seam.

const keepText = "must never change\n"

func keptFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(p, []byte(keepText), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertKeptText(t *testing.T, p string) {
	t.Helper()
	if b, err := os.ReadFile(p); err != nil || string(b) != keepText {
		t.Fatalf("%s was written through: %q (err %v)", p, b, err)
	}
}

func assertNoEntries(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("%s gained %q through a link", dir, ents[0].Name())
	}
}

func TestRootWriteFileAtomicWritesARealFile(t *testing.T) {
	secfile.ActAsRootForTest(t)
	p := PathsFor(t.TempDir())
	if err := Save(p, Config{Agent: "a", Port: 1080}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p.ConfigFile)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config %v err %v, want a 0600 regular file", fi, err)
	}
	if cfg, err := Load(p); err != nil || cfg == nil || cfg.Agent != "a" {
		t.Fatalf("Load after Save: %+v err %v", cfg, err)
	}
}

func TestRootWriteFileAtomicNeverFollowsALeafLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	target := keptFile(t)
	leaf := filepath.Join(dir, "config")
	if err := os.Symlink(target, leaf); err != nil {
		t.Fatal(err)
	}
	_ = writeFileAtomic(leaf, []byte("x"), 0o600)
	assertKeptText(t, target)
}

func TestRootWriteFileAtomicNeverFollowsAParentLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, ".whisper")); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(root, ".whisper", "config"), []byte("x"), 0o600); err == nil {
		t.Fatal("a linked .whisper must be refused as root")
	}
	assertNoEntries(t, outside)
}

func TestRootWriteFileAtomicNeverFollowsAGrandparentLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, ".whisper"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "proj")); err != nil {
		t.Fatal(err)
	}
	_ = writeFileAtomic(filepath.Join(base, "proj", ".whisper", "compose.yml"), []byte("x"), 0o600)
	assertNoEntries(t, filepath.Join(outside, ".whisper"))
}

func TestRootWriteFileAtomicNeverCreatesADanglingTarget(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "never-created")
	leaf := filepath.Join(dir, "proxy.env")
	if err := os.Symlink(target, leaf); err != nil {
		t.Fatal(err)
	}
	_ = writeFileAtomic(leaf, []byte("x"), 0o600)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the dangling link's target was created (err %v)", err)
	}
}

func TestRootWriteFileAtomicNeverWritesThroughASecondName(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte(keepText), 0o600); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(dir, "config")
	if err := os.Link(other, leaf); err != nil {
		t.Skipf("link: %v", err)
	}
	_ = writeFileAtomic(leaf, []byte("x"), 0o600)
	assertKeptText(t, other)
}

func TestRootLoadNeverBlocksOnAFifo(t *testing.T) {
	secfile.ActAsRootForTest(t)
	p := PathsFor(t.TempDir())
	if err := os.MkdirAll(p.WhisperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p.ConfigFile, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Load(p); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a fifo at .whisper/config must be refused as root")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Load blocked on a fifo")
	}
}

func TestRootLoadNeverFollowsALeafLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	p := PathsFor(t.TempDir())
	if err := os.MkdirAll(p.WhisperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{"agent":"planted"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p.ConfigFile); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(p); err == nil && cfg != nil {
		t.Fatalf("a linked config was read as root: %+v", cfg)
	}
}

// The self-ignore inside .whisper/ is written by the same atomic path: a link at its name is
// replaced or refused, and its target never changes.
func TestRootSelfIgnoreNeverFollowsALeafLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	p := PathsFor(t.TempDir())
	if err := os.MkdirAll(p.WhisperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "never-created")
	if err := os.Symlink(target, filepath.Join(p.WhisperDir, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	_, _ = WriteProxyEnv(p, 1080)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the self-ignore was written through a link (err %v)", err)
	}
}

func TestEnsureProjectDirRefusesALinkedDir(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, ".cursor")); err != nil {
		t.Fatal(err)
	}
	if err := EnsureProjectDir(filepath.Join(root, ".cursor"), root, 0o755); err == nil {
		t.Fatal("a linked .cursor must be refused")
	}
}

func TestEnsureProjectDirCreatesARealDir(t *testing.T) {
	secfile.ActAsRootForTest(t)
	root := t.TempDir()
	dir := filepath.Join(root, ".cursor")
	if err := EnsureProjectDir(dir, root, 0o755); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		t.Fatalf(".cursor %v err %v", fi, err)
	}
}

// The upward search acting as root trusts only a directory that root or the sudo login alone can
// write.
func TestRootMayTrustDir(t *testing.T) {
	t.Setenv("SUDO_UID", strconv.Itoa(os.Getuid()))
	private := t.TempDir()
	if err := os.Chmod(private, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 && !RootMayTrustDir(private) {
		t.Fatal("a 0755 directory the sudo login owns must be trusted")
	}
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if RootMayTrustDir(shared) {
		t.Fatal("a world-writable directory must never be trusted, sticky or not")
	}
	group := t.TempDir()
	if err := os.Chmod(group, 0o775); err != nil {
		t.Fatal(err)
	}
	if RootMayTrustDir(group) {
		t.Fatal("a group-writable directory must never be trusted")
	}
	t.Setenv("SUDO_UID", "")
	if os.Getuid() != 0 && RootMayTrustDir(private) {
		t.Fatal("a directory another login owns must never be trusted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	if RootMayTrustDir(link) {
		t.Fatal("a link must never be trusted")
	}
}

// The membership read of a project's .gitignore, acting as root: no link at the leaf, the parent
// or the grandparent is read through, a second name for another file is not read, and a fifo at
// the name never blocks init.
func TestRootGitignoreReadFollowsNoLink(t *testing.T) {
	const body = "planted-entry\n"
	plant := func(t *testing.T, p string) {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]func(t *testing.T) string{
		"leaf": func(t *testing.T) string {
			dir := filepath.Join(t.TempDir(), "proj")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			outsideFile := filepath.Join(t.TempDir(), "outside-file")
			plant(t, outsideFile)
			if err := os.Symlink(outsideFile, filepath.Join(dir, ".gitignore")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(dir, ".gitignore")
		},
		"parent": func(t *testing.T) string {
			base, outside := t.TempDir(), t.TempDir()
			plant(t, filepath.Join(outside, ".gitignore"))
			if err := os.Symlink(outside, filepath.Join(base, "proj")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, "proj", ".gitignore")
		},
		"grandparent": func(t *testing.T) string {
			base, outside := t.TempDir(), t.TempDir()
			if err := os.MkdirAll(filepath.Join(outside, "proj"), 0o755); err != nil {
				t.Fatal(err)
			}
			plant(t, filepath.Join(outside, "proj", ".gitignore"))
			if err := os.Symlink(outside, filepath.Join(base, "work")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, "work", "proj", ".gitignore")
		},
		"second name": func(t *testing.T) string {
			dir := t.TempDir()
			plant(t, filepath.Join(dir, "other"))
			if err := os.Link(filepath.Join(dir, "other"), filepath.Join(dir, ".gitignore")); err != nil {
				t.Skipf("link: %v", err)
			}
			return filepath.Join(dir, ".gitignore")
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			if lines := readGitignoreLines(build(t)); len(lines) != 0 {
				t.Fatalf("read through a %s: %v", name, lines)
			}
		})
	}
	t.Run("real", func(t *testing.T) {
		secfile.ActAsRootForTest(t)
		p := filepath.Join(t.TempDir(), ".gitignore")
		plant(t, p)
		if lines := readGitignoreLines(p); len(lines) != 1 || lines[0] != "planted-entry" {
			t.Fatalf("a real .gitignore must read: %v", lines)
		}
	})
	t.Run("fifo", func(t *testing.T) {
		secfile.ActAsRootForTest(t)
		p := filepath.Join(t.TempDir(), ".gitignore")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = readGitignoreLines(p) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the .gitignore read blocked on a fifo")
		}
	})
}
