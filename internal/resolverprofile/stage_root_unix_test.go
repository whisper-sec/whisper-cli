// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package resolverprofile

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// stage_root_unix_test.go proves the staged profile, written as root, lands only in a new file:
// a link at the name or in a parent is never followed, a dangling link's target is never made,
// a fifo never blocks the write, and a second name for a file is never written into. The test
// acts as root through secfile's seam; its temp directories are the test user's.

const keepProfile = "must never change\n"

func outsideProfile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(p, []byte(keepProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertProfileKept(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil || string(b) != keepProfile {
		t.Fatalf("%s was written through: %q %v", p, b, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s was re-permissioned to %v", p, fi.Mode().Perm())
	}
}

func TestRootStagedProfileIsWrittenAsANewFile(t *testing.T) {
	secfile.ActAsRootForTest(t)
	steps, dir, err := stageMobileconfig(keylessDarwinDoH().Apply)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if filepath.Dir(dir) != "/tmp" {
		t.Fatalf("as root the staging directory must sit under /tmp, not an inherited TMPDIR: %s", dir)
	}
	f := steps[0].File
	if err := writeStagedFile(f.Path, []byte(f.Content), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(f.Path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("staged profile %v err %v, want a 0644 regular file", fi, err)
	}
}

func TestRootStagedProfileNeverFollowsALinkAtTheName(t *testing.T) {
	secfile.ActAsRootForTest(t)
	target := outsideProfile(t)
	p := filepath.Join(t.TempDir(), darwinMobileconfigFile)
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if err := writeStagedFile(p, []byte("x"), 0o644); err == nil {
		t.Fatal("a link at the staged name must be refused")
	}
	assertProfileKept(t, target)
}

func TestRootStagedProfileNeverCreatesADanglingLinksTarget(t *testing.T) {
	secfile.ActAsRootForTest(t)
	target := filepath.Join(t.TempDir(), "created-by-root")
	p := filepath.Join(t.TempDir(), darwinMobileconfigFile)
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	_ = writeStagedFile(p, []byte("x"), 0o644)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root created the link's target: %v", err)
	}
}

func TestRootStagedProfileRefusesALinkedParentAndGrandparent(t *testing.T) {
	for _, depth := range []int{1, 2} {
		secfile.ActAsRootForTest(t)
		realDir := t.TempDir()
		base := t.TempDir()
		var p, landed string
		if depth == 1 {
			if err := os.Symlink(realDir, filepath.Join(base, "stage")); err != nil {
				t.Fatal(err)
			}
			p = filepath.Join(base, "stage", darwinMobileconfigFile)
			landed = filepath.Join(realDir, darwinMobileconfigFile)
		} else {
			if err := os.Mkdir(filepath.Join(realDir, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realDir, filepath.Join(base, "stage")); err != nil {
				t.Fatal(err)
			}
			p = filepath.Join(base, "stage", "sub", darwinMobileconfigFile)
			landed = filepath.Join(realDir, "sub", darwinMobileconfigFile)
		}
		if err := writeStagedFile(p, []byte("x"), 0o644); err == nil {
			t.Fatalf("depth %d: a write through a linked directory succeeded", depth)
		}
		if _, err := os.Lstat(landed); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("depth %d: root wrote through the link: %v", depth, err)
		}
	}
}

func TestRootStagedProfileNeverBlocksOnAFifoOrWritesASecondName(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, darwinMobileconfigFile)
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- writeStagedFile(fifo, []byte("x"), 0o644) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a fifo at the staged name was accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the staged write blocked on a fifo")
	}

	target := outsideProfile(t)
	linked := filepath.Join(t.TempDir(), darwinMobileconfigFile)
	if err := os.Link(target, linked); err != nil {
		t.Fatal(err)
	}
	if err := writeStagedFile(linked, []byte("x"), 0o644); err == nil {
		t.Fatal("a second name for a file was written into")
	}
	assertProfileKept(t, target)
}

// The printed script, run in a directory holding a link at the old bare name, stages the profile
// in its own directory and leaves the link's target alone. open is a stub that records its
// argument.
func TestPrintedDarwinScriptNeverWritesThroughTheWorkingDirectory(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	target := outsideProfile(t)
	cwd := t.TempDir()
	if err := os.Symlink(target, filepath.Join(cwd, darwinMobileconfigFile)); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	rec := filepath.Join(bin, "opened")
	if err := os.WriteFile(filepath.Join(bin, "open"), []byte("#!/bin/sh\nprintf '%s' \"$1\" > "+rec+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "-c", keylessDarwinDoH().ApplyScript())
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("printed script failed: %v\n%s", err, out)
	}
	assertProfileKept(t, target)
	opened, err := os.ReadFile(rec)
	if err != nil {
		t.Fatalf("open never ran: %v", err)
	}
	staged := string(opened)
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(staged)) })
	if !filepath.IsAbs(staged) || filepath.Dir(filepath.Dir(staged)) != "/tmp" {
		t.Fatalf("the script staged the profile at %q, want a fresh directory under /tmp", staged)
	}
	if fi, err := os.Lstat(staged); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		t.Fatalf("staged profile %v err %v", fi, err)
	}
}
