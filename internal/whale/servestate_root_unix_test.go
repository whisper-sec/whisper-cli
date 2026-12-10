// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package whale

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// servestate_root_unix_test.go proves that the serve record, written, read and cleared as root
// in a directory a user controls (`whale serve` under a sudo that kept HOME), touches only the
// record that was checked. The test acts as root through secfile's seam; its temp directories
// are the test user's, which is the user-controlled case.

const keepServe = "must never change\n"

func outsideServeFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(p, []byte(keepServe), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertServeKept(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%s is gone: %v", p, err)
	}
	if string(b) != keepServe {
		t.Fatalf("%s was written through: %q", p, b)
	}
}

func rootServe() ServeState {
	return ServeState{Scope: ScopeFleet, PID: os.Getpid(), Since: time.Now()}
}

func TestRootServeStateWritesAndClearsARealRecord(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := filepath.Join(t.TempDir(), ".config", "whisper")
	if err := WriteServeState(dir, rootServe()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(serveStateFile(dir))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record %v err %v, want a 0600 regular file", fi, err)
	}
	if _, ok := ReadServeState(dir); !ok {
		t.Fatal("the record root wrote does not read back")
	}
	if err := ClearServeState(dir); err != nil {
		t.Fatal(err)
	}
	if err := ClearServeState(dir); err != nil {
		t.Fatalf("clearing a missing record must succeed: %v", err)
	}
}

func TestRootServeStateNeverWritesThroughALinkAtTheRecord(t *testing.T) {
	secfile.ActAsRootForTest(t)
	target := outsideServeFile(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "whale"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, serveStateFile(dir)); err != nil {
		t.Fatal(err)
	}
	_ = WriteServeState(dir, rootServe())
	assertServeKept(t, target)
}

func TestRootServeStateNeverCreatesADanglingLinksTarget(t *testing.T) {
	secfile.ActAsRootForTest(t)
	target := filepath.Join(t.TempDir(), "created-by-root")
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "whale"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, serveStateFile(dir)); err != nil {
		t.Fatal(err)
	}
	_ = WriteServeState(dir, rootServe())
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root created the link's target: %v", err)
	}
}

func TestRootServeStateRefusesALinkedParentAndGrandparent(t *testing.T) {
	for _, depth := range []int{1, 2} {
		secfile.ActAsRootForTest(t)
		realDir := t.TempDir()
		home := t.TempDir()
		var dir, landed string
		if depth == 1 {
			dir = filepath.Join(home, "whisper")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realDir, filepath.Join(dir, "whale")); err != nil {
				t.Fatal(err)
			}
			landed = filepath.Join(realDir, "serve.json")
		} else {
			dir = filepath.Join(home, "whisper")
			if err := os.Symlink(realDir, dir); err != nil {
				t.Fatal(err)
			}
			landed = filepath.Join(realDir, "whale")
		}
		if err := WriteServeState(dir, rootServe()); err == nil {
			t.Fatalf("depth %d: a write through a linked directory succeeded", depth)
		}
		if _, err := os.Lstat(landed); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("depth %d: root wrote through the link: %v", depth, err)
		}
	}
}

func TestRootServeStateClearNeverRemovesThroughALinkedParent(t *testing.T) {
	secfile.ActAsRootForTest(t)
	realDir := t.TempDir()
	outside := filepath.Join(realDir, "serve.json")
	if err := os.WriteFile(outside, []byte(keepServe), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(realDir, filepath.Join(dir, "whale")); err != nil {
		t.Fatal(err)
	}
	_ = ClearServeState(dir)
	assertServeKept(t, outside)
}

func TestRootServeStateReadNeverBlocksOnAFifoOrReadsASecondName(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "whale"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(serveStateFile(dir), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan bool, 1)
	go func() { _, ok := ReadServeStateRaw(dir); done <- ok }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("a fifo read back as a record")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading the serve record blocked on a fifo")
	}

	other := t.TempDir()
	if err := WriteServeState(other, rootServe()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(serveStateFile(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(serveStateFile(other), serveStateFile(dir)); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadServeStateRaw(dir); ok {
		t.Fatal("a second name for a file read back as a record")
	}
}
