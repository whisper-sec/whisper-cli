// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package wgtun

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// pathstate_root_unix_test.go proves that the path-state record, written, swept and removed as
// root in a directory a user controls (a sudo connect that kept the user's HOME), touches only
// the record that was checked: no link at the record, at paths/ or above it is followed, a fifo
// named *.json is never opened in a way that blocks, and a second name for a file is neither
// written through nor read. The test acts as root through secfile's seam; its temp directories
// are the test user's, which is the user-controlled case.

const rootAddr = "2a04:2a01:0:beef:dead:beef:dead:7"

// deadPID is a pid no process holds, so a record naming it is one the sweep retires.
const deadPID = 0x3ffffff0

const keepText = "must never change\n"

func outsideFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(p, []byte(keepText), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertKept(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%s is gone: %v", p, err)
	}
	if string(b) != keepText {
		t.Fatalf("%s was written through: %q", p, b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("%s was re-permissioned to %v", p, fi.Mode().Perm())
	}
}

// deadRecord writes a record whose holder is gone into dir, by its real path.
func deadRecord(t *testing.T, dir string) string {
	t.Helper()
	b, _ := json.Marshal(PathStateRecord{Address: rootAddr, PID: deadPID})
	p := pathRecordPath(dir, rootAddr)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRootPublishWritesARealRecord(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := filepath.Join(t.TempDir(), ".config", "whisper", "paths")
	tun := tunnelAt(dir, rootAddr)
	tun.instance = "root-tunnel"
	if !tun.publishPaths() {
		t.Fatal("publish failed in a real directory")
	}
	p := pathRecordPath(dir, rootAddr)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record %v err %v, want a 0600 regular file", fi, err)
	}
	if di, err := os.Stat(dir); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("paths dir %v err %v, want 0700", di, err)
	}
	if _, ok := ReadPathStateFor(dir, rootAddr); !ok {
		t.Fatal("the record root wrote does not read back")
	}
	tun.clearPaths()
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("teardown left the record: %v", err)
	}
}

func TestRootPublishNeverWritesThroughALinkAtTheRecord(t *testing.T) {
	secfile.ActAsRootForTest(t)
	target := outsideFile(t)
	dir := t.TempDir()
	if err := os.Symlink(target, pathRecordPath(dir, rootAddr)); err != nil {
		t.Fatal(err)
	}
	tunnelAt(dir, rootAddr).publishPaths()
	assertKept(t, target)
}

func TestRootPublishNeverCreatesADanglingLinksTarget(t *testing.T) {
	secfile.ActAsRootForTest(t)
	target := filepath.Join(t.TempDir(), "created-by-root.json")
	dir := t.TempDir()
	if err := os.Symlink(target, pathRecordPath(dir, rootAddr)); err != nil {
		t.Fatal(err)
	}
	tunnelAt(dir, rootAddr).publishPaths()
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root created the link's target: %v", err)
	}
}

func TestRootPublishRefusesALinkedPathsDirAndGrandparent(t *testing.T) {
	for _, depth := range []int{1, 2} {
		secfile.ActAsRootForTest(t)
		realDir := t.TempDir()
		home := t.TempDir()
		var dir, landed string
		if depth == 1 {
			if err := os.MkdirAll(filepath.Join(home, ".config", "whisper"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realDir, filepath.Join(home, ".config", "whisper", "paths")); err != nil {
				t.Fatal(err)
			}
			landed = realDir
		} else {
			if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realDir, filepath.Join(home, ".config", "whisper")); err != nil {
				t.Fatal(err)
			}
			landed = filepath.Join(realDir, "paths")
		}
		dir = filepath.Join(home, ".config", "whisper", "paths")
		if tunnelAt(dir, rootAddr).publishPaths() {
			t.Fatalf("depth %d: a publish through a linked directory reported success", depth)
		}
		if _, err := os.Lstat(pathRecordPath(landed, rootAddr)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("depth %d: the record landed through the link: %v", depth, err)
		}
		if depth == 2 {
			if _, err := os.Lstat(landed); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("depth 2: root created paths/ through the link: %v", err)
			}
		}
	}
}

// A hard link at the record name is replaced, never written through: the rename swaps the name,
// so the other name keeps what it had.
func TestRootPublishNeverWritesThroughASecondName(t *testing.T) {
	secfile.ActAsRootForTest(t)
	target := outsideFile(t)
	dir := t.TempDir()
	if err := os.Link(target, pathRecordPath(dir, rootAddr)); err != nil {
		t.Skipf("hard link across temp dirs: %v", err)
	}
	tunnelAt(dir, rootAddr).publishPaths()
	assertKept(t, target)
}

func TestRootSweepNeverRemovesThroughALinkedDir(t *testing.T) {
	secfile.ActAsRootForTest(t)
	realDir := t.TempDir()
	rec := deadRecord(t, realDir)
	home := t.TempDir()
	dir := filepath.Join(home, "paths")
	if err := os.Symlink(realDir, dir); err != nil {
		t.Fatal(err)
	}
	ReadPathStates(dir)
	if _, err := os.Lstat(rec); err != nil {
		t.Fatalf("the sweep removed a record through a linked directory: %v", err)
	}
	// Without the link, the same dead record is swept, which is the positive half.
	ReadPathStates(realDir)
	if _, err := os.Lstat(rec); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a dead holder's record in a real directory survived the sweep: %v", err)
	}
}

func TestRootSweepNeverReadsAFifoOrASecondName(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	other := filepath.Join(t.TempDir(), "other.json")
	b, _ := json.Marshal(PathStateRecord{Address: rootAddr, PID: deadPID})
	if err := os.WriteFile(other, b, 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "linked.json")
	if err := os.Link(other, linked); err != nil {
		t.Fatal(err)
	}
	done := make(chan []PathStateRecord, 1)
	go func() { done <- ReadPathStates(dir) }()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Fatalf("the sweep read %v from a fifo or a second name", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep blocked on a fifo named *.json")
	}
	if _, err := os.Lstat(linked); err != nil {
		t.Fatalf("the sweep acted on a second name it must not read: %v", err)
	}
}

func TestRootTeardownNeverBlocksOnAFifoAtTheRecord(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	if err := syscall.Mkfifo(pathRecordPath(dir, rootAddr), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		tun := tunnelAt(dir, rootAddr)
		tun.clearPaths()
		tun.dropPaths()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("teardown blocked opening a fifo at the record")
	}
}

func TestRootTeardownNeverRemovesThroughALinkedDir(t *testing.T) {
	secfile.ActAsRootForTest(t)
	realDir := t.TempDir()
	b, _ := json.Marshal(PathStateRecord{Address: rootAddr, PID: os.Getpid()})
	rec := pathRecordPath(realDir, rootAddr)
	if err := os.WriteFile(rec, b, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "paths")
	if err := os.Symlink(realDir, dir); err != nil {
		t.Fatal(err)
	}
	tun := tunnelAt(dir, rootAddr)
	tun.clearPaths()
	tun.dropPaths()
	if _, err := os.Lstat(rec); err != nil {
		t.Fatalf("teardown removed a record through a linked directory: %v", err)
	}
}
