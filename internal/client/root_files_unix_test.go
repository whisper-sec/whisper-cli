// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package client

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// root_files_unix_test.go proves that the key, agent and bound files, read acting as root from a
// HOME a sudo may have kept, are read only as regular files with one name: a link at the leaf or
// in a parent is never followed, a fifo never blocks, and a refusal of the key file is reported
// rather than passed over. The tests act as root through secfile's seam.

func plantedTarget(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "root-only")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRootReadsARealAgentAndKeyFile(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent")
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(agent, []byte("db-01\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("k-real\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ReadAgentFile(agent); got != "db-01" {
		t.Fatalf("agent %q", got)
	}
	c, err := ResolveCredential(KeyLadderOptions{KeyFile: key, AllowFile: true})
	if err != nil || c.Value != "k-real" {
		t.Fatalf("key %+v err %v", c, err)
	}
}

func TestRootNeverReadsThroughALeafLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	target := plantedTarget(t, "secret-of-root\nbound_at=x\n")
	for _, n := range []string{"agent", "key", "bound"} {
		if err := os.Symlink(target, filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	if got := ReadAgentFile(filepath.Join(dir, "agent")); got != "" {
		t.Fatalf("the agent file was read through a link: %q", got)
	}
	if _, ok := ReadBoundFile(filepath.Join(dir, "bound")); ok {
		t.Fatal("the bound file was read through a link")
	}
	c, err := ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(dir, "key"), AllowFile: true})
	if err == nil || c.Value != "" {
		t.Fatalf("a linked key file must be refused with an error, got %+v err %v", c, err)
	}
}

func TestRootNeverReadsThroughAParentLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	home := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "agent"), []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".config", "whisper")); err != nil {
		t.Fatal(err)
	}
	if got := ReadAgentFile(filepath.Join(home, ".config", "whisper", "agent")); got != "" {
		t.Fatalf("the agent file was read through a linked parent: %q", got)
	}
}

func TestRootRefusesASecondNameForTheKeyFile(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("k-other"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.Link(other, key); err != nil {
		t.Skipf("link: %v", err)
	}
	if _, err := ResolveCredential(KeyLadderOptions{KeyFile: key, AllowFile: true}); err == nil {
		t.Fatal("a key file with two names must be refused as root")
	}
}

func TestRootNeverBlocksOnAFifo(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	for _, n := range []string{"agent", "key", "bound"} {
		if err := syscall.Mkfifo(filepath.Join(dir, n), 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ReadAgentFile(filepath.Join(dir, "agent"))
		_, _ = ReadBoundFile(filepath.Join(dir, "bound"))
		_, _, _ = ReadBoundFileStrict(filepath.Join(dir, "bound"))
		_ = BoundFileUnreadable(filepath.Join(dir, "bound"))
		_, _ = ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(dir, "key"), AllowFile: true})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a read blocked on a fifo")
	}
}

// Removing the agent pin goes through the verified parent: a linked parent directory is refused,
// and the file of the same name in its target stays.
func TestRootSaveAgentRemovalNeverFollowsAParentLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	home := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "agent")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, "whisper")); err != nil {
		t.Fatal(err)
	}
	_ = SaveAgent(filepath.Join(home, "whisper", "agent"), "")
	if _, err := os.Lstat(outsideFile); errors.Is(err, os.ErrNotExist) {
		t.Fatal("the agent file was removed through a linked parent")
	}
}
