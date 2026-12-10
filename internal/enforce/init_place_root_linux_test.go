// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package enforce

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// placeFile stages the agent's resolv.conf in a temp file under a shared /tmp and bind-mounts
// it over the real one. Everything after the create goes through the open descriptor, so a name
// that is replaced in the meantime (here, by a link to another file) changes nothing about what
// the agent reads. Runs in a private mount namespace on a thread of its own, so the host's
// mounts are never touched.
func TestRootPlaceFileUsesTheStagedFileNotItsName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: placeFile bind-mounts, inside a private mount namespace")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(target, []byte("the host's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(dir, "decoy")
	if err := os.WriteFile(decoy, []byte("not the agent's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The staging file is moved aside, so it still exists, and a link to the decoy takes its
	// name. (Deleting it outright would also be safe: a deleted file cannot be bind-mounted, so
	// the start fails rather than mounting anything else.)
	t.Setenv("TMPDIR", t.TempDir())
	stagedHook = func(name string) {
		_ = os.Rename(name, name+".moved")
		_ = os.Symlink(decoy, name)
	}
	t.Cleanup(func() { stagedHook = nil })

	const want = "nameserver 2a04:2a00::53\n"
	type result struct {
		got  string
		err  error
		skip string
	}
	done := make(chan result, 1)
	go func() {
		// Never unlocked: the thread carries the private mount namespace, and Go retires a
		// locked thread when its goroutine ends instead of handing it to other goroutines.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
			done <- result{skip: "unshare(CLONE_NEWNS): " + err.Error()}
			return
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			done <- result{err: err}
			return
		}
		if err := placeFile(target, want, map[string]bool{}, true); err != nil {
			done <- result{err: err}
			return
		}
		b, err := os.ReadFile(target)
		done <- result{got: string(b), err: err}
	}()
	r := <-done
	if r.skip != "" {
		t.Skip(r.skip)
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.got != want {
		t.Fatalf("the agent's resolv.conf reads %q, want %q: the mount followed the staging name", r.got, want)
	}
	if b, _ := os.ReadFile(target); string(b) != "the host's\n" {
		t.Fatalf("the host's file changed outside the namespace: %q", b)
	}
}
