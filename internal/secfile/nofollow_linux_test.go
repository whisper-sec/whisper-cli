// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package secfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// An operator who names /proc/self/fd/N (what /dev/stdout resolves to) as an output still gets
// it as root: the link's target is "pipe:[...]", which only the kernel can follow, and procfs is
// root's own, so the kernel is asked to.
func TestRootStillOpensAProcMagicLink(t *testing.T) {
	asRoot(t)
	trustMine(t) // /proc/<pid> belongs to this process's uid, which is root's only when root
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	p := fmt.Sprintf("/proc/self/fd/%d", w.Fd())
	if err := Harden(p); err != nil {
		t.Fatalf("Harden skips a pipe, as it skips any non-regular file: %v", err)
	}
	f, err := OpenFile(p, os.O_WRONLY)
	if err != nil {
		t.Fatalf("OpenFile on a magic link: %v", err)
	}
	if _, err := f.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	buf := make([]byte, 2)
	if _, err := r.Read(buf); err != nil || string(buf) != "hi" {
		t.Fatalf("the write did not reach the pipe: %q %v", buf, err)
	}
	if err := MkdirAll(p + "/x"); err == nil {
		t.Fatal("a magic link is never a directory to walk into")
	}
}

// procfs is trusted whoever it shows as (the overflow uid, to root in a user namespace whose
// outer root is not mapped); no other directory is trusted for its filesystem, an overflow-owned
// one included. Runs without root through the privileged seam.
func TestKernelTrustIsProcfsOnly(t *testing.T) {
	open := func(p string) (int, *unix.Stat_t) {
		fd, err := unix.Open(p, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			t.Fatal(err)
		}
		return fd, &st
	}
	proc, pst := open("/proc")
	asRoot(t)
	privilege.SetForTest(t, privilege.None)
	if kernelTrusted(proc, pst) {
		t.Fatal("trusted with no root walk to trust it for")
	}
	privilege.SetForTest(t, privilege.Root)
	if !kernelTrusted(proc, pst) {
		t.Fatalf("/proc (uid %d, mode %04o) must be trusted", pst.Uid, uint32(pst.Mode)&0o7777)
	}
	d := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		// What a host-owned or volume directory looks like inside a user namespace.
		if err := os.Chown(d, 65534, 65534); err != nil && !errors.Is(err, syscall.EINVAL) {
			t.Fatal(err)
		}
	}
	if fd, st := open(d); kernelTrusted(fd, st) {
		t.Fatalf("a directory off procfs (uid %d) must not be trusted for its filesystem", st.Uid)
	}
	// procfs open to others is never trusted either (nothing there is, but the rule says so).
	open2 := *pst
	open2.Mode |= 0o002
	if kernelTrusted(proc, &open2) {
		t.Fatal("a directory open to others must not be trusted")
	}
}
