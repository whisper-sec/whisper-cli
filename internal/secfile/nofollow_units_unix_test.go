// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The default trust rule, without the test seam: root's and closed to group and other.
func TestDefaultTrustIsRootsAndClosed(t *testing.T) {
	for _, c := range []struct {
		uid  uint32
		mode uint32
		want bool
	}{
		{0, unix.S_IFDIR | 0o755, true},
		{0, unix.S_IFDIR | 0o700, true},
		{0, unix.S_IFDIR | 0o775, false},
		{0, unix.S_IFDIR | 0o757, false},
		{0, unix.S_IFDIR | unix.S_ISVTX | 0o777, false}, // /tmp: anyone can make a name in it
		{1000, unix.S_IFDIR | 0o755, false},
	} {
		st := &unix.Stat_t{Uid: c.uid}
		reflect.ValueOf(&st.Mode).Elem().SetUint(uint64(c.mode)) // uint32 on linux, uint16 on darwin
		if got := trustedDir(st); got != c.want {
			t.Errorf("uid %d mode %o: trusted = %v, want %v", c.uid, c.mode, got, c.want)
		}
	}
}

func TestMagicTargetShapes(t *testing.T) {
	for target, want := range map[string]bool{
		"pipe:[123]":           true,
		"socket:[456]":         true,
		"anon_inode:[eventfd]": true,
		"anon_inode:inotify":   true,
		"/proc/self/fd/1":      false,
		"dir/pipe:[1]":         false,
		"pipe":                 false,
		"key.pem":              false,
	} {
		if got := isMagicTarget(target); got != want {
			t.Errorf("isMagicTarget(%q) = %v, want %v", target, got, want)
		}
	}
}

func TestSameFileComparesDeviceAndInode(t *testing.T) {
	a := unix.Stat_t{Dev: 1, Ino: 2}
	for _, c := range []struct {
		b    unix.Stat_t
		want bool
	}{
		{unix.Stat_t{Dev: 1, Ino: 2}, true},
		{unix.Stat_t{Dev: 1, Ino: 3}, false},
		{unix.Stat_t{Dev: 9, Ino: 2}, false},
	} {
		if got := sameFile(&a, &c.b); got != c.want {
			t.Errorf("sameFile(%v, %v) = %v", a, c.b, got)
		}
	}
}

// A link target longer than the first buffer is read whole.
func TestReadlinkatGrowsItsBuffer(t *testing.T) {
	d := t.TempDir()
	for _, n := range []int{10, 255, 256, 257, 1000} {
		target := strings.Repeat("a", n)
		name := "l" + strings.Repeat("x", n%7)
		_ = os.Remove(filepath.Join(d, name))
		if err := os.Symlink(target, filepath.Join(d, name)); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, err := readlinkat(fd, name)
		unix.Close(fd)
		if err != nil || got != target {
			t.Fatalf("readlinkat of a %d-byte target = %d bytes, %v", n, len(got), err)
		}
	}
}

// reportMade hands over a directory only when it is this process's and empty.
func TestReportMadeHandsOverOnlyAnEmptyDirectoryOfOurs(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(d, "full"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "full", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	var got []string
	made := func(_ int, real string) { got = append(got, filepath.Base(real)) }
	reportMade(dfd, "empty", filepath.Join(d, "empty"), made)
	reportMade(dfd, "full", filepath.Join(d, "full"), made)
	reportMade(dfd, "missing", filepath.Join(d, "missing"), made)
	if len(got) != 1 || got[0] != "empty" {
		t.Fatalf("handed over %v, want only the empty directory", got)
	}
}

// In a directory a user controls the leaf is opened non-blocking (a fifo cannot hang root), and
// the descriptor handed back is blocking again, as the caller asked.
func TestRootOpenFileHandsBackABlockingDescriptor(t *testing.T) {
	asRoot(t)
	p := filepath.Join(userDir(t), "config")
	f, err := OpenFile(p, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rc, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	var ferr error
	if err := rc.Control(func(fd uintptr) { flags, ferr = unix.FcntlInt(fd, unix.F_GETFL, 0) }); err != nil || ferr != nil {
		t.Fatal(err, ferr)
	}
	if flags&unix.O_NONBLOCK != 0 {
		t.Fatal("the descriptor handed back is still non-blocking")
	}
}
