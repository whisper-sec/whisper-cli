// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package enforce

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// procLocks is the kernel's table of held file locks. A var so a test can point it elsewhere.
var procLocks = "/proc/locks"

// fstatLockFile stats the lock file name in the directory dfd. A var so a test can answer as overlayfs
// does, with a device for the file that the lock table never prints.
var fstatLockFile = func(dfd int, name string, st *unix.Stat_t) error {
	return unix.Fstatat(dfd, name, st, unix.AT_SYMLINK_NOFOLLOW)
}

// fstatfsLockDir reports the file system of the lock directory dfd. A var so a test can answer as
// overlayfs does.
var fstatfsLockDir = func(dfd int, st *unix.Statfs_t) error { return unix.Fstatfs(dfd, st) }

// onOverlay reports whether the directory dfd is on overlayfs. A failed statfs answers no.
func onOverlay(dfd int) bool {
	var st unix.Statfs_t
	return fstatfsLockDir(dfd, &st) == nil && uint32(st.Type) == unix.OVERLAYFS_SUPER_MAGIC
}

// devID is a device as the lock table prints it, major and minor.
type devID struct{ major, minor uint64 }

func devOf(dev uint64) devID { return devID{uint64(unix.Major(dev)), uint64(unix.Minor(dev))} }

// lockTableKey is what the kernel's lock table can print for the lock file name in dfd: its inode, and
// the devices it may be listed under. The table prints the device of the file system the lock was taken
// on. That is the file's own st_dev almost everywhere, but on overlayfs whose layers sit on different
// file systems (without xino) stat reports a regular file under its upper layer's device while the
// table prints the overlay's, the same device stat reports for the directory. So the directory's device
// is accepted too, with the file's inode, which the table prints unchanged, but only when the directory
// is on overlayfs: anywhere else a second device is not the case this fixes, and a holder is
// accepted on the narrowest evidence. ok is false when either cannot be stat'ed.
func lockTableKey(dfd int, name string) (devs []devID, ino uint64, ok bool) {
	var st, dst unix.Stat_t
	if fstatLockFile(dfd, name, &st) != nil || unix.Fstat(dfd, &dst) != nil {
		return nil, 0, false
	}
	devs = []devID{devOf(uint64(st.Dev))}
	if d := devOf(uint64(dst.Dev)); d != devs[0] && onOverlay(dfd) {
		devs = append(devs, d)
	}
	return devs, uint64(st.Ino), true
}

// scanLockTable calls match with the pid and access ("READ" or "WRITE") of every flock the kernel's lock
// table lists as HELD on the lock file name in dfd. A "->" line is a waiter, not a holder, and is
// skipped. ok is false when the file cannot be stat'ed or the table cannot be read in full.
func scanLockTable(dfd int, name string, match func(pid int, access string)) (ok bool) {
	devs, ino, ok := lockTableKey(dfd, name)
	if !ok {
		return false
	}
	f, err := os.Open(procLocks)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// "1: FLOCK  ADVISORY  WRITE 4242 fd:01:131074 0 EOF"
		fs := strings.Fields(sc.Text())
		if len(fs) < 6 || fs[1] != "FLOCK" {
			continue
		}
		id := strings.Split(fs[5], ":")
		if len(id) != 3 {
			continue
		}
		maj, e1 := strconv.ParseUint(id[0], 16, 64)
		mn, e2 := strconv.ParseUint(id[1], 16, 64)
		i, e3 := strconv.ParseUint(id[2], 10, 64)
		pid, e4 := strconv.Atoi(fs[4])
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || i != ino {
			continue
		}
		for _, d := range devs {
			if d == (devID{maj, mn}) {
				match(pid, fs[3])
				break
			}
		}
	}
	return sc.Err() == nil
}

// exclusiveFlockHeld reports whether an exclusive flock is held on the lock file name in the directory
// dfd, from the kernel's lock table. known is false when the table cannot be read or the file cannot be
// stat'ed, and the caller then falls back to the holder file's pid. The table is readable by every
// account (it is not under /proc/<pid>), so root and any other user get the same answer.
func exclusiveFlockHeld(dfd int, name string) (held, known bool) {
	known = scanLockTable(dfd, name, func(_ int, access string) {
		if access == "WRITE" {
			held = true
		}
	})
	return held && known, known
}

// sharedFlockHolders names the processes holding a shared flock on the lock file name in the directory
// dfd, from the kernel's lock table, so a refusal can say who holds an agent when no enforced run does.
// It is empty when the table cannot be read.
func sharedFlockHolders(dfd int, name string) []int {
	var out []int
	if !scanLockTable(dfd, name, func(pid int, access string) {
		if access == "READ" {
			out = append(out, pid)
		}
	}) {
		return nil
	}
	return out
}
