// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package enforce

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// withoutKernelLockTable makes liveHolder take its fallback path (the holder file's pid), as on darwin.
func withoutKernelLockTable(t *testing.T) {
	t.Helper()
	old := procLocks
	procLocks = "/nonexistent/proc-locks"
	t.Cleanup(func() { procLocks = old })
}

// onOverlayFS makes the lock files stat as they do on overlayfs whose layers sit on different file
// systems, the Fly Machine rootfs and many container roots: a regular file reports its upper layer's
// device, while the kernel's lock table and the file's directory report the overlay's.
func onOverlayFS(t *testing.T) {
	t.Helper()
	old := fstatLockFile
	fstatLockFile = func(dfd int, name string, st *unix.Stat_t) error {
		if err := old(dfd, name, st); err != nil {
			return err
		}
		// One bit of the major flipped: another device, whatever width Dev has on this arch.
		st.Dev ^= 1 << 8
		return nil
	}
	oldfs := fstatfsLockDir
	fstatfsLockDir = func(dfd int, st *unix.Statfs_t) error {
		if err := oldfs(dfd, st); err != nil {
			return err
		}
		st.Type = unix.OVERLAYFS_SUPER_MAGIC
		return nil
	}
	t.Cleanup(func() { fstatLockFile, fstatfsLockDir = old, oldfs })
}

// splitDeviceNotOverlay makes the lock file stat under another device, as onOverlayFS does, on a
// directory that is NOT on overlayfs: the case the overlayfs-only match leaves out.
func splitDeviceNotOverlay(t *testing.T) {
	t.Helper()
	onOverlayFS(t)
	fstatfsLockDir = func(dfd int, st *unix.Statfs_t) error {
		if err := unix.Fstatfs(dfd, st); err != nil {
			return err
		}
		if uint32(st.Type) == unix.OVERLAYFS_SUPER_MAGIC {
			st.Type = unix.TMPFS_MAGIC
		}
		return nil
	}
}

// The same inode under a device that is not the file's is a holder only on overlayfs. On any other
// file system a second device is not accepted, so a held lock is not confirmed through it.
func TestSameInodeOtherDeviceIsNoHolderOffOverlayFS(t *testing.T) {
	useTempLockDir(t)
	splitDeviceNotOverlay(t)
	dfd, err := openLockDir(true)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	ex, err := LockExclusive(lockAgent)
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Release()
	devs, _, ok := lockTableKey(dfd, lockName(lockAgent))
	if !ok || len(devs) != 1 {
		t.Fatalf("off overlayfs: devs=%v ok=%v, want the file's device alone", devs, ok)
	}
	if held, known := exclusiveFlockHeld(dfd, lockName(lockAgent)); !known || held {
		t.Fatalf("off overlayfs, the directory's device matched: held=%v known=%v, want held false", held, known)
	}
}

// On overlayfs the lock table lists a held lock under the directory's device, never the one stat gives
// the file. A held exclusive lock is still confirmed there, and a connect's shared hold still named.
func TestTheLockTableIsReadOnOverlayFS(t *testing.T) {
	if _, err := os.Stat("/proc/locks"); err != nil {
		t.Fatalf("linux without a kernel lock table: %v", err)
	}
	useTempLockDir(t)
	onOverlayFS(t)
	dfd, err := openLockDir(true)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)

	ex, err := LockExclusive(lockAgent)
	if err != nil {
		t.Fatal(err)
	}
	if held, known := exclusiveFlockHeld(dfd, lockName(lockAgent)); !known || !held {
		t.Fatalf("an exclusive flock on overlayfs: held=%v known=%v, want both true", held, known)
	}
	old := signalZero
	signalZero = func(int) error { return unix.ESRCH }
	pid := liveHolder(lockAgent)
	signalZero = old
	if pid != os.Getpid() {
		t.Fatalf("on overlayfs the lock table names the holder the signal cannot see: got %d", pid)
	}
	ex.Release()
	if held, known := exclusiveFlockHeld(dfd, lockName(lockAgent)); !known || held {
		t.Fatalf("released on overlayfs: held=%v known=%v, want held false", held, known)
	}

	conn, err := LockShared(lockAgent)
	if err != nil || conn == nil {
		t.Fatalf("LockShared: %v", err)
	}
	defer conn.Release()
	if got := sharedFlockHolders(dfd, lockName(lockAgent)); len(got) != 1 || got[0] != os.Getpid() {
		t.Fatalf("a shared hold on overlayfs names its holder: got %v, want [%d]", got, os.Getpid())
	}
	if held, _ := exclusiveFlockHeld(dfd, lockName(lockAgent)); held {
		t.Fatal("a shared hold read as an exclusive one")
	}
}

// The table's lines are matched on the inode as well as the device: another file on the same file
// system, locked exclusively, never confirms this agent's holder.
func TestAnotherFilesLockIsNotThisAgentsHolder(t *testing.T) {
	dir := useTempLockDir(t)
	onOverlayFS(t)
	dfd, err := openLockDir(true)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	l, err := LockExclusive(lockAgent)
	if err != nil {
		t.Fatal(err)
	}
	l.Release()
	other, err := os.OpenFile(filepath.Join(dir, "other.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if held, known := exclusiveFlockHeld(dfd, lockName(lockAgent)); !known || held {
		t.Fatalf("another file's exclusive lock: held=%v known=%v, want held false", held, known)
	}
}
