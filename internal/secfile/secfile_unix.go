// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !windows

package secfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// secfile_unix.go is the mode-bit half of the seam. Here the guarantee IS the
// permission argument: the kernel applies it at create time, chmod makes it
// umask-independent, and os.Stat reads back what is actually on the inode. The
// Windows half of the same seam has to build a DACL to say the same sentence.

// ErrExposed is returned by Verify and VerifyDir when the object on disk is
// reachable by someone other than its owner. Callers match it with errors.Is to
// tell "this host cannot keep a credential private" apart from an ordinary
// filesystem failure.
var ErrExposed = errors.New("a principal other than the owner can read or alter it")

// Harden makes an existing FILE owner-only.
//
// A chmod, and the reason it is a separate call from the write is the same on
// both platforms: umask can only take bits away, but a file that already
// existed carries whatever mode it was left with, and an earlier version of
// this binary (or an operator's cp) may have left it 0644.
//
// The two guards are not ceremony. Chmod follows the path to whatever is at the
// end of it, so a Harden aimed at a directory would strip its execute bit and
// make it untraversable, and a Harden aimed at a fifo or a device node would
// re-permission something that is not ours. Both are refused or skipped here
// rather than discovered afterwards by Verify, which can only report damage
// already done.
//
// Running as root it does not chmod by path at all: it walks to the object
// without following a symlink a user could have planted and changes the mode on
// the descriptor it opened (see nofollow_unix.go).
func Harden(path string) error {
	if privileged() {
		return hardenNoFollow(path, false)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory: HardenDir is the one that takes those", path)
	}
	if !fi.Mode().IsRegular() {
		// A fifo, socket or device the operator chose deliberately. Verify
		// exempts these for the same reason, so the two agree.
		return nil
	}
	return os.Chmod(path, FileMode)
}

// HardenDir makes an existing DIRECTORY owner-only.
func HardenDir(path string) error {
	if privileged() {
		return hardenNoFollow(path, true)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory: Harden is the one that takes files", path)
	}
	return os.Chmod(path, DirMode)
}

// HardenMachine and HardenMachineDir are Harden and HardenDir here. On unix a
// machine-wide service runs as root, root can read anything, and owner-only
// already says "the service and the administrators". The names exist
// so a caller writing a service's file says what it means on every platform.
func HardenMachine(path string) error { return Harden(path) }

// HardenMachineDir is HardenDir on unix, for the reason HardenMachine gives.
func HardenMachineDir(path string) error { return HardenDir(path) }

// Verify reports whether the file at path is owner-only, reading the inode
// rather than trusting that a write happened. It never modifies anything.
//
// The property asserted is "no group or other bits", not "exactly 0600": 0400
// and 0600 are both owner-only and both fine, while 0640 and 0644 are the
// regression this catches.
func Verify(path string) error { return verify(path, false) }

// VerifyDir is Verify for a directory.
func VerifyDir(path string) error { return verify(path, true) }

func verify(path string, wantDir bool) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s: cannot be shown private: %w", path, err)
	}
	if fi.IsDir() != wantDir {
		if wantDir {
			return fmt.Errorf("%s is not a directory", path)
		}
		return fmt.Errorf("%s is a directory, not a file", path)
	}
	// A device, fifo or socket has no mode bits of ours to judge: an operator
	// who points an output file at /dev/stdout has made an explicit choice, and
	// chmod-ing a device node would be us editing something we do not own.
	if !wantDir && !fi.Mode().IsRegular() {
		return nil
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s is mode %04o: %w", path, perm, ErrExposed)
	}
	return nil
}

// replaceFile renames from over to, then syncs the directory so the rename itself is durable.
// A directory that cannot be opened for the sync (rare, and only ever a weaker guarantee) does
// not fail a rename that has already happened.
func replaceFile(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(to)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// openFor is the open every private-file writer in secfile.go takes when the root walk does not
// apply: a process that is not root, which may follow its own user's links.
func openFor(path string, flag int) (*os.File, error) { return os.OpenFile(path, flag, FileMode) }

// guardDir has nothing to do on unix: root is covered by the walk, and anyone else can only
// reach what their user could.
func guardDir(string) error { return nil }

// EnsureMachineDir creates dir, a directory a machine-wide service writes in, and every missing
// parent. On unix that is MkdirAllMachine, which running as root is the no-follow walk.
func EnsureMachineDir(dir string) error { return MkdirAllMachine(dir) }

// createTemp is os.CreateTemp for WriteFileAtomicMode's temp file.
func createTemp(dir, prefix string) (*os.File, error) { return os.CreateTemp(dir, prefix+"*") }

// guardNamed is a no-op here: running as root, Rename, Link and Remove take the
// no-follow walk instead, and any other process acts only with its own reach.
func guardNamed(string) error { return nil }

// renameGuarded and removeGuarded are the name operations Rename and Remove do after
// guardNamed; on unix they are the os forms (root takes the no-follow walk before this).
func renameGuarded(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }
func removeGuarded(path string) error             { return os.Remove(path) }

// Elevated reports whether this process writes with more than its user's own
// reach. On unix that is running as root, ActingAsRoot.
func Elevated() bool { return privileged() }

// OpenReadTrusted is OpenRead here. Running as root that is the no-follow read (no link at the
// file or above it, no fifo, one name); who may own what root reads is the caller's rule, read
// from the descriptor's uid, because a unix owner is a number the caller can compare itself.
// ownerDir is Windows' only (see machine_windows.go) and is ignored.
func OpenReadTrusted(path, _ string) (*os.File, error) { return OpenRead(path) }

// RemoveTreeNoReparse is os.RemoveAll here. On unix it already walks relative to each open
// directory and unlinks a symlink instead of following it, so it never leaves the tree; the
// elevated Windows walk in machine_windows.go is what brings Windows to the same place.
func RemoveTreeNoReparse(path string) error { return os.RemoveAll(path) }

// ReadMachineFile is os.ReadFile here: the machine configuration lives under /etc/whisper,
// which only root can write. The elevated Windows read in machine_windows.go judges
// %ProgramData%, which ordinary accounts could once write to.
func ReadMachineFile(path string) ([]byte, error) { return os.ReadFile(path) }
