// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package secfile creates files and directories that only their owner can read.
//
// # Why this package exists
//
// Every credential this binary keeps on disk was written with os.WriteFile or
// os.OpenFile at 0o600, and on Linux and darwin that is the whole control: the
// kernel applies the mode at create time and os.Stat reads it back.
//
// On Windows the same line does nothing of the kind. Go's os package ignores
// the permission argument there except for the read-only bit, so a file created
// with 0o600 simply inherits the containing directory's DACL, and os.Stat
// reports 0666 however it was opened. Under a user profile the inherited ACL is
// tolerable (the user, SYSTEM, Administrators). Under %ProgramData%, where a
// machine-wide credential lives, the default ACL grants BUILTIN\Users read
// access: a machine-wide provisioned API key sat there readable by every
// interactive account on the box.
//
// So the property "only the owner can read this" needs a different mechanism on
// each platform, and the whole point of this package is that its CALLERS never
// have to know which. They ask for a private file; the platform half underneath
// picks mode bits or an explicit DACL.
//
// # What "private" means here
//
// The owner, LocalSystem and the local Administrators group, and nobody else.
// SYSTEM is on the list because a machine-wide service runs as it, and
// Administrators because an operator collecting a diagnostic bundle needs to
// read it. On unix those same three collapse to "the owner, plus root, which
// can read anything anyway", which is exactly what 0o600 already says.
//
// On Windows the DACL is set PROTECTED, which is the load-bearing detail: a
// protected DACL DROPS the ACEs the object would have inherited from its parent
// rather than merging them, and the inherited BUILTIN\Users read is precisely
// the exposure. Setting a tight-looking DACL without the protect flag would
// leave the inherited grant in place and still read as a fix.
//
// # Prove it, do not assume it
//
// Harden sets the protection; Verify READS IT BACK and judges what is actually
// on the object. They are separate on purpose. A check that re-applies the fix
// before measuring cannot fail when the fix is missing, so Verify never writes,
// which is what lets the test suite call the same function production does
// without the assertion becoming circular.
//
// # What this does NOT close
//
// On Windows the object has to exist before SetNamedSecurityInfo can name it,
// so between the create and the DACL there is an instant in which the file
// carries its inherited ACL. WriteFile and OpenFile shrink that window to an
// EMPTY file: the secret is written afterwards, through a handle on an object
// that is already private. What remains is a local process that is already
// racing this exact path and who opens the empty file in that instant, keeping
// a handle whose granted access survives the DACL change.
//
// Closing it completely means creating the file with a SECURITY_ATTRIBUTES
// carrying the DACL, which is a per-platform open path rather than the
// os.OpenFile every caller here uses. That is worth doing and is not what this
// package set out to do; the thing to do meanwhile is to say what the window is
// rather than to imply there is none.
//
// Four predicates of privilege, which differ on purpose. The package-private privileged is
// whether this package walks paths without following a link: root on unix, or on Linux a process
// holding a capability that overrides file permissions (CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH,
// CAP_FOWNER), the reach that makes a user's symlink dangerous; it is always false on Windows.
// ActingAsRoot is that same predicate, exported for a caller that keeps a plain os call for an
// ordinary user and must know when not to. Elevated is the cross-platform question "does this
// process write and read with more than its user's reach": privileged on unix, an elevated token
// or LocalSystem on Windows, and it is what selects the trusted paths (ReadFileTrusted,
// MkdirAllFor, the machine-file guard). sysexec.Privileged answers a different question, whether
// a tool must come from the trusted PATH, and is broader on Linux: root or ANY effective
// capability, because an exec hands capabilities on, so a process holding only CAP_NET_ADMIN is
// privileged to sysexec and not to this package; it is false on Windows, where sysexec does not
// apply. The two are meant to become one; until then a caller picks the one whose question it
// is asking.
package secfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// FileMode and DirMode are the unix modes this package writes. They are also
// the permission argument handed to the os calls on Windows, where they decide
// only the read-only attribute and the DACL does the real work.
const (
	FileMode os.FileMode = 0o600
	DirMode  os.FileMode = 0o700
)

// WriteFile writes data to path as a private file, creating or truncating it.
//
// It is the drop-in replacement for os.WriteFile(path, data, 0o600) at every
// site that stores a credential, and it goes through OpenFile rather than
// os.WriteFile for one reason: the hardening has to happen BEFORE the secret
// bytes land. Writing first and tightening afterwards leaves a real, if brief,
// window in which a live API key sits on disk under the directory's inherited
// ACL, which is the exact exposure this package exists to end. Truncating an
// existing file before hardening is safe in the same way: the old content is
// already gone when the DACL lands.
func WriteFile(path string, data []byte) error {
	if privileged() {
		return writeFileNoFollow(path, data)
	}
	f, err := OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	// Under sudo this may have landed in the INVOKING user's home owned by root,
	// which leaves them unable to read their own file. Hand it back. Narrow and
	// best-effort - see ReownForSudo.
	ReownForSudo(path)
	return cerr
}

// OpenFile opens path with flag as a private file and returns the open handle.
//
// The permission argument is not a parameter because there is only one answer
// for a file that holds a credential. Callers needing O_EXCL or O_APPEND pass
// them in flag, and O_CREATE is implied by neither, so pass it when the file
// may not exist yet.
//
// The file is hardened before the caller can write a byte into it, which is the
// narrowest window this can be given without a Windows-specific create path: on
// Windows the object has to exist before SetNamedSecurityInfo can name it, so
// there is an instant between the create and the DACL landing. Nothing secret
// is in the file during that instant, because the write has not happened yet.
func OpenFile(path string, flag int) (*os.File, error) {
	if privileged() {
		return openPrivateNoFollow(path, flag)
	}
	f, err := openFor(path, flag)
	if err != nil {
		return nil, err
	}
	if err := Harden(path); err != nil {
		f.Close()
		// An O_EXCL create is one this call definitely made, and leaving the
		// empty file behind would poison the retry: the next attempt fails with
		// "refusing to overwrite" and the caller can never get its output. Any
		// other flag combination may have opened a file that was already there,
		// which is not ours to delete.
		if flag&os.O_EXCL != 0 && flag&os.O_CREATE != 0 {
			_ = os.Remove(path)
		}
		return nil, err
	}
	return f, nil
}

// WriteMachineFile is WriteFile for a file a machine-wide service reads: on
// Windows its DACL names LocalSystem and Administrators only, not the account
// that wrote it (see HardenMachine), and on unix it is WriteFile exactly.
//
// An administrator binding a host from an elevated PowerShell writes the
// LocalSystem sensor's key and marker into the SYSTEM profile, where the sensor
// reads them. The hardening still lands before the bytes do, as in
// WriteFile.
func WriteMachineFile(path string, data []byte) error {
	if privileged() {
		// Unix only (privileged is never true on Windows), where HardenMachine is Harden.
		return writeFileNoFollow(path, data)
	}
	f, err := openFor(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	if err := HardenMachine(path); err != nil {
		f.Close()
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	ReownForSudo(path)
	return cerr
}

// MkdirAllMachine is MkdirAll for the directory of a file a machine-wide
// service reads, with the same "only when this call created it" rule.
func MkdirAllMachine(path string) error {
	if privileged() {
		return mkdirAllNoFollow(path)
	}
	_, statErr := os.Stat(path)
	if err := guardDir(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, DirMode); err != nil {
		return err
	}
	if statErr == nil {
		return nil
	}
	ReownForSudo(path)
	return HardenMachineDir(path)
}

// MkdirAll creates path and any missing parents, and makes the leaf private
// when, and only when, this call is what created it.
//
// The "only when we created it" rule is not timidity, it is the difference
// between a fix and an outage. A caller's watch dirs come from a config file,
// config is not trusted to name safe paths, and the existing code says as much:
// "MkdirAll on an existing / or /etc is a harmless no-op". It stops being
// harmless the moment the call also re-permissions what it found, and a
// whisper-cli that chmod 0700's /etc because someone put it in a dirs list is a
// far worse bug than the one this package fixes.
//
// Nothing is lost by it. The FILE is what holds the credential, and WriteFile
// and OpenFile harden the file itself unconditionally with a DACL that is
// PROTECTED, so a file is private whatever its directory grants. The directory
// is defense in depth: it keeps a newly created credential directory unlistable
// and, on Windows, gives what lands inside an owner-only starting point.
//
// Running as root, every component is walked without following a symlink a user could have
// planted, every directory the call creates (not only the leaf) is made private, and each one
// created inside the sudo user's home is handed back to them (see nofollow_unix.go).
//
// Only the leaf is hardened, never a parent. A credential directory under
// %ProgramData% or under ~/.config has parents whose policy is not ours.
func MkdirAll(path string) error {
	if privileged() {
		return mkdirAllNoFollow(path)
	}
	_, statErr := os.Stat(path)
	if err := guardDir(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, DirMode); err != nil {
		return err
	}
	if statErr == nil {
		// It was already there. Whoever owns it chose its permissions, and
		// this call is not the place to overrule them.
		return nil
	}
	// A directory this process CREATED under sudo inside the invoking user's home
	// goes back to them too, or the next non-root write into it fails.
	ReownForSudo(path)
	return HardenDir(path)
}

// MkdirAllFor is MkdirAll for the directory that will hold path, which is the
// shape almost every caller wants: make the parent private, then write the file
// into it.
func MkdirAllFor(path string) error { return MkdirAll(filepath.Dir(path)) }

// Secure hardens an EXISTING file and then proves the hardening held.
//
// Use it for a file some other code opened: an append-only file another
// component already holds a handle on, a service log written through its own
// path. An empty path is not a
// file and reports nil, because several callers use "" to mean stdout.
//
// It fails closed. When the hardening itself errors the read-back still gets
// the last word, because the file may already carry a DACL or a mode that
// satisfies the guarantee: an operator-locked directory, or a re-open of a file
// an earlier run already secured. Only when BOTH refuse is this an error.
func Secure(path string) error {
	if path == "" {
		return nil
	}
	if err := Harden(path); err != nil {
		if verr := Verify(path); verr != nil {
			return fmt.Errorf("could not restrict %s (%w) and it is not already private: %w", path, err, verr)
		}
		return nil
	}
	return Verify(path)
}

// SecureDir is Secure for a directory.
func SecureDir(path string) error {
	if path == "" {
		return nil
	}
	if err := HardenDir(path); err != nil {
		if verr := VerifyDir(path); verr != nil {
			return fmt.Errorf("could not restrict %s (%w) and it is not already private: %w", path, err, verr)
		}
		return nil
	}
	return VerifyDir(path)
}

// WriteFileAtomic is WriteFile for a record a reader must never see half-written: the bytes go
// to a private temp file beside path, are flushed to disk, and then replace path in one rename.
// A crash leaves either the old file or the new one, never a truncated mix, and a reader that
// parses a prefix of an address can never read a sibling address out of it.
//
// Running as root it never follows a symlink a user could have planted, at the leaf or in any
// parent, and creates and renames through a descriptor on the verified directory (see
// nofollow_unix.go).
//
// The temp file is hardened before a byte is written, exactly as OpenFile does, so the DACL or
// mode travels with the rename. replaceFile is per platform: on unix the rename is followed by
// a sync of the directory so the new name survives power loss; on Windows the move is written
// through.
func WriteFileAtomic(path string, data []byte) error {
	return WriteFileAtomicMode(path, data, FileMode)
}

// WriteFileAtomicMode is WriteFileAtomic for a file that is not a secret and keeps a wider mode
// (a .gitignore at 0644, a session record its readers share): the same temp-then-rename, the same
// refusal to follow a planted link as root, and mode set on the temp file's descriptor before the
// bytes land. Only FileMode gets the private DACL on Windows.
func WriteFileAtomicMode(path string, data []byte, mode os.FileMode) error {
	if privileged() {
		return writeFileAtomicNoFollow(path, data, mode)
	}
	dir := filepath.Dir(path)
	tmp, err := createTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	f := tmp
	if mode == FileMode {
		_ = tmp.Close()
		if f, err = OpenFile(name, os.O_WRONLY|os.O_TRUNC); err != nil {
			_ = os.Remove(name)
			return err
		}
	} else if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(name)
		return errors.Join(werr, serr, cerr)
	}
	if err := replaceFile(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	ReownForSudo(path)
	return nil
}

// ActingAsRoot reports whether this package is walking paths without following user links,
// that is, whether the process is root on unix or holds a capability that overrides file
// permissions on Linux. A caller that keeps a plain os call for an
// ordinary user (writing through the user's own link is harmless) asks this to know when not to.
func ActingAsRoot() bool { return privileged() }

// ReadFile is os.ReadFile that, running as root, never follows a symlink a user could have
// planted and refuses a second name for a file, so a root process cannot be made to read a
// root-only file back into something the user sees.
func ReadFile(path string) ([]byte, error) {
	if privileged() {
		return readFileNoFollow(path)
	}
	f, err := openFor(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// OpenRead opens path for reading, as ReadFile reads it, for a caller that wants
// the descriptor (to judge its owner or size before reading). Running as root it
// follows no link a user could have planted, does not block on a fifo and only
// opens a regular file; unlike OpenFile it never changes the file's mode. Elevated
// on Windows a link is refused by the final-path check.
func OpenRead(path string) (*os.File, error) {
	if privileged() {
		return openReadNoFollow(path)
	}
	return openFor(path, os.O_RDONLY)
}

// ReadFileTrusted is ReadFile for a file whose content a privileged process acts on: a
// credential it sends, a config it adopts. Running as root on unix it is ReadFile. Elevated or
// LocalSystem on Windows it is the closed-chain read of OpenReadTrusted: no symlink or junction
// anywhere on the path, every directory and the file owned by SYSTEM, Administrators,
// TrustedInstaller or the running account, none of them open to anyone else re-pointing an
// entry, and the file a regular one with one name. Any other process reads the plain way.
func ReadFileTrusted(path string) ([]byte, error) {
	f, err := OpenReadTrusted(path, "")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// Rename, Link and Remove are their os counterparts that, running as root, reach both ends
// without following a symlink a user could have planted on the way. None of them follows the
// final name, as the path forms do not either.
//
// Elevated on Windows, both directories must be ones nobody else can change (see
// machine_windows.go), so the names cannot be re-pointed under the call.
func Rename(oldpath, newpath string) error {
	if privileged() {
		return renameNoFollow(oldpath, newpath)
	}
	if err := guardNamed(oldpath); err != nil {
		return err
	}
	if err := guardNamed(newpath); err != nil {
		return err
	}
	return renameGuarded(oldpath, newpath)
}

// Link is os.Link with the root walk; see Rename.
func Link(oldname, newname string) error {
	if privileged() {
		return linkNoFollow(oldname, newname)
	}
	if err := guardNamed(oldname); err != nil {
		return err
	}
	if err := guardNamed(newname); err != nil {
		return err
	}
	return os.Link(oldname, newname)
}

// Remove is os.Remove with the root walk; see Rename.
func Remove(path string) error {
	if privileged() {
		return removeNoFollow(path)
	}
	if err := guardNamed(path); err != nil {
		return err
	}
	return removeGuarded(path)
}

// SyncDir makes a new entry in dir durable, best effort: a directory that cannot be opened for
// the sync only weakens a guarantee and never fails a write that already happened.
func SyncDir(dir string) {
	if privileged() {
		syncDirNoFollow(dir)
		return
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// KeepOwner hands a file root just rewrote back to the owner it had before, for a file that is
// not a secret (a project's .whisper/config): a root install must not take a user's own config
// away from them. before is an os.Lstat taken before the rewrite, and only a regular file with
// one name owned by someone other than root counts, so a link planted at the name before the stat
// cannot steer the chown; the chown itself walks without following links. A no-op when not root,
// and on Windows, where secfile's DACL already names the right principals.
func KeepOwner(path string, before os.FileInfo) { keepOwner(path, before) }

// ErrSymlinkRefused is returned, wrapped, when a root process meets a symlink it will not
// follow. errors.Is matches it.
var ErrSymlinkRefused = errors.New("refusing to follow a symlink while running as root")

// ErrHardlinkRefused is returned, wrapped, when a root or elevated process is asked to act on a regular
// file that has more than one name, because a second name can refer to a file outside the
// directory being written, just as a symlink can.
var ErrHardlinkRefused = errors.New("refusing to act on a file with more than one hard link while running as root or elevated")

// ErrForeignFileRefused is returned, wrapped, when a root or elevated process would write into an existing
// object, in a directory a user controls, that is not a regular file belonging to root or to the
// user the file would be handed to.
var ErrForeignFileRefused = errors.New("refusing to write into a file that is not root's or an administrator's while running as root or elevated")

// ErrUntrustedRead is returned, wrapped, when an elevated or LocalSystem process on Windows is
// asked to act on what it reads from a path that runs through a symlink or junction, or from a
// file or directory that another account owns or can re-point (see OpenReadTrusted).
var ErrUntrustedRead = errors.New("refusing to trust what is read through a link, or from a file or directory another account owns or can change, while elevated")

// ErrChangedUnderneath is returned by RemoveIfSame when the name no longer refers to the file
// the caller read: something replaced it in between, and that file is left alone.
var ErrChangedUnderneath = errors.New("the file was replaced after it was read, so it was left alone")

// ReadFileInfo is ReadFile that also returns what it read FROM: the identity of the open file,
// taken from the descriptor, for a later RemoveIfSame. Running as root it is the same no-follow
// read as ReadFile.
func ReadFileInfo(path string) ([]byte, os.FileInfo, error) {
	var (
		f   *os.File
		err error
	)
	if privileged() {
		f, err = openReadNoFollow(path)
	} else {
		f, err = openFor(path, os.O_RDONLY)
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	return b, fi, nil
}

// RemoveIfSame removes path only while it still names the file fi describes (from
// ReadFileInfo), so a caller that decided to remove a file because of what it read never removes
// a different one that took its name meanwhile. Running as root the check and the unlink are
// both relative to one descriptor on the verified directory, so only an exchange inside that
// directory in the instant between them can still slip through, and that needs write access to
// the directory, which is the access that could remove the file anyway. Like Remove it never
// follows the final name.
func RemoveIfSame(path string, fi os.FileInfo) error {
	if fi == nil {
		return errors.New("secfile: RemoveIfSame needs what was read")
	}
	if privileged() {
		return removeIfSameNoFollow(path, fi)
	}
	if err := guardNamed(path); err != nil {
		return err
	}
	cur, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if cur.Mode()&os.ModeSymlink != 0 {
		// An ordinary process read through its own link, so fi names the target; the name
		// still holds that file while the link resolves to it, and removing the name removes
		// the link, as os.Remove always did.
		if cur, err = os.Stat(path); err != nil {
			return err
		}
	}
	if !os.SameFile(cur, fi) {
		return &os.PathError{Op: "remove", Path: path, Err: ErrChangedUnderneath}
	}
	return os.Remove(path)
}
