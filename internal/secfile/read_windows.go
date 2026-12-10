// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package secfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// read_windows.go is the read half of machine_windows.go: how an elevated or LocalSystem
// process reads a file whose content it acts on (a key it sends, a config it adopts, detection
// rules it loads, a cache that decides what is scanned).
//
// The unix side of the same question is root reading inside a directory a user controls, and
// it is answered by the no-follow walk plus an owner rule at the caller. On Windows the elevated
// half of an account shares its profile with the unelevated half, and %ProgramData% and the
// volume root let every user create a directory there first, so a plain open may pass through a
// junction to a file only administrators can read, or open a file somebody else wrote.
// OpenReadTrusted refuses both:
//
//   - every directory from the volume root down to the file is opened without following a
//     reparse point and held (without FILE_SHARE_DELETE) until the file is open; each must be a
//     real directory, resolve to the path asked for, be owned by SYSTEM, Administrators,
//     TrustedInstaller, the owner of the project being read for, or the running account inside
//     its own profile (never in %ProgramData%), and let
//     nobody else delete, rename or re-permission what it holds (ReplaceMask). Creating a new
//     entry is not counted, because the volume root and %ProgramData% let every user do that;
//     what somebody else creates is caught by its owner below;
//   - the file is opened with FILE_FLAG_OPEN_REPARSE_POINT, must resolve to the path asked for,
//     be a regular disk file with one name, be owned by one of the same principals, and let
//     nobody else write, delete or re-permission it.
//
// Nothing is moved or re-permissioned: a read only judges, and a refusal names the path and the
// reason, so an operator can fix it, or run the same command without elevation, where links are
// followed as usual.

// readRefusal words an ErrUntrustedRead for path.
func readRefusal(path, why string) error {
	return &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("%w: %s", ErrUntrustedRead, why)}
}

// OpenReadTrusted opens path for reading. Elevated or LocalSystem it is the closed-chain read
// described above; ownerDir, when not empty, names the project directory the file belongs to,
// whose owner is trusted as well (a project's own rules belong to the project's owner, as on
// unix). Any other process opens the plain way and follows its own user's links.
func OpenReadTrusted(path, ownerDir string) (*os.File, error) {
	if !elevatedFn() {
		return os.Open(path)
	}
	return openReadTrusted(path, dirOwnerSID(ownerDir))
}

func openReadTrusted(path string, also *windows.SID) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	held, err := judgeReadChain(filepath.Dir(abs), also)
	defer func() {
		for _, h := range held {
			windows.CloseHandle(h)
		}
	}()
	if err != nil {
		// A file that is not there is reported as absent whatever the directories above it are
		// like, so a caller that treats "no config" or "no key" as a normal state keeps doing so
		// under an untrusted ancestor. The probe reads no content, and anything that is there is
		// still refused.
		if _, serr := os.Lstat(abs); errors.Is(serr, os.ErrNotExist) {
			return nil, serr
		}
		return nil, err
	}
	f, err := openNoReparseIn(abs, os.O_RDONLY, false)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) && errors.Is(err, ErrRedirectRefused) {
			return nil, &os.PathError{Op: pe.Op, Path: pe.Path, Err: fmt.Errorf("%w: %w", ErrUntrustedRead, pe.Err)}
		}
		return nil, err
	}
	if err := readLeafTrusted(windows.Handle(f.Fd()), abs, also); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// judgeReadChain judges and holds every directory from the volume root down to dir. The
// handles are returned even with an error, for the caller to close.
func judgeReadChain(dir string, also *windows.SID) ([]windows.Handle, error) {
	vol := filepath.VolumeName(dir)
	if vol == "" {
		return nil, readRefusal(dir, "it is not on a volume")
	}
	var comps []string
	if rest := strings.Trim(dir[len(vol):], `\`); rest != "" {
		comps = strings.Split(rest, `\`)
	}
	var held []windows.Handle
	cur := vol + `\`
	want := ""
	for i := -1; i < len(comps); i++ {
		if i >= 0 {
			cur = filepath.Join(cur, comps[i])
			want = filepath.Join(want, comps[i])
		}
		h, err := openDirHandle(cur, 0)
		if err != nil {
			return held, err
		}
		held = append(held, h)
		if err := judgeDirHandle(h, cur, also, ReplaceMask); err != nil {
			return held, err
		}
		got, err := finalPath(h)
		if err != nil {
			return held, &os.PathError{Op: "open", Path: cur, Err: err}
		}
		// As in guardChainOnce: the entry is held and not a link, so it is the child of the
		// directory judged one step up unless Windows places it elsewhere; only the spelling of
		// its own name (an 8.3 short name) may differ.
		if i >= 0 && !sameFinalPath(filepath.Dir(got), filepath.Dir(want)) {
			return held, readRefusal(cur, "it resolves to "+got+"; use the real path, or run whisper without elevation")
		}
		want = got
		cur = want
	}
	return held, nil
}

// judgeDirHandle refuses a directory that is a link, is not a directory, is owned by an
// untrusted account, or lets one hold a right in mask.
func judgeDirHandle(h windows.Handle, path string, also *windows.SID, mask uint32) error {
	ti, err := handleTag(h)
	if err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if isLink(ti) {
		return readRefusal(path, "it is a symlink or junction; use the real path, or run whisper without elevation")
	}
	if ti.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return &os.PathError{Op: "open", Path: path, Err: windows.ERROR_DIRECTORY}
	}
	return judgeOwnerAndDACL(h, path, also, mask, "directory")
}

// judgeOwnerAndDACL refuses an object whose owner is not trusted, or whose DACL grants anyone
// untrusted a right in mask.
func judgeOwnerAndDACL(h windows.Handle, path string, also *windows.SID, mask uint32, what string) error {
	// The strict owner rule (trustedOwner), plus the owner of the project being read for, plus
	// the running account inside its own profile only (accountTrustedAt).
	return judgeOwnerAndDACLWith(h, path, []*windows.SID{also, accountTrustedAt(path)}, mask, what)
}

// judgeOwnerAndDACLWith is judgeOwnerAndDACL with the extra trusted principals named (nil
// entries skipped); with none it is the strict rule alone.
func judgeOwnerAndDACLWith(h windows.Handle, path string, extra []*windows.SID, mask uint32, what string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &os.PathError{Op: "getsecurity", Path: path, Err: err}
	}
	owner, _, err := sd.Owner()
	if err != nil || !(trustedOwner(owner) || sidIn(owner, extra)) {
		return readRefusal(path, fmt.Sprintf("the %s is owned by %s, not by SYSTEM, Administrators or TrustedInstaller "+
			"(or this account, in its own profile); take ownership of it, or run whisper without elevation", what, sidLabel(owner)))
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return readRefusal(path, "its DACL could not be read")
	}
	if who, bad := othersHoldingBut(dacl, mask, extra...); bad {
		return readRefusal(path, fmt.Sprintf("%s can change the %s; "+
			"remove that access, or run whisper without elevation", who, what))
	}
	return nil
}

// JudgeServiceExecutable reports why a LocalSystem service must not run the file at path, or
// nil when it may. It is the strict rule with no exception for any account's
// profile: every directory from the volume root down is a real directory (no symlink or
// junction, resolving to the path asked for) owned by SYSTEM, Administrators or
// TrustedInstaller; no ancestor lets anyone else delete, rename or re-permission what it
// holds; the directory the file sits in lets nobody else add an entry either (a DLL planted
// beside the executable is loaded by it); and the file is a regular file, not a link, owned by
// the same principals and writable by nobody else. %SystemRoot%\Temp fails it, because Users
// may add files there, and so does any user profile.
//
// A second hard link is not a reason to refuse here, unlike for a read or a write. Every name
// of a file shares one security descriptor, so another name gives nobody a way to change what
// runs that the owner and DACL checks below would not already have refused, and the directory
// holding this name is closed, so nobody else can have added it. Windows itself keeps every
// System32 binary as a second name of its copy in the WinSxS component store, so the rule
// would refuse cmd.exe.
func JudgeServiceExecutable(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	vol := filepath.VolumeName(dir)
	if vol == "" {
		return readRefusal(dir, "it is not on a volume")
	}
	var comps []string
	if rest := strings.Trim(dir[len(vol):], `\`); rest != "" {
		comps = strings.Split(rest, `\`)
	}
	var held []windows.Handle
	defer func() {
		for _, h := range held {
			windows.CloseHandle(h)
		}
	}()
	cur := vol + `\`
	want := ""
	for i := -1; i < len(comps); i++ {
		if i >= 0 {
			cur = filepath.Join(cur, comps[i])
			want = filepath.Join(want, comps[i])
		}
		h, err := openDirHandle(cur, 0)
		if err != nil {
			return err
		}
		held = append(held, h)
		ti, err := handleTag(h)
		if err != nil {
			return &os.PathError{Op: "stat", Path: cur, Err: err}
		}
		if isLink(ti) {
			return readRefusal(cur, "it is a symlink or junction")
		}
		mask := ReplaceMask
		if i == len(comps)-1 {
			mask = ChangeMask
		}
		if err := judgeOwnerAndDACLWith(h, cur, nil, mask, "directory"); err != nil {
			return err
		}
		got, err := finalPath(h)
		if err != nil {
			return &os.PathError{Op: "open", Path: cur, Err: err}
		}
		if i >= 0 && !sameFinalPath(filepath.Dir(got), filepath.Dir(want)) {
			return readRefusal(cur, "it resolves to "+got)
		}
		want = got
		cur = want
	}
	f, err := openNoReparseIn(abs, os.O_RDONLY, false)
	if err != nil {
		return err
	}
	defer f.Close()
	h := windows.Handle(f.Fd())
	if t, err := windows.GetFileType(h); err != nil || t != windows.FILE_TYPE_DISK {
		return readRefusal(abs, "it is not a regular file")
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return &os.PathError{Op: "stat", Path: abs, Err: err}
	}
	if bhfi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return readRefusal(abs, "it is not a regular file")
	}
	return judgeOwnerAndDACLWith(h, abs, nil, ChangeMask, "file")
}

// readLeafTrusted judges the file an elevated reader has just opened.
func readLeafTrusted(h windows.Handle, path string, also *windows.SID) error {
	if t, err := windows.GetFileType(h); err != nil || t != windows.FILE_TYPE_DISK {
		return readRefusal(path, "it is not a regular file")
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if bhfi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return readRefusal(path, "it is not a regular file")
	}
	if bhfi.NumberOfLinks > 1 {
		return &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("%w: %w", ErrUntrustedRead, ErrHardlinkRefused)}
	}
	err := judgeOwnerAndDACL(h, path, also, ChangeMask, "file")
	if err != nil && reownInLockedOurDir(path) {
		// The default-owner case in a locked directory of whisper's own: the file is
		// now Administrators', so judge it again through the same handle.
		err = judgeOwnerAndDACL(h, path, also, ChangeMask, "file")
	}
	return err
}

// dirOwnerSID is the owner of dir, read without following a reparse point, or nil when dir is
// empty, a link, unreadable, or owned by a principal that stands for many accounts (Everyone,
// Users and their kin), which would make "the project's owner" mean anybody.
func dirOwnerSID(dir string) *windows.SID {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	h, err := openDirHandle(dir, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	if ti, err := handleTag(h); err != nil || isLink(ti) {
		return nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || broadSID(owner) {
		return nil
	}
	c, err := owner.Copy()
	if err != nil {
		return nil
	}
	return c
}

// broadSID reports whether sid names a set of accounts rather than one owner.
func broadSID(sid *windows.SID) bool {
	for _, k := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid, windows.WinBuiltinUsersSid, windows.WinAuthenticatedUserSid,
		windows.WinInteractiveSid, windows.WinBuiltinGuestsSid, windows.WinAnonymousSid,
		windows.WinNetworkSid, windows.WinLocalSid, windows.WinCreatorOwnerSid, windows.WinBatchSid,
		windows.WinServiceSid, windows.WinRemoteLogonIdSid, windows.WinThisOrganizationSid,
	} {
		if sid.IsWellKnown(k) {
			return true
		}
	}
	return false
}

// DirClosedToOthers reports whether an elevated process may trust what it finds in dir: a real
// directory (no symlink or junction, and reached by its own name), owned by SYSTEM,
// Administrators, TrustedInstaller (or the running account, in its own profile), whose DACL lets nobody else add,
// remove or re-permission an entry. It is the Windows form of the unix test "owned by root or
// the sudo user and writable by neither group nor other". The volume root fails it, because
// every authenticated user may create a directory there, and so does %ProgramData%.
func DirClosedToOthers(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	h, err := openDirHandle(abs, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if judgeDirHandle(h, abs, nil, ChangeMask) != nil {
		return false
	}
	got, err := finalPath(h)
	return err == nil && sameFinalPath(got, longPath(abs))
}
