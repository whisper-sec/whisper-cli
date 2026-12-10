// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package secfile

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// machine_windows.go is how this package writes when the process is elevated or
// is LocalSystem, the Windows counterpart of the unix root walk.
//
// # Why elevation is different
//
// An ordinary process following a link can only do what its user could do by
// hand. An elevated one, or the LocalSystem service, is not bounded that way, and
// the place it writes most is %ProgramData%, whose default DACL lets every
// member of BUILTIN\Users create a subdirectory and own it. So a directory the
// service has not created yet can be created first by somebody else, and an
// entry the service will open can be a symlink or a junction pointing anywhere.
//
// # What this does
//
// Everything is judged on an open handle rather than on a path that could be
// changed between a check and a use:
//
//   - before a write, and before a rename, removal, DACL change or replace by
//     name, every directory from the volume root down to the one being written in
//     is opened with FILE_FLAG_OPEN_REPARSE_POINT, without FILE_SHARE_DELETE, and
//     must be a real directory (no symlink or junction), resolve to the path that
//     was asked for, be owned by SYSTEM, Administrators, TrustedInstaller or the
//     elevated account itself, and let nobody else delete, rename or re-permission
//     what it holds. The directory written in must also be closed to new entries.
//     Once that holds nobody else can re-point any name on the path, so the later
//     by-name calls land where the check said.
//   - inside whisper's own %ProgramData%\Whisper and %ProgramData%\WhisperSensor
//     the walk repairs instead of refusing: a missing directory is created with a
//     protected DACL (SYSTEM and Administrators full control, Users read) already in
//     place, a loose one is given that DACL, and one another account made first is
//     renamed aside and made again. Anywhere else nothing is moved or
//     re-permissioned: the write is refused with the directory named.
//   - the file itself is opened with FILE_FLAG_OPEN_REPARSE_POINT, so a link at the
//     leaf is refused rather than followed; its final path must be the path asked
//     for; for a write it must have one name and a trusted owner. O_TRUNC is
//     applied on the handle after those checks. A read only needs the final path
//     to match.
//
// Refusing a link also refuses a legitimate one (a profile moved with a junction,
// a project reached through a symlink); the message names the real path, and the
// same command without elevation follows links as usual.
//
// A process that is not elevated keeps the plain os calls, exactly as on unix: it
// can only reach what its user could reach anyway.

// ErrRedirectRefused is returned, wrapped, when an elevated process meets a
// symlink or junction on a path it would write through, or a directory under
// %ProgramData% that someone other than an administrator owns or can change.
var ErrRedirectRefused = errors.New("refusing to write through a link or a directory an unprivileged account controls while elevated")

// Pin the neutral core's change mask to the SDK constants, as secfile_windows.go
// pins ExposureMask.
var _ = [1]struct{}{}[ChangeMask^uint32(windows.GENERIC_WRITE|windows.GENERIC_ALL|
	windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|fileDeleteChild|
	windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER)]

// fileDeleteChild and the two GetFinalPathNameByHandle flags are winnt.h and
// fileapi.h values x/sys/windows does not name. (FILE_ADD_FILE and
// FILE_ADD_SUBDIRECTORY are FILE_WRITE_DATA and FILE_APPEND_DATA on a directory.)
const (
	fileDeleteChild    = 0x00000040
	fileNameNormalized = 0x0
	volumeNameDOS      = 0x0
)

// elevatedFn reports whether this process writes with more than its user's own
// reach: an elevated token, or LocalSystem. A variable so a test can take either
// side; production never assigns it.
var elevatedFn = func() bool {
	t := windows.GetCurrentProcessToken()
	if t.IsElevated() {
		return true
	}
	u := CurrentUserSID()
	return u != nil && u.IsWellKnown(windows.WinLocalSystemSid)
}

// programDataFn is %ProgramData%, the tree the directory guard covers. A variable
// so a test can stand a scratch directory in for it.
var programDataFn = func() string {
	if pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil && pd != "" {
		return pd
	}
	return `C:\ProgramData`
}

// machineSDDL is the security a guarded directory gets: owned by Administrators,
// SYSTEM and Administrators full control, BUILTIN\Users read and execute, all
// inheritable, PROTECTED so nothing from %ProgramData% merges in. Users keep read
// because a panel reads the published rollup there; anything secret below gets its
// own owner-only DACL.
//
// The owner is named rather than left to the creating token's default, because on a
// UAC client an elevated administrator's default owner is their own user SID, which
// the strict owner rule does not trust. The OWNER RIGHTS entry gives the
// owner READ_CONTROL and nothing else, so a stale owner (one an older build left) holds
// no implicit WRITE_DAC over the directory.
const machineSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;RC;;;OW)"

// adminOwnerSDDL is the security descriptor for something an elevated writer creates
// outside %ProgramData% (a file, or a directory under %ProgramFiles%): only the owner
// is named, so the DACL is inherited from the parent as usual.
const adminOwnerSDDL = "O:BA"

// trustedInstallerSID is NT SERVICE\TrustedInstaller, which owns much of a stock
// Windows install.
const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// redirectRefusal words an ErrRedirectRefused for path.
func redirectRefusal(path, why string) error {
	return &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("%w: %s", ErrRedirectRefused, why)}
}

// tagInfo is FILE_ATTRIBUTE_TAG_INFO.
type tagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

func handleTag(h windows.Handle) (tagInfo, error) {
	var ti tagInfo
	err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&ti)), uint32(unsafe.Sizeof(ti)))
	return ti, err
}

// isLink reports whether an open handle is a symlink, a junction or another name
// surrogate. A cloud placeholder or a deduplicated file is a reparse point too,
// and is an ordinary file for this question.
func isLink(ti tagInfo) bool {
	return ti.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isNameSurrogate(ti.ReparseTag)
}

// finalPath is the path Windows resolves an open handle to.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

// longPath expands 8.3 short names (C:\PROGRA~3) in an existing path, so it can
// be compared with a final path, which always carries the long names. A path it
// cannot expand is returned as it is, and the comparison then refuses it.
func longPath(p string) string {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			return p
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n])
		}
		buf = make([]uint16, n+1)
	}
}

// openDirHandle opens an existing directory for inspection without following a
// link at it, and without FILE_SHARE_DELETE, so nobody can rename or remove it
// while the handle is held.
func openDirHandle(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(p, access|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return h, nil
}

// trustedOwner reports whether sid may own anything an elevated process acts on:
// SYSTEM, Administrators or TrustedInstaller, and nobody else. It is the one rule the
// PowerShell installers state too (Test-WhisperTrustedSid), and it is strict on purpose:
// the elevated account's own user SID is NOT in it, because the unelevated
// half of the same account holds that SID as well, and anything it owns it can
// re-permission. The account is trusted only inside its own profile (accountTrustedAt).
func trustedOwner(sid *windows.SID) bool {
	if sid == nil {
		return false
	}
	if sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	return sid.String() == trustedInstallerSID
}

// profileDirFn is the running account's profile directory, from the known folder rather
// than the environment. A variable so a test can move it.
var profileDirFn = func() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Profile, 0); err == nil && p != "" {
		return p
	}
	return ""
}

// accountTrustedAt is the one place the running account's own SID is trusted as an owner:
// inside the account's own profile, which it owns and which only it and administrators can
// change anyway, and never in %ProgramData% (the stand-in included), where the strict rule
// holds. It returns that SID for a path at or below the profile, or nil.
func accountTrustedAt(abs string) *windows.SID {
	prof := profileDirFn()
	if prof == "" {
		return nil
	}
	p := strings.ToLower(longPathOr(longName(filepath.Clean(abs))))
	root := strings.ToLower(longName(filepath.Clean(prof)))
	if p != root && !strings.HasPrefix(p, strings.TrimRight(root, `\`)+`\`) {
		return nil
	}
	pd := filepath.Clean(longPath(programDataFn()))
	if strictlyUnder(pd, p) || inMachineRoot(pd, p) {
		return nil
	}
	return CurrentUserSID()
}

// longName is longPath for a path that may not exist yet (a file about to be created): when
// the path itself cannot be expanded, its directory is, so a path and the profile compare by
// the same spelling (C:\Users\RUNNER~1 against C:\Users\runneradmin). Where neither can be
// expanded the path is returned as given, and the comparison then fails closed.
func longName(p string) string {
	if l := longPath(p); l != p {
		return l
	}
	if d := filepath.Dir(p); d != p {
		return filepath.Join(longPath(d), filepath.Base(p))
	}
	return p
}

// ownerTrustedAt is trustedOwner plus the account in its own profile.
func ownerTrustedAt(sid *windows.SID, abs string) bool {
	if trustedOwner(sid) {
		return true
	}
	acct := accountTrustedAt(abs)
	return sid != nil && acct != nil && sid.Equals(acct)
}

// setAdminOwner makes Administrators the owner of the object h is open on (it must be
// open with WRITE_OWNER). An elevated token holds Administrators with the owner attribute,
// and LocalSystem holds the restore privilege, so either may name it.
func setAdminOwner(h windows.Handle) error {
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, ba, nil, nil, nil)
}

// adminOwnerSA is the SECURITY_ATTRIBUTES for an object an elevated writer creates outside
// its own profile: owned by Administrators, DACL inherited. nil for one inside the profile,
// or when the descriptor cannot be built (the strict owner check then refuses what was made,
// which fails closed).
func adminOwnerSA(abs string) *windows.SecurityAttributes {
	if accountTrustedAt(abs) != nil {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(adminOwnerSDDL)
	if err != nil {
		return nil
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
}

// machineRoots are whisper's own directories under %ProgramData%. Inside them the
// guard may set a squatted directory aside and re-permission a loose one;
// anywhere else it only judges.
var machineRoots = []string{"Whisper", "WhisperSensor"}

// inMachineRoot reports whether abs is one of machineRoots under pd, or below one.
func inMachineRoot(pd, abs string) bool {
	for _, r := range machineRoots {
		root := filepath.Join(pd, r)
		if strings.EqualFold(abs, root) || strings.HasPrefix(strings.ToLower(abs), strings.ToLower(root)+`\`) {
			return true
		}
	}
	return false
}

// strictlyUnder reports whether abs is below pd (not pd itself).
func strictlyUnder(pd, abs string) bool {
	return strings.HasPrefix(strings.ToLower(abs), strings.ToLower(strings.TrimRight(pd, `\`))+`\`)
}

// othersHolding reports whether a DACL grants anyone but a trusted principal a
// right in want on the object itself, and names the first such principal.
// CREATOR OWNER is not counted: it only names whoever creates a child, and the
// child's owner is judged when it is walked.
func othersHolding(dacl *windows.ACL, want uint32) (string, bool) {
	return othersHoldingBut(dacl, want)
}

// othersHoldingBut is othersHolding with more principals counted as trusted, also (nil entries
// are skipped): the owner of the project an elevated reader is reading for, and the running
// account inside its own profile.
func othersHoldingBut(dacl *windows.ACL, want uint32, also ...*windows.SID) (string, bool) {
	if dacl == nil {
		return "everyone (no DACL)", true
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "an unreadable entry", true
		}
		switch JudgeRightsACE(ace.Header.AceType, ace.Header.AceFlags, uint32(ace.Mask), want) {
		case ACEHarmless:
			continue
		case ACENeedsPrincipal:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if trustedOwner(sid) || sid.IsWellKnown(windows.WinCreatorOwnerSid) || sidIn(sid, also) {
				continue
			}
			return sidLabel(sid), true
		default:
			return "an entry of a kind this check cannot read", true
		}
	}
	return "", false
}

// sidIn reports whether sid equals one of the non-nil entries of set.
func sidIn(sid *windows.SID, set []*windows.SID) bool {
	for _, a := range set {
		if a != nil && sid != nil && sid.Equals(a) {
			return true
		}
	}
	return false
}

// lettingOthersChange reports whether a DACL lets anyone but a trusted principal
// add, remove or re-permission the directory's entries.
func lettingOthersChange(dacl *windows.ACL) bool {
	_, bad := othersHolding(dacl, ChangeMask)
	return bad
}

// setAside renames a directory of whisper's own that somebody else made (or a
// link somebody put at that name) out of the way, inside the same parent, which
// is already judged and held. A rename by name moves the entry itself, link or
// not, never what a link points at.
func setAside(path, why string) error {
	aside := fmt.Sprintf("%s.untrusted-%s", path, time.Now().UTC().Format("20060102T150405.000000000Z"))
	from, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(aside)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, 0); err != nil {
		return &os.PathError{Op: "rename", Path: path, Err: err}
	}
	fmt.Fprintf(os.Stderr, "whisper: %s %s; moved it to %s\n", path, why, aside)
	return nil
}

// scanned remembers the directories setAsidePlanted has swept in this process.
var scanned sync.Map

// firstScan reports whether dir has not been swept yet, and marks it.
func firstScan(dir string) bool {
	_, seen := scanned.LoadOrStore(strings.ToLower(dir), true)
	return !seen
}

// setAsidePlanted moves out of a directory that has just been closed to other
// accounts every entry it cannot trust: a symlink or junction, anything another
// account owns, and a file with a second name. The directory is held and locked
// by now, so nothing new can appear while it is read.
func setAsidePlanted(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if strings.Contains(e.Name(), ".untrusted-") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if why := entryUntrusted(p); why != "" {
			_ = setAside(p, why)
		}
	}
}

// entryUntrusted says why an entry of a just-locked directory cannot stay, or ""
// when it can. An entry that cannot be opened to look at is set aside too.
func entryUntrusted(p string) string {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return ""
	}
	h, err := windows.CreateFile(u, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		// An entry an administrator cannot even look at is not one of ours. Moving it
		// needs only the locked directory's own rights, whatever its DACL says.
		return "could not be inspected (" + err.Error() + ")"
	}
	defer windows.CloseHandle(h)
	if ti, err := handleTag(h); err == nil && isLink(ti) {
		return "is a symlink or junction"
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err == nil &&
		bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && bhfi.NumberOfLinks > 1 {
		return "has a second name"
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "has an owner that could not be read"
	}
	if owner, _, err := sd.Owner(); err != nil || !trustedOwner(owner) {
		return "was owned by " + sidLabel(owner) + ", not by SYSTEM or Administrators"
	}
	return ""
}

// guardMachineTree is the directory half described at the top of this file, for
// every directory from the volume root down to dir. With create, a missing
// directory is made (with the machine DACL under %ProgramData%); without, the walk
// stops at the first missing one and leaves the caller's own call to report it.
// A process that is not elevated is left alone.
func guardMachineTree(dir string, create bool) error {
	if !elevatedFn() {
		return nil
	}
	for attempt := 0; ; attempt++ {
		err := guardChainOnce(dir, create)
		if !errors.Is(err, errSetAside) {
			return err
		}
		if attempt >= 2 {
			return redirectRefusal(dir, "a directory of whisper's own keeps being made by another account")
		}
	}
}

// errSetAside tells guardMachineTree a squatted directory was moved away and the
// walk must start again from the top.
var errSetAside = errors.New("set aside")

func guardChainOnce(dir string, create bool) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	vol := filepath.VolumeName(abs)
	if vol == "" {
		return redirectRefusal(abs, "it is not on a volume")
	}
	var comps []string
	if rest := strings.Trim(abs[len(vol):], `\`); rest != "" {
		comps = strings.Split(rest, `\`)
	}
	pd := filepath.Clean(longPath(programDataFn()))
	sd, err := windows.SecurityDescriptorFromString(machineSDDL)
	if err != nil {
		return fmt.Errorf("secfile: the machine DACL: %w", err)
	}
	machineDACL, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("secfile: the machine DACL: %w", err)
	}
	// Each directory stays open, without share-delete, until the whole walk is done, so
	// nothing already judged can be renamed and replaced behind it.
	var held []windows.Handle
	defer func() {
		for _, h := range held {
			windows.CloseHandle(h)
		}
	}()
	cur := vol + `\`
	want := ""
	parentLockedOurs := false
	for i := -1; i < len(comps); i++ {
		created := false
		if i >= 0 {
			cur = filepath.Join(cur, comps[i])
			want = filepath.Join(want, comps[i])
			if create {
				var sa *windows.SecurityAttributes
				if strictlyUnder(pd, longPathOr(cur)) {
					sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
				} else {
					// Outside %ProgramData% (a directory under %ProgramFiles%, say) the DACL is
					// inherited, but the owner is still named: Administrators, never the
					// creating token's default.
					sa = adminOwnerSA(cur)
				}
				p, err := windows.UTF16PtrFromString(cur)
				if err != nil {
					return err
				}
				err = windows.CreateDirectory(p, sa)
				created = err == nil
				if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
					return &os.PathError{Op: "mkdir", Path: cur, Err: err}
				}
			}
		}
		h, err := openDirHandle(cur, 0)
		if err != nil {
			if !create && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		held = append(held, h)
		ti, err := handleTag(h)
		if err != nil {
			return &os.PathError{Op: "stat", Path: cur, Err: err}
		}
		dsd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return &os.PathError{Op: "getsecurity", Path: cur, Err: err}
		}
		owner, _, oerr := dsd.Owner()
		ownerOK := oerr == nil && ownerTrustedAt(owner, cur)
		link := isLink(ti)
		ours := i >= 0 && inMachineRoot(pd, longPathOr(cur))
		if ours && !ownerOK && !link && parentLockedOurs && reownIfAccountOwned(cur) {
			// A subdirectory the running account owns inside a locked directory of whisper's
			// own: only an elevated administrator or SYSTEM can have made it, so it is given to
			// Administrators and kept. Re-read through the held handle.
			if dsd, err = windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION); err != nil {
				return &os.PathError{Op: "getsecurity", Path: cur, Err: err}
			}
			owner, _, oerr = dsd.Owner()
			ownerOK = oerr == nil && trustedOwner(owner)
		}
		last := i == len(comps)-1
		dacl, _, derr := dsd.DACL()
		who, change := othersHoldingBut(dacl, ChainMask(last, ours), accountTrustedAt(cur))
		if derr != nil {
			who, change = "an unreadable DACL", true
		}
		switch DecideChainDir(ours, created, create, link, ownerOK, change) {
		case DirSetAside:
			windows.CloseHandle(h)
			held = held[:len(held)-1]
			if err := setAside(cur, "was owned by "+sidLabel(owner)+", not by SYSTEM or Administrators, and is made again"); err != nil {
				return err
			}
			return errSetAside
		case DirRefuseLink:
			return redirectRefusal(cur, "it is a symlink or junction; use the real path, or run whisper without elevation")
		case DirRefuseOwner:
			return redirectRefusal(cur, fmt.Sprintf("it is owned by %s, not by SYSTEM, Administrators or TrustedInstaller; "+
				"use a directory only administrators own, or run whisper without elevation", sidLabel(owner)))
		case DirRefuseChange:
			return redirectRefusal(cur, fmt.Sprintf("%s can change what it holds; "+
				"use a directory only administrators can change, or run whisper without elevation", who))
		}
		if ti.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return &os.PathError{Op: "open", Path: cur, Err: errors.New("not a directory")}
		}
		got, err := finalPath(h)
		if err != nil {
			return &os.PathError{Op: "open", Path: cur, Err: err}
		}
		// The entry is not a link and is held, so it is the child of the directory judged
		// one step up as long as Windows places it there; its own name may differ from the
		// one asked for only by spelling (an 8.3 short name such as RUNNER~1), and the walk
		// goes on with the long name Windows reports.
		if i >= 0 && !sameFinalPath(filepath.Dir(got), filepath.Dir(want)) {
			return redirectRefusal(cur, "it resolves to "+got+"; use the real path, or run whisper without elevation")
		}
		want = got
		cur = want
		if change {
			// DirTighten. A second handle with WRITE_DAC (and WRITE_OWNER for one of whisper's
			// own), opened while the first one keeps the entry from being renamed or replaced,
			// so it is the same directory. A directory of whisper's own is also given to
			// Administrators: whoever owned it before keeps no implicit WRITE_DAC.
			access := uint32(windows.WRITE_DAC)
			info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
			var newOwner *windows.SID
			if ours {
				access |= windows.WRITE_OWNER
				info |= windows.OWNER_SECURITY_INFORMATION
				if newOwner, err = windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err != nil {
					return err
				}
			}
			wh, err := openDirHandle(cur, access)
			if err != nil {
				return err
			}
			err = windows.SetSecurityInfo(wh, windows.SE_FILE_OBJECT, info, newOwner, nil, machineDACL, nil)
			windows.CloseHandle(wh)
			if err != nil {
				return &os.PathError{Op: "setsecurity", Path: cur, Err: err}
			}
		}
		if change && !created && firstScan(cur) {
			// It was open to others until now, so whatever they left in it is moved out of
			// the way before anything is written there. Only on the tightening: a directory
			// already locked holds what administrators and the service put there, and some of
			// that may be owned by the installing account rather than by Administrators.
			setAsidePlanted(cur)
		}
		// This directory counts as locked for its children only if it was closed already: one
		// that was open until this walk may hold planted entries, which setAsidePlanted judges.
		parentLockedOurs = ours && !change
		if ours && !change && firstReown(cur) {
			// The directory was already locked: only SYSTEM or an elevated administrator can
			// have added what it holds, so an entry owned by the running account is ours, made
			// by an older build or the installer under a UAC token whose default owner is the
			// user. It is given to Administrators and kept, never set aside.
			reownOurEntries(cur)
		}
	}
	return nil
}

// reowned remembers the locked directories reownOurEntries has swept in this process.
var reowned sync.Map

// firstReown reports whether dir has not been swept by reownOurEntries yet, and marks it.
func firstReown(dir string) bool {
	_, seen := reowned.LoadOrStore(strings.ToLower(dir), true)
	return !seen
}

// reownOurEntries gives to Administrators every entry of dir, a locked directory of whisper's
// own, that the running account owns. Links and files with a second name are left as they
// are, for leafTrusted and the next sweep to refuse.
func reownOurEntries(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		reownIfAccountOwned(filepath.Join(dir, e.Name()))
	}
}

// reownInLockedOurDir gives p to Administrators when the running account owns it and p's
// directory is a locked directory of whisper's own: in a machine root, not a link, owned by
// SYSTEM, Administrators or TrustedInstaller, and letting nobody else add, remove or
// re-permission an entry. That is how the default-owner case (an elevated administrator's new
// file, owned by their user SID on a UAC client) is told apart from a planted one: nobody but
// an elevated administrator or SYSTEM can add an entry to such a directory. A file in a
// directory that was open to others is never re-owned; it is set aside when the directory is
// tightened. It reports whether p was re-owned.
func reownInLockedOurDir(p string) bool {
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	dir := filepath.Dir(abs)
	// Both sides by their long names: %ProgramData% is expanded, so the directory must be too,
	// or a path given with an 8.3 short name (C:\Users\RUNNER~1\...) never matches it.
	if !inMachineRoot(filepath.Clean(longPath(programDataFn())), longPathOr(longName(dir))) {
		return false
	}
	dh, err := openDirHandle(dir, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(dh)
	if !lockedOurs(dh) {
		return false
	}
	return reownIfAccountOwned(abs)
}

// lockedOurs reports whether the directory h is open on is not a link, is owned by a trusted
// principal, and lets nobody else change what it holds.
func lockedOurs(h windows.Handle) bool {
	if ti, err := handleTag(h); err != nil || isLink(ti) {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	if o, _, err := sd.Owner(); err != nil || !trustedOwner(o) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false
	}
	_, bad := othersHolding(dacl, ChangeMask)
	return !bad
}

// reownIfAccountOwned gives p to Administrators when the running account owns it, it is not a
// link, and it has one name. It reports whether it did. The caller vouches that p's directory
// is a locked directory of whisper's own.
func reownIfAccountOwned(p string) bool {
	acct := CurrentUserSID()
	if acct == nil || trustedOwner(acct) {
		return false
	}
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(u, windows.READ_CONTROL|windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if ti, err := handleTag(h); err != nil || isLink(ti) {
		return false
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil ||
		(bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && bhfi.NumberOfLinks > 1) {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	if owner, _, err := sd.Owner(); err != nil || owner == nil || !owner.Equals(acct) {
		return false
	}
	return setAdminOwner(h) == nil
}

// longPathOr is longPath for a path that may carry the \\?\ prefix a final path
// has, which filepath.Join keeps; the prefix is dropped for the comparison with
// %ProgramData%.
func longPathOr(p string) string {
	if strings.HasPrefix(p, `\\?\`) && !strings.HasPrefix(strings.ToUpper(p), `\\?\UNC\`) {
		return p[4:]
	}
	return p
}

// leafTrusted judges a file an elevated writer is about to write into: one name
// only, so it cannot be a second name for a file elsewhere, and owned by a
// trusted principal, so it is not a file somebody else planted before the
// directory was locked.
//
// The owner rule is the strict one (trustedOwner), plus the running account inside its own
// profile. A file the running account owns inside a locked directory of whisper's own is given
// to Administrators and accepted (reownInLockedOurDir): only an elevated administrator or
// SYSTEM can have put it there.
func leafTrusted(h windows.Handle, path string) error {
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if bhfi.NumberOfLinks > 1 {
		return &os.PathError{Op: "open", Path: path, Err: ErrHardlinkRefused}
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return &os.PathError{Op: "getsecurity", Path: path, Err: err}
	}
	owner, _, err := sd.Owner()
	if err == nil && ownerTrustedAt(owner, path) {
		return nil
	}
	if err == nil && reownInLockedOurDir(path) {
		// Re-read through the handle already open, so the verdict is about this file.
		if sd2, err2 := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); err2 == nil {
			if o2, _, err3 := sd2.Owner(); err3 == nil && trustedOwner(o2) {
				return nil
			}
		}
	}
	return &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("%w (owned by %s)", ErrForeignFileRefused, sidLabel(owner))}
}

// openNoReparse is os.OpenFile for an elevated writer, as described at the top of
// this file. flag takes the os.O_* values os.OpenFile does.
func openNoReparse(path string, flag int) (*os.File, error) {
	return openNoReparseIn(path, flag, true)
}

// openNoReparseIn is openNoReparse; guard false skips the whole-chain judgement,
// which only CreateNewNoReparse may do.
func openNoReparseIn(path string, flag int, guard bool) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(abs)
	writing := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
	exclusive := flag&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL
	if writing && guard {
		// A write needs the whole chain closed to everyone else, not only free of links
		// now: the caller goes on to write, clean up, rename, rotate and re-permission by
		// name, and each of those must land where this check said.
		if err := guardMachineTree(dir, false); err != nil {
			return nil, err
		}
	}
	dh, err := openDirHandle(dir, fileTraverse)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(dh)
	dfinal, err := finalPath(dh)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	if dti, err := handleTag(dh); err != nil || isLink(dti) || !sameFinalPath(dfinal, longPath(dir)) {
		return nil, redirectRefusal(dir, "it is reached through a symlink or junction (it resolves to "+dfinal+
			"); use the real path, or run whisper without elevation")
	}

	var access uint32
	switch flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_RDONLY:
		access = windows.GENERIC_READ
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	}
	if flag&os.O_CREATE != 0 {
		access |= windows.GENERIC_WRITE
	}
	if flag&os.O_APPEND != 0 && flag&os.O_TRUNC == 0 {
		// Every right GENERIC_WRITE grants except FILE_WRITE_DATA, which is what makes
		// each write land at the end, as os.OpenFile does.
		access &^= windows.GENERIC_WRITE
		access |= windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA |
			windows.STANDARD_RIGHTS_WRITE | windows.SYNCHRONIZE
	}
	access |= windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL
	disposition := uint32(windows.OPEN_EXISTING)
	switch {
	case flag&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL:
		disposition = windows.CREATE_NEW
	case flag&os.O_CREATE != 0:
		disposition = windows.OPEN_ALWAYS
	}
	var h windows.Handle
	// What this call creates is owned by Administrators, named rather than left to the
	// token's default, outside the running account's own profile.
	var sa *windows.SecurityAttributes
	if flag&os.O_CREATE != 0 {
		sa = adminOwnerSA(abs)
	}
	if exclusive {
		h, err = createRelative(dh, filepath.Base(abs), access, sa)
	} else {
		var p *uint16
		if p, err = windows.UTF16PtrFromString(abs); err != nil {
			return nil, err
		}
		h, err = windows.CreateFile(p, access,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, sa, disposition,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: abs, Err: err}
	}
	fail := func(err error) (*os.File, error) {
		windows.CloseHandle(h)
		return nil, err
	}
	ti, err := handleTag(h)
	if err != nil {
		return fail(&os.PathError{Op: "stat", Path: abs, Err: err})
	}
	if isLink(ti) {
		return fail(redirectRefusal(abs, "it is a symlink or junction; remove it, or run whisper without elevation"))
	}
	if ti.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return fail(&os.PathError{Op: "open", Path: abs, Err: windows.ERROR_DIRECTORY})
	}
	got, err := finalPath(h)
	if err != nil {
		return fail(&os.PathError{Op: "open", Path: abs, Err: err})
	}
	// Not a link, so it is the entry of the held directory unless Windows places it
	// elsewhere; the name may differ only by spelling (an 8.3 short name).
	if !sameFinalPath(filepath.Dir(got), dfinal) {
		return fail(redirectRefusal(abs, "it resolves to "+got))
	}
	if writing {
		if err := leafTrusted(h, abs); err != nil {
			return fail(err)
		}
	}
	if flag&os.O_TRUNC != 0 {
		if err := windows.SetEndOfFile(h); err != nil {
			return fail(&os.PathError{Op: "truncate", Path: abs, Err: err})
		}
	}
	return os.NewFile(uintptr(h), abs), nil
}

// fileTraverse is FILE_TRAVERSE, asked on the directory handle a relative create
// is made from.
const fileTraverse = 0x00000020

// createRelative creates name, which must not exist, inside the directory dh is
// open on, without following a reparse point. Relative to a handle, the file
// lands in that directory object even if a directory above it is renamed or
// replaced in the meantime.
func createRelative(dh windows.Handle, name string, access uint32, sa *windows.SecurityAttributes) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dh, ObjectName: us, Attributes: windows.OBJ_CASE_INSENSITIVE}
	if sa != nil {
		oa.SecurityDescriptor = sa.SecurityDescriptor
	}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var (
		h    windows.Handle
		iosb windows.IO_STATUS_BLOCK
	)
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	if err != nil {
		var st windows.NTStatus
		if errors.As(err, &st) {
			return windows.InvalidHandle, st.Errno()
		}
		return windows.InvalidHandle, err
	}
	return h, nil
}

// CreateNewNoReparse creates path, which must not exist yet, for writing, and is
// for a caller that never acts on the name again afterwards (it writes through the
// returned file and closes it). Elevated, the file is created relative to its
// directory's held handle without following a reparse point, so it lands in that
// directory whatever happens above it, and the directory does not have to be one
// only administrators can change; any later rename, removal or DACL change by name
// would need that, so a caller with one uses OpenNoReparse instead. Not elevated it
// is os.OpenFile with O_CREATE|O_EXCL.
func CreateNewNoReparse(path string) (*os.File, error) {
	if !elevatedFn() {
		return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, FileMode)
	}
	return openNoReparseIn(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, false)
}

// ProgramDataDir is %ProgramData%, from the known folder rather than the
// environment, so every caller that names a machine directory agrees with the
// guard about where whisper's own tree is.
func ProgramDataDir() string { return programDataFn() }

// OpenNoReparse is os.OpenFile(path, flag, 0o600) that never follows a symlink or
// junction while the process is elevated or is LocalSystem; for any other
// process it is os.OpenFile. The caller sets the DACL it wants afterwards, as
// with os.OpenFile.
func OpenNoReparse(path string, flag int) (*os.File, error) {
	if !elevatedFn() {
		return os.OpenFile(path, flag, FileMode)
	}
	return openNoReparse(path, flag)
}

// Elevated reports whether this process is elevated or is LocalSystem, the case the guard in
// this file is for, so a caller with its own raw open for an ordinary process can take
// OpenNoReparse only when it matters.
func Elevated() bool { return elevatedFn() }

// guardNamed is what Rename, Link, Remove, Secure and the atomic replace run
// before they act on a name: elevated, the directory holding it must be one
// nobody else can change, as for a write.
func guardNamed(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	return guardMachineTree(filepath.Dir(abs), false)
}

// renameGuarded is the rename Rename does once guardNamed has judged both chains. Elevated,
// it goes through handles rather than names: guardNamed's held handles are closed by
// the time it returns, and in the account's own profile the unelevated half of the same account
// can still re-point a directory there, so a rename by name could land through a junction it
// swapped in. Each directory is opened without following a reparse point and must resolve to
// the path asked for; the entry is opened relative to its held directory, and renamed into the
// held destination directory relative to that handle. Not elevated it is os.Rename.
func renameGuarded(oldpath, newpath string) error {
	if !elevatedFn() {
		return os.Rename(oldpath, newpath)
	}
	oldAbs, err := filepath.Abs(oldpath)
	if err != nil {
		return err
	}
	newAbs, err := filepath.Abs(newpath)
	if err != nil {
		return err
	}
	sdh, err := openRealDir(filepath.Dir(oldAbs))
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	defer windows.CloseHandle(sdh)
	ddh, err := openRealDir(filepath.Dir(newAbs))
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	defer windows.CloseHandle(ddh)
	h, err := openRelative(sdh, filepath.Base(oldAbs), windows.DELETE|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	defer windows.CloseHandle(h)
	if err := renameByHandle(h, ddh, filepath.Base(newAbs)); err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}

// removeGuarded is the remove Remove does once guardNamed has judged the chain: elevated,
// through the held directory's handle and the entry's own (a link is removed as the link), for
// the reason renameGuarded gives. Not elevated it is os.Remove.
func removeGuarded(path string) error {
	if !elevatedFn() {
		return os.Remove(path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	dh, err := openRealDir(filepath.Dir(abs))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(dh)
	h, err := openRelative(dh, filepath.Base(abs), windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	if err := deleteByHandle(h); err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return nil
}

// openRealDir opens dir without following a reparse point at it and refuses one that is a
// link or resolves anywhere but dir (a junction swapped in above it), so what is done relative
// to the handle lands in the directory that was named.
func openRealDir(dir string) (windows.Handle, error) {
	// Traverse is all a handle needs to name an entry relative to it; the rename or delete is
	// still access-checked against the directory itself.
	h, err := openDirHandle(dir, fileTraverse)
	if err != nil {
		return windows.InvalidHandle, err
	}
	ti, terr := handleTag(h)
	got, ferr := finalPath(h)
	if terr != nil || ferr != nil || isLink(ti) || !sameFinalPath(got, longPath(dir)) {
		windows.CloseHandle(h)
		return windows.InvalidHandle, redirectRefusal(dir, "it is reached through a symlink or junction (it resolves to "+got+
			"); use the real path, or run whisper without elevation")
	}
	return h, nil
}

// renameByHandle renames the entry h is open on (with DELETE) to name inside the directory dh
// is open on, replacing an existing entry as os.Rename does.
func renameByHandle(h, dh windows.Handle, name string) error {
	u, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}
	type renameInfo struct {
		ReplaceIfExists uint32
		RootDirectory   windows.Handle
		FileNameLength  uint32
		FileName        [1]uint16
	}
	nameBytes := (len(u) - 1) * 2
	size := int(unsafe.Offsetof(renameInfo{}.FileName)) + nameBytes + 2
	buf := make([]byte, size)
	ri := (*renameInfo)(unsafe.Pointer(&buf[0]))
	ri.ReplaceIfExists = 1
	ri.RootDirectory = dh
	ri.FileNameLength = uint32(nameBytes)
	copy(unsafe.Slice(&ri.FileName[0], len(u)), u)
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(h, &iosb, &buf[0], uint32(size), windows.FileRenameInformation); err != nil {
		var st windows.NTStatus
		if errors.As(err, &st) {
			return st.Errno()
		}
		return err
	}
	return nil
}

// guardAclTarget is what Harden and its kin run before setting a DACL by name.
// Elevated, the object must sit in a directory nobody else can change (for a
// directory, the directory itself is judged too) and must not be a link, so the
// DACL lands on the object that was named and on nothing a link points at.
func guardAclTarget(path string, isDir bool) error {
	if !elevatedFn() {
		return nil
	}
	if isDir {
		return guardMachineTree(path, false)
	}
	if err := guardNamed(path); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	ti, err := handleTag(h)
	if err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if isLink(ti) {
		return redirectRefusal(path, "it is a symlink or junction")
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if bhfi.NumberOfLinks > 1 {
		return &os.PathError{Op: "open", Path: path, Err: ErrHardlinkRefused}
	}
	return nil
}

// openFor is the open every private-file writer in secfile.go goes through.
func openFor(path string, flag int) (*os.File, error) { return OpenNoReparse(path, flag) }

// guardDir is the directory guard MkdirAll and MkdirAllMachine run before they
// create anything: missing directories under %ProgramData% are created with the
// guarded DACL, and existing ones are judged and tightened, when elevated.
func guardDir(path string) error { return guardMachineTree(path, true) }

// EnsureMachineDir creates dir, a directory a machine-wide service writes in, and
// every missing parent. Elevated, under %ProgramData%, it is the guard described
// at the top of this file; otherwise it is os.MkdirAll.
func EnsureMachineDir(dir string) error {
	if err := guardMachineTree(dir, true); err != nil {
		return err
	}
	return os.MkdirAll(dir, DirMode)
}

// createTemp is os.CreateTemp for WriteFileAtomicMode's temp file. Elevated, the temp file is
// created exclusively through openNoReparse, so it cannot be created through a link either.
func createTemp(dir, prefix string) (*os.File, error) {
	if !elevatedFn() {
		return os.CreateTemp(dir, prefix+"*")
	}
	for attempt := 0; ; attempt++ {
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		f, err := openNoReparse(filepath.Join(dir, prefix+hex.EncodeToString(b[:])), os.O_RDWR|os.O_CREATE|os.O_EXCL)
		if err == nil || !errors.Is(err, os.ErrExist) || attempt >= 16 {
			return f, err
		}
	}
}

// RemoveTreeNoReparse is os.RemoveAll for a directory tree an elevated process takes down, such
// as the sensor's state under %ProgramData% at `service uninstall`. Elevated, the chain down to
// path's parent is judged as for a write (guardNamed), the parent is held open, and from there
// every entry is opened relative to its already-open parent with FILE_OPEN_REPARSE_POINT and
// deleted through its own handle. A symlink or junction is deleted as the link and never
// entered, a directory is emptied the same way before it is deleted, and no name is ever
// resolved through anything but the handle above it, so nothing outside the tree can be reached
// whatever is swapped in while the walk runs. A process that is not elevated gets os.RemoveAll,
// which can only remove what its user could remove by hand.
func RemoveTreeNoReparse(path string) error {
	if !elevatedFn() {
		return os.RemoveAll(path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := guardNamed(abs); err != nil {
		return err
	}
	dir := filepath.Dir(abs)
	dh, err := openDirHandle(dir, fileTraverse|windows.FILE_LIST_DIRECTORY)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(dh)
	dfinal, err := finalPath(dh)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	if dti, err := handleTag(dh); err != nil || isLink(dti) || !sameFinalPath(dfinal, longPath(dir)) {
		return redirectRefusal(dir, "it is reached through a symlink or junction (it resolves to "+dfinal+
			"); use the real path, or run whisper without elevation")
	}
	return removeRelative(dh, filepath.Base(abs), abs, 0)
}

// maxRemoveDepth bounds the walk; whisper's own trees are a few levels deep.
const maxRemoveDepth = 64

// removeRelative deletes name, inside the directory dh is open on, and everything below it.
// shown is the path for messages only; it is never opened.
func removeRelative(dh windows.Handle, name, shown string, depth int) error {
	if depth > maxRemoveDepth {
		return &os.PathError{Op: "remove", Path: shown, Err: errors.New("the tree is deeper than whisper ever makes it")}
	}
	h, err := openRelative(dh, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return &os.PathError{Op: "open", Path: shown, Err: err}
	}
	defer windows.CloseHandle(h)
	ti, err := handleTag(h)
	if err != nil {
		return &os.PathError{Op: "stat", Path: shown, Err: err}
	}
	if ti.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && !isLink(ti) {
		names, err := listDirHandle(h)
		if err != nil {
			return &os.PathError{Op: "readdir", Path: shown, Err: err}
		}
		var first error
		for _, n := range names {
			if err := removeRelative(h, n, filepath.Join(shown, n), depth+1); err != nil && first == nil {
				first = err
			}
		}
		if first != nil {
			return first
		}
	}
	if err := deleteByHandle(h); err != nil {
		return &os.PathError{Op: "remove", Path: shown, Err: err}
	}
	return nil
}

// openRelative opens the existing entry name inside the directory dh is open on, file or
// directory, without following a reparse point at it.
func openRelative(dh windows.Handle, name string, access uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dh, ObjectName: us, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var (
		h    windows.Handle
		iosb windows.IO_STATUS_BLOCK
	)
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		var st windows.NTStatus
		if errors.As(err, &st) {
			return windows.InvalidHandle, st.Errno()
		}
		return windows.InvalidHandle, err
	}
	return h, nil
}

// listDirHandle lists the names in the directory h is open on, through the handle
// (FILE_FULL_DIR_INFO records), without "." and "..".
func listDirHandle(h windows.Handle) ([]string, error) {
	var names []string
	buf := make([]byte, 64*1024)
	class := uint32(windows.FileFullDirectoryRestartInfo)
	for {
		err := windows.GetFileInformationByHandleEx(h, class, &buf[0], uint32(len(buf)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		class = windows.FileFullDirectoryInfo
		for off := 0; ; {
			// FILE_FULL_DIR_INFO: NextEntryOffset at 0, FileNameLength (bytes) at 60, FileName at 68.
			if off+68 > len(buf) {
				return nil, errors.New("short directory record")
			}
			next := int(binary.LittleEndian.Uint32(buf[off:]))
			nlen := int(binary.LittleEndian.Uint32(buf[off+60:]))
			if off+68+nlen > len(buf) || nlen%2 != 0 {
				return nil, errors.New("malformed directory record")
			}
			u := make([]uint16, nlen/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(buf[off+68+2*i:])
			}
			if n := windows.UTF16ToString(u); n != "." && n != ".." {
				names = append(names, n)
			}
			if next == 0 {
				break
			}
			off += next
		}
	}
}

// fileBasicInfo is FILE_BASIC_INFO, which x/sys/windows does not define.
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// fileDispositionInfoEx is FILE_DISPOSITION_INFO_EX.
type fileDispositionInfoEx struct{ Flags uint32 }

// deleteByHandle marks the object h is open on for deletion: POSIX semantics and ignoring the
// read-only attribute where Windows supports them (10 1809 and later), the classic disposition
// otherwise, after clearing a read-only attribute through the same handle.
func deleteByHandle(h windows.Handle) error {
	ex := fileDispositionInfoEx{Flags: windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS |
		windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE}
	err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&ex)), uint32(unsafe.Sizeof(ex)))
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_INVALID_PARAMETER) && !errors.Is(err, windows.ERROR_NOT_SUPPORTED) &&
		!errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		return err
	}
	var bi fileBasicInfo
	if windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi))) == nil &&
		bi.FileAttributes&windows.FILE_ATTRIBUTE_READONLY != 0 {
		bi.FileAttributes &^= windows.FILE_ATTRIBUTE_READONLY
		_ = windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
	}
	del := uint32(1) // FILE_DISPOSITION_INFO.DeleteFile, a BOOLEAN padded to its 4-byte size
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&del)), uint32(unsafe.Sizeof(del)))
}

// ReadMachineFile reads a configuration file an elevated process is about to act on, from a
// directory under %ProgramData% that unprivileged accounts could once have written to. Elevated,
// its directory chain must be closed to everyone else (guardMachineTree, which also moves aside
// what another account left in one of whisper's own directories before it was locked), the file
// must not be a link, and it must have one name and a trusted owner, so a file somebody else
// planted is never taken as the machine's own configuration. Not elevated it is os.ReadFile.
func ReadMachineFile(path string) ([]byte, error) {
	if !elevatedFn() {
		return os.ReadFile(path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := guardMachineTree(filepath.Dir(abs), false); err != nil {
		return nil, err
	}
	f, err := openNoReparse(abs, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := leafTrusted(windows.Handle(f.Fd()), abs); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}
