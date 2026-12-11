// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package secfile

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// machine_windows_test.go drives the elevated-writer guard on a real Windows host: the open
// refuses a link at the leaf or anywhere above it and creates nothing through one, and the
// directory guard creates, tightens and refuses directories under a stand-in %ProgramData%.

const keepBody = "must never change\n"

func actElevated(t *testing.T) {
	t.Helper()
	privilege.SetForTest(t, privilege.WindowsElevated)
}

func standInProgramData(t *testing.T) string {
	t.Helper()
	dir := longPath(t.TempDir())
	saved := programDataFn
	programDataFn = func() string { return dir }
	t.Cleanup(func() { programDataFn = saved })
	return dir
}

func keepFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(longPath(t.TempDir()), "outside.txt")
	if err := os.WriteFile(p, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertKept(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != keepBody {
		t.Fatalf("%s was written through: %q", p, b)
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symlink on this host (needs elevation or developer mode): %v", err)
	}
}

func junction(t *testing.T, target, link string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
}

func TestOpenNoReparseWritesAndAppends(t *testing.T) {
	actElevated(t)
	p := filepath.Join(longPath(t.TempDir()), "spool.ndjson")
	for _, line := range []string{"one\n", "two\n"} {
		f, err := OpenNoReparse(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	if b, _ := os.ReadFile(p); string(b) != "one\ntwo\n" {
		t.Fatalf("append wrote %q", b)
	}
	f, err := OpenNoReparse(p, os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if fi, _ := os.Stat(p); fi.Size() != 0 {
		t.Fatalf("O_TRUNC left %d bytes", fi.Size())
	}
	if _, err := OpenNoReparse(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY); !errors.Is(err, os.ErrExist) {
		t.Fatalf("O_EXCL on an existing file: %v, want ErrExist", err)
	}
}

func TestOpenNoReparseRefusesALeafSymlink(t *testing.T) {
	actElevated(t)
	target := keepFile(t)
	p := filepath.Join(longPath(t.TempDir()), "spool.ndjson")
	symlinkOrSkip(t, target, p)
	for _, flag := range []int{os.O_CREATE | os.O_WRONLY | os.O_APPEND, os.O_WRONLY | os.O_TRUNC, os.O_RDONLY} {
		if f, err := OpenNoReparse(p, flag); err == nil {
			f.Close()
			t.Fatalf("flag %#x: a leaf symlink must be refused when elevated", flag)
		} else if !errors.Is(err, ErrRedirectRefused) {
			t.Fatalf("flag %#x: refused for the wrong reason: %v", flag, err)
		}
	}
	assertKept(t, target)
}

func TestOpenNoReparseRefusesADanglingSymlink(t *testing.T) {
	actElevated(t)
	target := filepath.Join(longPath(t.TempDir()), "created-by-the-service")
	p := filepath.Join(longPath(t.TempDir()), "spool.ndjson")
	symlinkOrSkip(t, target, p)
	if f, err := OpenNoReparse(p, os.O_CREATE|os.O_WRONLY); err == nil {
		f.Close()
		t.Fatal("a dangling symlink must be refused when elevated")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the link's target was created: %v", err)
	}
}

func TestOpenNoReparseRefusesAJunctionedParentAndGrandparent(t *testing.T) {
	for _, depth := range []int{1, 2} {
		actElevated(t)
		realDir := longPath(t.TempDir())
		base := longPath(t.TempDir())
		var p, made string
		if depth == 1 {
			junction(t, realDir, filepath.Join(base, "state"))
			p = filepath.Join(base, "state", "spool.ndjson")
			made = filepath.Join(realDir, "spool.ndjson")
		} else {
			if err := os.Mkdir(filepath.Join(realDir, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			junction(t, realDir, filepath.Join(base, "state"))
			p = filepath.Join(base, "state", "sub", "spool.ndjson")
			made = filepath.Join(realDir, "sub", "spool.ndjson")
		}
		if f, err := OpenNoReparse(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND); err == nil {
			f.Close()
			t.Fatalf("depth %d: a junction above the leaf must be refused when elevated", depth)
		} else if !errors.Is(err, ErrRedirectRefused) {
			t.Fatalf("depth %d: refused for the wrong reason: %v", depth, err)
		}
		if _, err := os.Lstat(made); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("depth %d: a file was created through the junction: %v", depth, err)
		}
	}
}

// The control: not elevated, OpenNoReparse is os.OpenFile and follows the user's own link.
func TestOpenNoReparseFollowsWhenNotElevated(t *testing.T) {
	privilege.SetForTest(t, privilege.None)
	target := keepFile(t)
	p := filepath.Join(longPath(t.TempDir()), "spool.ndjson")
	symlinkOrSkip(t, target, p)
	f, err := OpenNoReparse(p, os.O_RDONLY)
	if err != nil {
		t.Fatalf("an unelevated open of the user's own link: %v", err)
	}
	f.Close()
}

func dirLetsOthersChange(t *testing.T, p string) bool {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	return lettingOthersChange(dacl)
}

func grantUsersWrite(t *testing.T, p string) {
	t.Helper()
	grantUsers(t, p, windows.GENERIC_ALL, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

// grantStockProgramData gives p the shape %ProgramData% has out of the box: BUILTIN\Users may
// add files and subdirectories (which cannot move an existing entry), and whoever creates a
// child owns it.
func grantStockProgramData(t *testing.T, p string) {
	t.Helper()
	grantUsers(t, p, windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA, windows.SUB_CONTAINERS_ONLY_INHERIT)
}

func grantUsers(t *testing.T, p string, mask windows.ACCESS_MASK, inheritance uint32) {
	t.Helper()
	users := winUsersSID(t)
	ea := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(users)},
	}}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, _ := sd.DACL()
	acl, err := windows.ACLFromEntries(ea, old)
	runtime.KeepAlive(users) // the trustee holds it as a uintptr, which keeps nothing alive
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if !dirLetsOthersChange(t, p) {
		t.Fatal("setup: Users should be able to change the directory now")
	}
}

func TestEnsureMachineDirCreatesLockedDirectories(t *testing.T) {
	actElevated(t)
	pd := standInProgramData(t)
	grantStockProgramData(t, pd)
	leaf := filepath.Join(pd, "Whisper", "sensor", "watch")
	if err := EnsureMachineDir(leaf); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(pd, "Whisper"), filepath.Join(pd, "Whisper", "sensor"), leaf} {
		if dirLetsOthersChange(t, p) {
			t.Errorf("%s lets an unprivileged account change it", p)
		}
	}
	if dirLetsOthersChange(t, pd) == false {
		t.Error("the guard must never re-permission %ProgramData% itself")
	}
}

func TestEnsureMachineDirTightensAnExistingDirectory(t *testing.T) {
	actElevated(t)
	pd := standInProgramData(t)
	d := filepath.Join(pd, "Whisper")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	// Owned by SYSTEM, so the owner rule holds and the loose DACL is what this exercises (the
	// test account's own SID is not a trusted owner under %ProgramData%).
	setOwnerOrSkip(t, d, mustSID(t, windows.WinLocalSystemSid))
	grantUsersWrite(t, d)
	if err := EnsureMachineDir(filepath.Join(d, "logs")); err != nil {
		t.Fatal(err)
	}
	if dirLetsOthersChange(t, d) {
		t.Fatal("an existing directory Users could change was left that way")
	}
	if _, err := os.Stat(d); err != nil {
		t.Fatalf("the tightened directory is gone: %v", err)
	}
	// Tightening one of whisper's own also gives it to Administrators.
	assertOwner(t, d, windows.WinBuiltinAdministratorsSid)
}

func assertOwner(t *testing.T, p string, want windows.WELL_KNOWN_SID_TYPE) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("owner of %s: %v", p, err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil || !o.IsWellKnown(want) {
		t.Fatalf("%s is owned by %v, want well-known SID %d", p, o, want)
	}
}

// One strict owner rule (SYSTEM, Administrators, TrustedInstaller), the same one the
// PowerShell installers state. The running account is not in it.
func TestTrustedOwnerIsStrict(t *testing.T) {
	for _, k := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		if !trustedOwner(mustSID(t, k)) {
			t.Fatalf("well-known SID %d must be a trusted owner", k)
		}
	}
	ti, err := windows.StringToSid(trustedInstallerSID)
	if err != nil || !trustedOwner(ti) {
		t.Fatalf("TrustedInstaller must be a trusted owner: %v", err)
	}
	if me := CurrentUserSID(); me != nil && !me.IsWellKnown(windows.WinLocalSystemSid) && trustedOwner(me) {
		t.Fatal("the running account's own SID must not be a trusted owner")
	}
	if trustedOwner(winUsersSID(t)) || trustedOwner(nil) {
		t.Fatal("Users and nil must not be trusted owners")
	}
}

// What the guard creates is owned by Administrators, named rather than left to the token's
// default owner (on a UAC client the user's own SID), and carries the OWNER RIGHTS entry.
func TestEnsureMachineDirCreatesAdministratorsOwnedDirectories(t *testing.T) {
	actElevated(t)
	pd := standInProgramData(t)
	leaf := filepath.Join(pd, "Whisper", "state")
	if err := EnsureMachineDir(leaf); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(pd, "Whisper"), leaf} {
		assertOwner(t, p, windows.WinBuiltinAdministratorsSid)
	}
	f, err := OpenNoReparse(filepath.Join(leaf, "x.json"), os.O_CREATE|os.O_WRONLY|os.O_EXCL)
	if err != nil {
		t.Fatalf("a write into the guard's own directory: %v", err)
	}
	f.Close()
	assertOwner(t, filepath.Join(leaf, "x.json"), windows.WinBuiltinAdministratorsSid)
}

// The default-owner case, told apart from a planted file by the directory it sits in. In a
// locked directory of whisper's own (owned by a trusted principal, closed to everyone else), only
// an elevated administrator or SYSTEM can have added an entry, so one the running account owns
// is given to Administrators and kept. In one the account owns, or one that was open to Users,
// the same entry is set aside.
func TestAccountOwnedEntriesAreReownedInALockedDirectoryAndSetAsideElsewhere(t *testing.T) {
	me := CurrentUserSID()
	if me == nil || me.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("the test account is SYSTEM, which has no default-owner case")
	}
	actElevated(t)
	pd := standInProgramData(t)
	w := filepath.Join(pd, "Whisper")
	if err := EnsureMachineDir(w); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(w, "connect.json")
	sub := filepath.Join(w, "sensor")
	if err := os.WriteFile(cfg, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	setOwnerOrSkip(t, cfg, me)
	setOwnerOrSkip(t, sub, me)
	b, err := ReadMachineFile(cfg)
	if err != nil || string(b) != keepBody {
		t.Fatalf("the administrator's own config in a locked directory: %q %v", b, err)
	}
	assertOwner(t, cfg, windows.WinBuiltinAdministratorsSid)
	if err := EnsureMachineDir(filepath.Join(sub, "watch")); err != nil {
		t.Fatalf("a subdirectory the administrator made: %v", err)
	}
	assertOwner(t, sub, windows.WinBuiltinAdministratorsSid)

	// The other side: the same entry, in a whisper directory that was open to Users until now.
	pd2 := standInProgramData(t)
	w2 := filepath.Join(pd2, "Whisper")
	if err := os.Mkdir(w2, 0o755); err != nil {
		t.Fatal(err)
	}
	setOwnerOrSkip(t, w2, mustSID(t, windows.WinLocalSystemSid))
	grantUsersWrite(t, w2)
	planted := filepath.Join(w2, "connect.json")
	if err := os.WriteFile(planted, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	setOwnerOrSkip(t, planted, me)
	if err := EnsureMachineDir(w2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(planted); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an entry left in a directory that was open to Users was kept: %v", err)
	}
}

// Rename and Remove, elevated, act through handles once guardNamed has judged the chain, never
// by name, so a directory re-pointed after the judgement cannot redirect them.
func TestRenameAndRemoveGoThroughHandles(t *testing.T) {
	actElevated(t)
	standInProgramData(t)
	d := longPath(t.TempDir())
	p := filepath.Join(d, "a")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameGuarded(p, filepath.Join(d, "b")); err != nil {
		t.Fatalf("renameGuarded: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(d, "b")); err != nil || string(b) != "x" {
		t.Fatalf("after the rename: %q %v", b, err)
	}
	// Replacing an existing name, as os.Rename does.
	if err := os.WriteFile(p, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := renameGuarded(p, filepath.Join(d, "b")); err != nil {
		t.Fatalf("renameGuarded over an existing file: %v", err)
	}
	if err := removeGuarded(filepath.Join(d, "b")); err != nil {
		t.Fatalf("removeGuarded: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(d, "b")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("still there: %v", err)
	}
	if err := removeGuarded(filepath.Join(d, "b")); !os.IsNotExist(err) {
		t.Fatalf("removing a missing file must read as not-exist: %v", err)
	}

	// A directory swapped for a junction after the judgement: the handle-based forms refuse it,
	// and nothing at the junction's target is renamed or removed.
	target := longPath(t.TempDir())
	outside := filepath.Join(target, "outside-file")
	if err := os.WriteFile(outside, []byte(keepBody), 0o600); err != nil {
		t.Fatal(err)
	}
	swapped := filepath.Join(d, "swapped")
	junction(t, target, swapped)
	if err := removeGuarded(filepath.Join(swapped, "outside-file")); err == nil {
		t.Fatal("a remove through a junctioned directory went through")
	}
	if err := renameGuarded(filepath.Join(swapped, "outside-file"), filepath.Join(d, "moved")); err == nil {
		t.Fatal("a rename out of a junctioned directory went through")
	}
	assertKept(t, outside)
}

func TestEnsureMachineDirRefusesAJunction(t *testing.T) {
	actElevated(t)
	pd := standInProgramData(t)
	elsewhere := longPath(t.TempDir())
	junction(t, elsewhere, filepath.Join(pd, "Whisper"))
	err := EnsureMachineDir(filepath.Join(pd, "Whisper", "logs"))
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("a junction under %%ProgramData%% must be refused, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, "logs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a directory was created through the junction: %v", err)
	}
}

func TestEnsureMachineDirLeavesPathsOutsideProgramDataAlone(t *testing.T) {
	actElevated(t)
	standInProgramData(t)
	other := filepath.Join(longPath(t.TempDir()), "a", "b")
	if err := EnsureMachineDir(other); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(other); err != nil || !fi.IsDir() {
		t.Fatalf("outside %%ProgramData%% it is MkdirAll: %v %v", fi, err)
	}
}

// The writers in secfile.go take the guard when elevated: a private file opened through a
// junctioned parent is refused, and nothing lands at the junction's target.
func TestWriteFileRefusesAJunctionedParentWhenElevated(t *testing.T) {
	actElevated(t)
	realDir := longPath(t.TempDir())
	base := longPath(t.TempDir())
	junction(t, realDir, filepath.Join(base, "cfg"))
	if err := WriteFile(filepath.Join(base, "cfg", "key"), []byte("secret")); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("WriteFile through a junction: %v, want ErrRedirectRefused", err)
	}
	if _, err := os.Lstat(filepath.Join(realDir, "key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the key landed through the junction: %v", err)
	}
}

// setOwnerOrSkip makes sid the owner of p, the way a directory another account created looks.
// Setting an owner other than oneself needs SeRestorePrivilege, which an elevated
// administrator holds but has to enable; a host that cannot skips.
func setOwnerOrSkip(t *testing.T, p string, sid *windows.SID) {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Skipf("OpenProcessToken: %v", err)
	}
	defer tok.Close()
	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString("SeRestorePrivilege")
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		t.Skipf("LookupPrivilegeValue: %v", err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil); err != nil {
		t.Skipf("cannot set another owner on this host: %v", err)
	}
}

// Elevated, a write needs every directory on the way closed to everyone else, and outside
// whisper's own tree the guard only judges: the write is refused, the directory's DACL is left
// as it was, and a read is still allowed.
func TestElevatedWriteRefusesADirectoryOthersCanChange(t *testing.T) {
	actElevated(t)
	standInProgramData(t)
	d := longPath(t.TempDir())
	existing := filepath.Join(d, "existing.txt")
	if err := os.WriteFile(existing, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	grantUsersWrite(t, d)
	p := filepath.Join(d, "spool.ndjson")
	if f, err := OpenNoReparse(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND); err == nil {
		f.Close()
		t.Fatal("a write into a directory Users can change must be refused when elevated")
	} else if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("refused for the wrong reason: %v", err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file was created anyway: %v", err)
	}
	if !dirLetsOthersChange(t, d) {
		t.Fatal("a directory outside whisper's tree was re-permissioned")
	}
	f, err := OpenNoReparse(existing, os.O_RDONLY)
	if err != nil {
		t.Fatalf("a read is judged by its final path only: %v", err)
	}
	f.Close()
	if err := WriteFile(filepath.Join(d, "key"), []byte("secret")); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("WriteFile: %v, want ErrRedirectRefused", err)
	}
}

// The by-name operations that follow an open (rotation, removal, a DACL by name, the atomic
// replace) take the same judgement, so they cannot be re-pointed after the open was checked.
func TestElevatedByNameOperationsRefuseADirectoryOthersCanChange(t *testing.T) {
	actElevated(t)
	standInProgramData(t)
	d := longPath(t.TempDir())
	a := filepath.Join(d, "a")
	if err := os.WriteFile(a, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	grantUsersWrite(t, d)
	if err := Remove(a); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("Remove: %v", err)
	}
	if err := Rename(a, filepath.Join(d, "b")); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("Rename: %v", err)
	}
	if err := Harden(a); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("Harden: %v", err)
	}
	if err := WriteFileAtomic(a, []byte("new")); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	assertKept(t, a)
}

func TestHardenRefusesALeafSymlinkWhenElevated(t *testing.T) {
	actElevated(t)
	target := keepFile(t)
	p := filepath.Join(longPath(t.TempDir()), "spool.ndjson")
	symlinkOrSkip(t, target, p)
	if err := Harden(p); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("Harden through a leaf link: %v, want ErrRedirectRefused", err)
	}
}

func TestOpenNoReparseRefusesASecondName(t *testing.T) {
	actElevated(t)
	d := longPath(t.TempDir())
	target := filepath.Join(d, "outside.txt")
	if err := os.WriteFile(target, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "spool.ndjson")
	if err := os.Link(target, p); err != nil {
		t.Skipf("link: %v", err)
	}
	if f, err := OpenNoReparse(p, os.O_WRONLY|os.O_APPEND); err == nil {
		f.Close()
		t.Fatal("a second name for a file must be refused for a write when elevated")
	} else if !errors.Is(err, ErrHardlinkRefused) {
		t.Fatalf("refused for the wrong reason: %v", err)
	}
	assertKept(t, target)
}

func TestOpenNoReparseRefusesAFileAnotherAccountOwns(t *testing.T) {
	actElevated(t)
	p := filepath.Join(longPath(t.TempDir()), "spool.ndjson")
	if err := os.WriteFile(p, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	setOwnerOrSkip(t, p, winUsersSID(t))
	if f, err := OpenNoReparse(p, os.O_WRONLY|os.O_APPEND); err == nil {
		f.Close()
		t.Fatal("a file another account owns must be refused for a write when elevated")
	} else if !errors.Is(err, ErrForeignFileRefused) {
		t.Fatalf("refused for the wrong reason: %v", err)
	}
	assertKept(t, p)
}

// A directory of whisper's own that another account made first is moved aside, with what it
// held, and made again; a plain write (no create) refuses it instead.
func TestEnsureMachineDirSetsASquattedDirectoryAside(t *testing.T) {
	actElevated(t)
	pd := standInProgramData(t)
	grantStockProgramData(t, pd)
	w := filepath.Join(pd, "Whisper")
	if err := os.Mkdir(w, 0o755); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(w, "planted.txt")
	if err := os.WriteFile(planted, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	setOwnerOrSkip(t, w, winUsersSID(t))
	if f, err := OpenNoReparse(filepath.Join(w, "x"), os.O_CREATE|os.O_WRONLY); err == nil {
		f.Close()
		t.Fatal("a write into a squatted directory must be refused")
	}
	if err := EnsureMachineDir(filepath.Join(w, "logs")); err != nil {
		t.Fatalf("EnsureMachineDir should set the squatted directory aside: %v", err)
	}
	ents, _ := os.ReadDir(pd)
	var aside string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "Whisper.untrusted-") {
			aside = filepath.Join(pd, e.Name())
		}
	}
	if aside == "" {
		t.Fatal("the squatted directory was not moved aside")
	}
	assertKept(t, filepath.Join(aside, "planted.txt"))
	if _, err := os.Lstat(planted); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the planted file is still in the new directory: %v", err)
	}
	for _, p := range []string{w, filepath.Join(w, "logs")} {
		if dirLetsOthersChange(t, p) {
			t.Errorf("%s lets an unprivileged account change it", p)
		}
	}
}

// A path spelled with 8.3 short names (a hosted runner's TEMP is C:\Users\RUNNER~1\...) is the
// same directory, not a redirection: an elevated write, rename and removal there all work.
func TestElevatedWritesUnderAShortNamePath(t *testing.T) {
	actElevated(t)
	standInProgramData(t)
	d := t.TempDir() // deliberately not longPath'd
	p := filepath.Join(d, "spool.ndjson")
	if err := WriteFile(p, []byte("x")); err != nil {
		t.Fatalf("WriteFile under %s: %v", d, err)
	}
	if err := Rename(p, p+".1"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := Remove(p + ".1"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := EnsureMachineDir(filepath.Join(d, "a", "b")); err != nil {
		t.Fatalf("EnsureMachineDir: %v", err)
	}
}

// A decoy is created once and never touched by name again, so it may land in a user's own
// directory; every other write, an exclusive one included, still needs the chain closed,
// because its caller goes on to clean up or rename by name.
func TestCreateNewNoReparseNeedsNoClosedChainButOtherWritesDo(t *testing.T) {
	actElevated(t)
	standInProgramData(t)
	d := longPath(t.TempDir())
	grantUsersWrite(t, d)
	f, err := CreateNewNoReparse(filepath.Join(d, "decoy.txt"))
	if err != nil {
		t.Fatalf("CreateNewNoReparse in a user's directory: %v", err)
	}
	f.Close()
	if _, err := CreateNewNoReparse(filepath.Join(d, "decoy.txt")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("a second create of the same name: %v, want ErrExist", err)
	}
	if f, err := OpenNoReparse(filepath.Join(d, "tmp"), os.O_RDWR|os.O_CREATE|os.O_EXCL); err == nil {
		f.Close()
		t.Fatal("an exclusive write a caller may clean up by name must still need the chain closed")
	} else if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("refused for the wrong reason: %v", err)
	}
}

func TestCreateNewNoReparseRefusesAJunctionedParent(t *testing.T) {
	actElevated(t)
	realDir := longPath(t.TempDir())
	base := longPath(t.TempDir())
	junction(t, realDir, filepath.Join(base, "watch"))
	if f, err := CreateNewNoReparse(filepath.Join(base, "watch", "decoy.txt")); err == nil {
		f.Close()
		t.Fatal("a decoy create through a junctioned directory must be refused")
	}
	if _, err := os.Lstat(filepath.Join(realDir, "decoy.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the decoy landed through the junction: %v", err)
	}
}
