// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package testenv

import (
	"os/exec"
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

// winacl_windows.go builds the untrusted shapes the elevated-read tests need on a real Windows
// host: a junction, an object another principal owns, and a directory BUILTIN\Users can change.
// They are here rather than in each package's tests so every package arranges them the same way.

// Junction makes link a directory junction to target, or skips the test on a host that cannot.
func Junction(t *testing.T, target, link string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
}

// UsersSID is BUILTIN\Users, the principal the tests make an owner or grant rights to when they
// need "another account".
func UsersSID(t *testing.T) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("Users SID: %v", err)
	}
	return sid
}

// SetOwnerOrSkip makes sid the owner of p, the way a file or directory another account created
// looks. Setting an owner other than oneself needs SeRestorePrivilege, which an elevated
// administrator holds but has to enable; a host that cannot skips.
func SetOwnerOrSkip(t *testing.T, p string, sid *windows.SID) {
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

// GrantUsers adds an ACE giving BUILTIN\Users mask on p, with inheritance.
func GrantUsers(t *testing.T, p string, mask windows.ACCESS_MASK, inheritance uint32) {
	t.Helper()
	users := UsersSID(t)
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
}

// GrantUsersFullControl lets BUILTIN\Users do anything to p and what it holds: a directory any
// user can change.
func GrantUsersFullControl(t *testing.T, p string) {
	t.Helper()
	GrantUsers(t, p, windows.GENERIC_ALL, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}
