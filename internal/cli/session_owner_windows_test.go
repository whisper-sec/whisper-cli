// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestHardenSessionsDirSetsAProtectedDACL: after hardening, the directory's DACL is
// protected (no inherited entries) and names exactly the SIDs sessionsDirSDDL chose.
func TestHardenSessionsDirSetsAProtectedDACL(t *testing.T) {
	for _, machine := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "sessions")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := hardenSessionsDir(dir, machine); err != nil {
			t.Fatalf("machine=%v: harden: %v", machine, err)
		}
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		ctl, _, err := sd.Control()
		if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("machine=%v: the DACL must be protected, control=%#x err=%v", machine, ctl, err)
		}
		got := sd.String()
		if strings.Contains(got, "ID;") { // an inherited ACE
			t.Fatalf("machine=%v: inherited entries survived: %s", machine, got)
		}
		if machine && (!strings.Contains(got, ";;;BU)") || !strings.Contains(got, ";;;BA)")) {
			t.Fatalf("machine registry DACL missing Administrators or Users read: %s", got)
		}
		if !machine && strings.Contains(got, ";;;BU)") {
			t.Fatalf("a login's registry must not grant Users anything: %s", got)
		}
	}
}

// TestRecordOwnedByTheCallerIsTrustedAndTheRuleRefusesStrangers: a record this user wrote reads;
// the SID rule refuses an owner that is none of system, administrators, caller or directory owner.
func TestRecordOwnedByTheCallerIsTrustedAndTheRuleRefusesStrangers(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rec.json")
	if err := os.WriteFile(p, []byte(`{"addr":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, ok := readTrustedRecord(dir, p); !ok || string(b) != `{"addr":"x"}` {
		t.Fatalf("the caller's own record must read: ok=%v %q", ok, b)
	}
	stranger, err := windows.StringToSid("S-1-5-21-111-222-333-4444")
	if err != nil {
		t.Fatal(err)
	}
	if windowsOwnerTrusted(stranger, currentUserSID(), nil) {
		t.Fatal("a stranger's record must not be trusted")
	}
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if !windowsOwnerTrusted(system, nil, nil) {
		t.Fatal("the service's (LocalSystem) record is trusted")
	}
	if windowsOwnerTrusted(nil, currentUserSID(), nil) {
		t.Fatal("an unreadable owner is never trusted")
	}
}

// TestRecordIsJudgedOnTheHandleItIsReadFrom: a link at the record's name is never read, whatever
// its target holds, and the owner the rule judges is read from the open handle: the caller's own
// record still reads through that path.
func TestRecordIsJudgedOnTheHandleItIsReadFrom(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(real, []byte(`{"addr":"planted"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "rec.json")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("cannot create a symlink on this runner: %v", err)
	}
	if b, ok := readTrustedRecord(dir, link); ok {
		t.Fatalf("a record reached through a link was read: %q", b)
	}
	own := filepath.Join(dir, "own.json")
	if err := os.WriteFile(own, []byte(`{"addr":"mine"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(own)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if sid, err := handleOwnerSID(windows.Handle(f.Fd())); err != nil || !windowsOwnerTrusted(sid, currentUserSID(), nil) {
		t.Fatalf("the handle's owner %v (err %v) should be the caller", sid, err)
	}
	if b, ok := readTrustedRecord(dir, own); !ok || string(b) != `{"addr":"mine"}` {
		t.Fatalf("the caller's own record must read: ok=%v %q", ok, b)
	}
}

// TestPidAliveIsFalseForAnExitedChildWhoseHandleIsHeld: a handle held by someone
// other than the parent (here the test, standing in for an antivirus scanner or a job-object
// monitor) keeps the exited child's process object and its pid alive, so OpenProcess on it
// still succeeds. pidAlive must still read it as dead.
func TestPidAliveIsFalseForAnExitedChildWhoseHandleIsHeld(t *testing.T) {
	pid := deadPID(t) // pinned: deadPID holds a handle until the test ends
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("control: OpenProcess on exited pid %d failed (%v), so the pin is not held", pid, err)
	}
	_ = windows.CloseHandle(h)
	if pidAlive(pid) {
		t.Fatalf("pid %d exited but reads as alive while a handle to it is held", pid)
	}
	if !pidAlive(os.Getpid()) {
		t.Fatal("the current process reads as dead")
	}
}
