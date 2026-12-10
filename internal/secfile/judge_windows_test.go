// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package secfile

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// judge_windows_test.go pins the two real-path cases a hosted runner exposed: the system's own
// binaries are second names of their WinSxS copies, and a temporary directory is given with an
// 8.3 short name (C:\Users\RUNNER~1). Both must be accepted, and a link must still be refused.

// lockedDirAtRoot makes a directory at the volume root that only SYSTEM and Administrators own
// and can change, the shape of a Program Files folder, and returns its path.
func lockedDirAtRoot(t *testing.T) string {
	t.Helper()
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Skip(err)
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	dir := filepath.VolumeName(sys) + `\whisper-judge-` + hex.EncodeToString(b[:])
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("cannot make a directory at the volume root: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Skipf("cannot lock %s: %v", dir, err)
	}
	setOwnerOrSkip(t, dir, mustSID(t, windows.WinBuiltinAdministratorsSid))
	return dir
}

func TestJudgeServiceExecutableAcceptsTheSystemsOwnBinary(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Skip(err)
	}
	p := filepath.Join(sys, "cmd.exe")
	if _, err := os.Stat(p); err != nil {
		t.Skip(err)
	}
	if err := JudgeServiceExecutable(p); err != nil {
		t.Fatalf("%s is TrustedInstaller's own, in a directory nobody else can change: %v", p, err)
	}
}

func TestJudgeServiceExecutableAcceptsASecondNameAndRefusesALink(t *testing.T) {
	dir := lockedDirAtRoot(t)
	exe := filepath.Join(dir, "whisper.exe")
	if err := os.WriteFile(exe, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	setOwnerOrSkip(t, exe, mustSID(t, windows.WinBuiltinAdministratorsSid))
	if err := JudgeServiceExecutable(exe); err != nil {
		t.Fatalf("an administrators' binary in a locked directory: %v", err)
	}

	second := filepath.Join(dir, "whisper-2.exe")
	if err := os.Link(exe, second); err != nil {
		t.Skipf("link: %v", err)
	}
	if err := JudgeServiceExecutable(second); err != nil {
		t.Fatalf("a second name shares the file's owner and DACL, both trusted here: %v", err)
	}

	link := filepath.Join(dir, "linked.exe")
	symlinkOrSkip(t, exe, link)
	if err := JudgeServiceExecutable(link); err == nil {
		t.Fatal("a symlink at the leaf must be refused")
	}

	j := filepath.Join(dir, "j")
	junction(t, dir, j)
	if err := JudgeServiceExecutable(filepath.Join(j, "whisper.exe")); err == nil {
		t.Fatal("a junction above the file must be refused")
	}
}

// shortPathOrSkip is the 8.3 short spelling of an existing path, or a skip where the volume
// keeps no short names.
func shortPathOrSkip(t *testing.T, p string) string {
	t.Helper()
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetShortPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) >= len(buf) {
		t.Skipf("no short name for %s: %v", p, err)
	}
	s := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(s, longPath(p)) {
		t.Skipf("%s has no 8.3 short spelling on this volume", p)
	}
	return s
}

// The default-owner case again, with %ProgramData% and the file both spelled by a short name,
// as a hosted runner's t.TempDir() is: the file the account owns in a locked directory of
// whisper's own is given to Administrators and read, not refused because the two spellings of
// one directory failed to compare.
func TestAccountOwnedFileIsReownedWhenThePathUsesAShortName(t *testing.T) {
	me := CurrentUserSID()
	if me == nil || me.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("the test account is SYSTEM, which has no default-owner case")
	}
	actElevated(t)
	// A long-named directory under the temp dir, so the short spelling differs from it.
	long := filepath.Join(longPath(t.TempDir()), "a directory with a long name")
	if err := os.Mkdir(long, 0o755); err != nil {
		t.Fatal(err)
	}
	pd := shortPathOrSkip(t, long)
	StandInProgramDataForTest(t, pd)
	w := filepath.Join(pd, "Whisper")
	if err := EnsureMachineDir(w); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(w, "sensor.json")
	if err := os.WriteFile(cfg, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	setOwnerOrSkip(t, cfg, me)
	b, err := ReadFileTrusted(cfg)
	if err != nil || string(b) != keepBody {
		t.Fatalf("the administrator's own file, reached by a short name: %q %v", b, err)
	}
	assertOwner(t, cfg, windows.WinBuiltinAdministratorsSid)
}
