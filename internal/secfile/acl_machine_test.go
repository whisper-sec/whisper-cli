// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package secfile

import "testing"

// acl_machine_test.go covers the pure half of the elevated-writer guard on every platform: which aces
// let someone change a directory, which reparse tags redirect a name, and when a handle's final
// path is the path that was asked for.

func TestJudgeChangeACE(t *testing.T) {
	cases := []struct {
		typ  byte
		mask uint32
		want ACEJudgment
	}{
		{aceTypeDenied, 0xFFFFFFFF, ACEHarmless},
		{aceTypeAllowed, 0x001200a9, ACEHarmless},       // read and execute
		{aceTypeAllowed, 0x00000002, ACENeedsPrincipal}, // add a file
		{aceTypeAllowed, 0x00000004, ACENeedsPrincipal}, // add a subdirectory, how a junction is planted
		{aceTypeAllowed, 0x00000040, ACENeedsPrincipal}, // delete a child
		{aceTypeAllowed, 0x00040000, ACENeedsPrincipal}, // WRITE_DAC
		{aceTypeAllowed, 0x10000000, ACENeedsPrincipal}, // GENERIC_ALL
		{9, 0x00000001, ACEUnjudgeable},                 // a callback ace
	}
	for _, c := range cases {
		if got := JudgeChangeACE(c.typ, c.mask); got != c.want {
			t.Errorf("JudgeChangeACE(%d, %#x) = %d, want %d", c.typ, c.mask, got, c.want)
		}
	}
}

func TestIsNameSurrogate(t *testing.T) {
	for tag, want := range map[uint32]bool{
		0xA000000C: true,  // symlink
		0xA0000003: true,  // junction (mount point)
		0x8000001B: false, // AppExecLink is not a name surrogate
		0x9000001A: false, // cloud files placeholder
		0x80000013: false, // deduplication
	} {
		if got := isNameSurrogate(tag); got != want {
			t.Errorf("isNameSurrogate(%#x) = %v, want %v", tag, got, want)
		}
	}
}

func TestSameFinalPath(t *testing.T) {
	cases := []struct {
		final, want string
		same        bool
	}{
		{`\\?\C:\ProgramData\Whisper\sensor.json`, `C:\ProgramData\Whisper\sensor.json`, true},
		{`\\?\C:\ProgramData\Whisper\sensor.json`, `c:\programdata\whisper\SENSOR.JSON`, true},
		{`\\?\C:\ProgramData\Whisper\`, `C:\ProgramData\Whisper`, true},
		{`\\?\UNC\srv\share\x`, `\\srv\share\x`, true},
		{`C:/ProgramData/Whisper`, `C:\ProgramData\Whisper`, true},
		{`\\?\C:\Windows\System32\drivers\etc\hosts`, `C:\ProgramData\Whisper\sensor.json`, false},
		{`\\?\C:\ProgramData\Whisper2\sensor.json`, `C:\ProgramData\Whisper\sensor.json`, false},
		{`\\?\D:\ProgramData\Whisper`, `C:\ProgramData\Whisper`, false},
	}
	for _, c := range cases {
		if got := sameFinalPath(c.final, c.want); got != c.same {
			t.Errorf("sameFinalPath(%q, %q) = %v, want %v", c.final, c.want, got, c.same)
		}
	}
}

// An inherit-only ace is a template for children and grants nothing on the directory carrying
// it: the volume root's "Authenticated Users: modify, subfolders only" must not read as letting
// them change the root itself.
func TestJudgeRightsACESkipsInheritOnly(t *testing.T) {
	const modify = 0x001301bf
	if got := JudgeRightsACE(aceTypeAllowed, aceInheritOnly|0x03, modify, ReplaceMask); got != ACEHarmless {
		t.Fatalf("inherit-only modify: %v, want harmless", got)
	}
	if got := JudgeRightsACE(aceTypeAllowed, 0x03, modify, ReplaceMask); got != ACENeedsPrincipal {
		t.Fatalf("effective modify: %v, want needs-principal", got)
	}
	if got := JudgeRightsACE(aceTypeDenied, 0, modify, ReplaceMask); got != ACEHarmless {
		t.Fatalf("deny: %v", got)
	}
	if got := JudgeRightsACE(0x09, 0, modify, ReplaceMask); got != ACEUnjudgeable {
		t.Fatalf("callback allow: %v, want unjudgeable", got)
	}
}

// Adding an entry is what the volume root and %ProgramData% grant every user; it cannot move an
// existing one, so it is outside ReplaceMask and inside ChangeMask.
func TestReplaceMaskLeavesAddingOut(t *testing.T) {
	const addFile, addSubdir = 0x2, 0x4
	for _, m := range []uint32{addFile, addSubdir, addFile | addSubdir, 0x40000000} {
		if JudgeRightsACE(aceTypeAllowed, 0, m, ReplaceMask) != ACEHarmless {
			t.Errorf("mask %#x counted as replacing an existing entry", m)
		}
		if JudgeRightsACE(aceTypeAllowed, 0, m, ChangeMask) != ACENeedsPrincipal {
			t.Errorf("mask %#x not counted as changing the directory", m)
		}
	}
	for _, m := range []uint32{0x40, 0x10000, 0x40000, 0x80000, 0x10000000} {
		if JudgeRightsACE(aceTypeAllowed, 0, m, ReplaceMask) != ACENeedsPrincipal {
			t.Errorf("mask %#x not counted as replacing an existing entry", m)
		}
	}
}

func TestChainMask(t *testing.T) {
	if ChainMask(false, false) != ReplaceMask {
		t.Error("an ancestor outside whisper's tree only has to keep its entries")
	}
	if ChainMask(true, false) != ChangeMask || ChainMask(false, true) != ChangeMask {
		t.Error("the directory written in, and whisper's own, must be closed to new entries")
	}
}

func TestDecideChainDir(t *testing.T) {
	cases := []struct {
		name                                       string
		ours, created, create, link, owner, others bool
		want                                       DirAction
	}{
		{"locked ancestor", false, false, false, false, true, false, DirKeep},
		{"ours, loose, tightened", true, false, false, false, true, true, DirTighten},
		{"made by this walk outside, tightened", false, true, true, false, true, true, DirTighten},
		{"someone else's, outside: refused", false, false, true, false, false, false, DirRefuseOwner},
		{"loose, outside: refused, never re-permissioned", false, false, true, false, true, true, DirRefuseChange},
		{"link outside: refused", false, false, true, true, true, false, DirRefuseLink},
		{"our name squatted, create: set aside", true, false, true, false, false, false, DirSetAside},
		{"our name squatted with a link, create: set aside", true, false, true, true, false, false, DirSetAside},
		{"our name squatted, plain write: refused", true, false, false, false, false, false, DirRefuseOwner},
		{"admin's own link at our name: refused, never moved", true, false, true, true, true, false, DirRefuseLink},
	}
	for _, c := range cases {
		if got := DecideChainDir(c.ours, c.created, c.create, c.link, c.owner, c.others); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
