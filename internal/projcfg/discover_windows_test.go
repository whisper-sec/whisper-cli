// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package projcfg

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// discover_windows_test.go: elevated or as LocalSystem, a project config is adopted only from
// a directory nobody else can arrange, and only read through secfile's closed chain.

const plantedConfig = `{"agent":"planted"}`

func writeConfig(t *testing.T, root string) Paths {
	t.Helper()
	p := PathsFor(root)
	if err := os.MkdirAll(p.WhisperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ConfigFile, []byte(plantedConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestElevatedRootMayTrustDir(t *testing.T) {
	secfile.ActElevatedForTest(t)
	own := t.TempDir()
	if !RootMayTrustDir(own) {
		t.Fatalf("%s: a directory only this account can change must be trusted", own)
	}
	shared := t.TempDir()
	testenv.GrantUsers(t, shared, windows.FILE_APPEND_DATA, windows.NO_INHERITANCE)
	if RootMayTrustDir(shared) {
		t.Fatal("a directory where Users may create .whisper must not be trusted")
	}
	foreign := t.TempDir()
	testenv.SetOwnerOrSkip(t, foreign, testenv.UsersSID(t))
	if RootMayTrustDir(foreign) {
		t.Fatal("a directory another principal owns must not be trusted")
	}
	link := filepath.Join(t.TempDir(), "j")
	testenv.Junction(t, own, link)
	if RootMayTrustDir(link) {
		t.Fatal("a junction must not be trusted")
	}
	if RootMayTrustDir(`C:\`) {
		t.Fatal(`the volume root must not be trusted: any user may create C:\.whisper`)
	}
}

func TestElevatedLoadRefusesAConfigAnotherAccountOwns(t *testing.T) {
	p := writeConfig(t, t.TempDir())
	testenv.SetOwnerOrSkip(t, p.ConfigFile, testenv.UsersSID(t))
	// The control: not elevated, the same file loads.
	secfile.ActUnelevatedForTest(t)
	if cfg, err := Load(p); err != nil || cfg == nil || cfg.Agent != "planted" {
		t.Fatalf("control, not elevated: %+v %v", cfg, err)
	}
	secfile.ActElevatedForTest(t)
	if cfg, err := Load(p); err == nil {
		t.Fatalf("an elevated Load adopted a config Users owns: %+v", cfg)
	}
}

func TestElevatedLoadRefusesAJunctionedParentAndGrandparent(t *testing.T) {
	secfile.ActElevatedForTest(t)
	// Parent: .whisper itself is a junction to a directory holding a config.
	realWhisper := t.TempDir()
	if err := os.WriteFile(filepath.Join(realWhisper, "config"), []byte(plantedConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	testenv.Junction(t, realWhisper, filepath.Join(root, Dir))
	if cfg, err := Load(PathsFor(root)); err == nil {
		t.Fatalf("a config under a junctioned .whisper was adopted: %+v", cfg)
	}
	// Grandparent: the project itself is reached through a junction.
	realProject := t.TempDir()
	writeConfig(t, realProject)
	base := t.TempDir()
	testenv.Junction(t, realProject, filepath.Join(base, "proj"))
	if cfg, err := Load(PathsFor(filepath.Join(base, "proj"))); err == nil {
		t.Fatalf("a config in a junctioned project was adopted: %+v", cfg)
	}
}

// A missing config is still "no config" when elevated, not an error.
func TestElevatedLoadOfAMissingConfigIsNil(t *testing.T) {
	secfile.ActElevatedForTest(t)
	if cfg, err := Load(PathsFor(t.TempDir())); err != nil || cfg != nil {
		t.Fatalf("got %+v, %v; want nil, nil", cfg, err)
	}
}
