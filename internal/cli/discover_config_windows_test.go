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

	"github.com/whisper-sec/whisper-cli/internal/projcfg"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// discover_config_windows_test.go: an elevated connect or run without --config searches upward
// for .whisper\config, and that search stops at the first directory somebody else could have
// arranged, as the root search does on unix.

func plantConfig(t *testing.T, root, agent string) {
	t.Helper()
	p := projcfg.PathsFor(root)
	if err := os.MkdirAll(p.WhisperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ConfigFile, []byte(`{"agent":"`+agent+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestElevatedConfigSearchStopsAtADirectoryOthersCanAddTo(t *testing.T) {
	shared := t.TempDir()
	plantConfig(t, shared, "planted")
	work := filepath.Join(shared, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	// Users may create entries in shared itself (as on C:\), not in what it already holds.
	testenv.GrantUsers(t, shared, windows.FILE_APPEND_DATA|windows.FILE_WRITE_DATA, windows.NO_INHERITANCE)
	t.Chdir(work)

	// The control: not elevated, the search walks up and finds the config.
	secfile.ActUnelevatedForTest(t)
	if _, cfg, err := discoverProjectConfig(); err != nil || cfg.Agent != "planted" {
		t.Fatalf("control, not elevated: cfg %+v err %v", cfg, err)
	}

	secfile.ActElevatedForTest(t)
	_, cfg, err := discoverProjectConfig()
	if err == nil {
		t.Fatalf("an elevated search adopted a config from a directory Users can add to: %+v", cfg)
	}
	if !strings.Contains(err.Error(), filepath.Base(shared)) {
		t.Fatalf("the refusal should name where the search stopped (%s): %v", shared, err)
	}
}

func TestElevatedConfigSearchStopsAtADirectoryAnotherAccountOwns(t *testing.T) {
	foreign := t.TempDir()
	plantConfig(t, foreign, "planted")
	work := filepath.Join(foreign, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.SetOwnerOrSkip(t, foreign, testenv.UsersSID(t))
	t.Chdir(work)
	secfile.ActElevatedForTest(t)
	if _, cfg, err := discoverProjectConfig(); err == nil {
		t.Fatalf("an elevated search adopted a config from a directory Users owns: %+v", cfg)
	}
}

func TestElevatedConfigSearchFindsTheAccountsOwnProject(t *testing.T) {
	root := t.TempDir()
	plantConfig(t, root, "mine")
	sub := filepath.Join(root, "src")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(sub)
	secfile.ActElevatedForTest(t)
	got, cfg, err := discoverProjectConfig()
	if err != nil || cfg.Agent != "mine" {
		t.Fatalf("root %q cfg %+v err %v", got, cfg, err)
	}
}
