// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// elevated_files_windows_test.go is root_files_unix_test.go for an elevated `whisper enroll`,
// `connect` or `run`: the key, agent and bound files sit in a profile the unelevated half of the
// same account controls, so a junction there must not hand the elevated process a file only
// administrators may read, and a file another account owns is not believed. A refusal of the key
// file is reported rather than passed over.

const elevatedSecret = "secret-of-an-administrator\nbound_at=x\n"

func writeAll(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"agent", "key", "bound"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(elevatedSecret), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func assertNothingRead(t *testing.T, what, dir string) {
	t.Helper()
	if got := ReadAgentFile(filepath.Join(dir, "agent")); got != "" {
		t.Fatalf("%s: the agent file was read while elevated: %q", what, got)
	}
	if _, ok := ReadBoundFile(filepath.Join(dir, "bound")); ok {
		t.Fatalf("%s: the bound file was read while elevated", what)
	}
	// A refusal is not "absent". The checked forms the acting callers use report it,
	// naming the file and why, and never its content.
	for _, c := range []struct {
		name string
		err  error
	}{
		{"agent", func() error { _, err := ReadAgentFileChecked(filepath.Join(dir, "agent")); return err }()},
		{"bound", func() error { _, _, err := ReadBoundFileChecked(filepath.Join(dir, "bound")); return err }()},
	} {
		if c.err == nil {
			t.Fatalf("%s: the refused %s file read as absent", what, c.name)
		}
		if !strings.Contains(c.err.Error(), filepath.Join(dir, c.name)) || !strings.Contains(c.err.Error(), "while elevated") {
			t.Fatalf("%s: the %s refusal should name the file and say why: %v", what, c.name, c.err)
		}
		if strings.Contains(c.err.Error(), "secret-of-an-administrator") {
			t.Fatalf("%s: the %s refusal carries the file's content: %v", what, c.name, c.err)
		}
	}
	if _, st, err := ReadBoundFileStrict(filepath.Join(dir, "bound")); st != BoundRefused || err == nil {
		t.Fatalf("%s: the strict read of a refused marker is %v (%v), want BoundRefused", what, st, err)
	}
	c, err := ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(dir, "key"), AllowFile: true})
	if err == nil {
		t.Fatalf("%s: the key file was read while elevated: %+v", what, c)
	}
	if strings.Contains(err.Error(), "secret-of-an-administrator") {
		t.Fatalf("%s: the refusal carries the file's content: %v", what, err)
	}
	if !strings.Contains(err.Error(), "while elevated") {
		t.Fatalf("%s: the refusal should say why: %v", what, err)
	}
}

func TestElevatedReadsTheAccountsOwnFiles(t *testing.T) {
	secfile.ActElevatedForTest(t)
	dir := filepath.Join(t.TempDir(), ".config", "whisper")
	writeAll(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "agent"), []byte("db-01\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte("k-real\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ReadAgentFile(filepath.Join(dir, "agent")); got != "db-01" {
		t.Fatalf("agent %q", got)
	}
	c, err := ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(dir, "key"), AllowFile: true})
	if err != nil || c.Value != "k-real" {
		t.Fatalf("key %+v err %v", c, err)
	}
	// A missing agent or bound file is still "absent", not a refusal.
	if v, err := ReadAgentFileChecked(filepath.Join(dir, "absent", "agent")); v != "" || err != nil {
		t.Fatalf("a missing agent file: %q %v", v, err)
	}
	if _, ok, err := ReadBoundFileChecked(filepath.Join(dir, "absent", "bound")); ok || err != nil {
		t.Fatalf("a missing bound file: ok=%v %v", ok, err)
	}
	if _, st, err := ReadBoundFileStrict(filepath.Join(dir, "absent", "bound")); st != BoundAbsent || err != nil {
		t.Fatalf("a missing bound file, strict: %v %v", st, err)
	}
	// A missing key file is still "no key here", not a refusal.
	if _, err := ResolveCredential(KeyLadderOptions{KeyFile: filepath.Join(dir, "absent", "key"), AllowFile: true}); err != nil &&
		strings.Contains(err.Error(), "while elevated") {
		t.Fatalf("a missing key file was reported as refused: %v", err)
	}
}

func TestElevatedNeverReadsThroughAJunctionedParentOrGrandparent(t *testing.T) {
	for _, depth := range []int{1, 2} {
		realDir := t.TempDir()
		home := t.TempDir()
		var dir string
		if depth == 1 {
			writeAll(t, realDir)
			if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
				t.Fatal(err)
			}
			dir = filepath.Join(home, ".config", "whisper")
			testenv.Junction(t, realDir, dir)
		} else {
			writeAll(t, filepath.Join(realDir, "whisper"))
			testenv.Junction(t, realDir, filepath.Join(home, ".config"))
			dir = filepath.Join(home, ".config", "whisper")
		}
		// The control: not elevated, the user's own junction is followed as usual.
		secfile.ActUnelevatedForTest(t)
		if got := ReadAgentFile(filepath.Join(dir, "agent")); got == "" {
			t.Fatalf("depth %d control, not elevated: the agent file did not read", depth)
		}
		secfile.ActElevatedForTest(t)
		assertNothingRead(t, fmt.Sprintf("junction depth %d", depth), dir)
	}
}

func TestElevatedNeverBelievesFilesAnotherAccountOwns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "whisper")
	writeAll(t, dir)
	for _, n := range []string{"agent", "key", "bound"} {
		testenv.SetOwnerOrSkip(t, filepath.Join(dir, n), testenv.UsersSID(t))
	}
	secfile.ActElevatedForTest(t)
	assertNothingRead(t, "files Users owns", dir)
}

func TestElevatedNeverReadsFromADirectoryOthersCanChange(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "whisper")
	writeAll(t, dir)
	testenv.GrantUsersFullControl(t, dir)
	secfile.ActElevatedForTest(t)
	assertNothingRead(t, "a directory Users can change", dir)
}
