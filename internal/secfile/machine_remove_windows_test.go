// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// machine_remove_windows_test.go: an elevated removal of a tree under %ProgramData% (the
// sensor's state at `service uninstall`) takes the tree down entry by entry through handles,
// deletes a junction inside it as the junction and never enters it, refuses a tree reached
// through a junction, and an elevated read of a machine config refuses a file it cannot trust.

// machineTree makes <pd>\Whisper\sensor\state with a file, a read-only file and a subdirectory
// holding a file, all through the guard, as the service would have.
func machineTree(t *testing.T) (pd, state string) {
	t.Helper()
	actElevated(t)
	pd = standInProgramData(t)
	grantStockProgramData(t, pd)
	state = filepath.Join(pd, "Whisper", "sensor", "state")
	if err := EnsureMachineDir(filepath.Join(state, "sub")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(state, "ledger.json"), filepath.Join(state, "sub", "journal.json")} {
		if err := WriteMachineFile(p, []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	ro := filepath.Join(state, "readonly.json")
	if err := WriteMachineFile(ro, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o444); err != nil {
		t.Fatal(err)
	}
	return pd, state
}

func TestRemoveTreeNoReparseRemovesTheTree(t *testing.T) {
	pd, state := machineTree(t)
	if err := RemoveTreeNoReparse(state); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the tree is still there: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(pd, "Whisper", "sensor")); err != nil || !fi.IsDir() {
		t.Fatalf("the directory above the tree went with it: %v", err)
	}
	if err := RemoveTreeNoReparse(state); err != nil {
		t.Fatalf("removing a tree that is already gone: %v", err)
	}
}

// A junction inside the tree is deleted as a junction: what it points at is never entered.
func TestRemoveTreeNoReparseNeverEntersAJunction(t *testing.T) {
	_, state := machineTree(t)
	outside := keepFile(t)
	junction(t, filepath.Dir(outside), filepath.Join(state, "sub", "elsewhere"))
	if err := RemoveTreeNoReparse(state); err != nil {
		t.Fatal(err)
	}
	assertKept(t, outside)
	if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the tree is still there: %v", err)
	}
}

// A file symlink inside the tree is deleted as the link; its target stays.
func TestRemoveTreeNoReparseDeletesALinkNotItsTarget(t *testing.T) {
	_, state := machineTree(t)
	outside := keepFile(t)
	symlinkOrSkip(t, outside, filepath.Join(state, "linked.json"))
	if err := RemoveTreeNoReparse(state); err != nil {
		t.Fatal(err)
	}
	assertKept(t, outside)
}

// A tree reached through a junction above it is never entered. In a directory of whisper's own
// that is already closed, the junction can only be an administrator's, and the removal is refused
// with it named. In one still open to other accounts, closing it first sets every link in it aside,
// the junction included, so the removal finds nothing to remove. Nothing behind the junction goes
// either way.
func TestRemoveTreeNoReparseRefusesAJunctionedParent(t *testing.T) {
	t.Run("in a closed directory", func(t *testing.T) {
		actElevated(t)
		pd := standInProgramData(t)
		grantStockProgramData(t, pd)
		outside := keepFile(t)
		if err := EnsureMachineDir(filepath.Join(pd, "Whisper")); err != nil {
			t.Fatal(err)
		}
		junction(t, filepath.Dir(outside), filepath.Join(pd, "Whisper", "sensor"))
		err := RemoveTreeNoReparse(filepath.Join(pd, "Whisper", "sensor", "state"))
		if !errors.Is(err, ErrRedirectRefused) {
			t.Fatalf("removal through a junction: %v, want ErrRedirectRefused", err)
		}
		err = RemoveTreeNoReparse(filepath.Join(pd, "Whisper", "sensor", filepath.Base(outside)))
		if !errors.Is(err, ErrRedirectRefused) {
			t.Fatalf("removal of a file through a junction: %v, want ErrRedirectRefused", err)
		}
		assertKept(t, outside)
	})
	t.Run("in a directory still open to others", func(t *testing.T) {
		actElevated(t)
		pd := standInProgramData(t)
		grantStockProgramData(t, pd)
		outside := keepFile(t)
		if err := os.Mkdir(filepath.Join(pd, "Whisper"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Owned by SYSTEM, so what this exercises is the sweep of a directory that was open, not
		// the owner rule: the test account's own SID is not a trusted owner here.
		setOwnerOrSkip(t, filepath.Join(pd, "Whisper"), mustSID(t, windows.WinLocalSystemSid))
		junction(t, filepath.Dir(outside), filepath.Join(pd, "Whisper", "sensor"))
		if err := RemoveTreeNoReparse(filepath.Join(pd, "Whisper", "sensor", filepath.Base(outside))); err != nil {
			t.Fatalf("removal under a junction swept aside: %v", err)
		}
		assertKept(t, outside)
		if _, err := os.Lstat(filepath.Join(pd, "Whisper", "sensor")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the junction is still at its name: %v", err)
		}
		ents, _ := os.ReadDir(filepath.Join(pd, "Whisper"))
		aside := false
		for _, e := range ents {
			aside = aside || strings.HasPrefix(e.Name(), "sensor.untrusted-")
		}
		if !aside {
			t.Fatalf("the junction was not set aside: %v", ents)
		}
	})
}

func TestRemoveTreeNoReparseIsRemoveAllWhenNotElevated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tree")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTreeNoReparse(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the tree is still there: %v", err)
	}
}

func TestReadMachineFileReadsTheServicesOwnConfig(t *testing.T) {
	pd, _ := machineTree(t)
	p := filepath.Join(pd, "Whisper", "sensor.json")
	if err := WriteMachineFile(p, []byte(`{"sensor":{}}`)); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadMachineFile(p); err != nil || string(b) != `{"sensor":{}}` {
		t.Fatalf("ReadMachineFile = %q, %v", b, err)
	}
}

// A config reached through a junction, or a file another account owns, is not the machine's.
func TestReadMachineFileRefusesWhatItCannotTrust(t *testing.T) {
	t.Run("junctioned parent", func(t *testing.T) {
		actElevated(t)
		pd := standInProgramData(t)
		grantStockProgramData(t, pd)
		elsewhere := longPath(t.TempDir())
		if err := os.WriteFile(filepath.Join(elsewhere, "sensor.json"), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
		junction(t, elsewhere, filepath.Join(pd, "Whisper"))
		if _, err := ReadMachineFile(filepath.Join(pd, "Whisper", "sensor.json")); err == nil {
			t.Fatal("a config read through a junction was trusted")
		}
	})
	t.Run("a second name", func(t *testing.T) {
		pd, _ := machineTree(t)
		p := filepath.Join(pd, "Whisper", "sensor.json")
		if err := WriteMachineFile(p, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(p, filepath.Join(pd, "Whisper", "other.json")); err != nil {
			t.Skipf("link: %v", err)
		}
		if _, err := ReadMachineFile(p); !errors.Is(err, ErrHardlinkRefused) {
			t.Fatalf("ReadMachineFile of a file with two names: %v, want ErrHardlinkRefused", err)
		}
	})
}
