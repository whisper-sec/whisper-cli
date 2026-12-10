// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/projcfg"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// root_record_links_unix_test.go runs two of the records a root process keeps in a tree a user
// owns as REAL root, with the tree handed to another account the way a user's home or project
// is: the connect refusal under a HOME that sudo kept, and the connect daemon's pidfile in a
// project's .whisper. Neither may follow a link the owner planted at the file or at the
// directory above it. root_home_files_unix_test.go pins the same rules through secfile's seam
// on every unprivileged leg; these prove them against the kernel's real root, where the seam
// cannot stand in for what root may open.

// otherUID and otherGID are nobody's, the account the trees below are handed to.
const otherUID, otherGID = 65534, 65534

func needRealRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs real root; the seam versions in root_home_files_unix_test.go run unprivileged")
	}
}

// giveAway hands every path to the other account, link or not, so the tree reads as theirs.
func giveAway(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.Lchown(p, otherUID, otherGID); err != nil {
			t.Fatal(err)
		}
	}
}

// rootKeptFile is a file only root may write, for a link to aim at.
func rootKeptFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "root-only")
	if err := os.WriteFile(p, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// noSudo clears the sudo login, as for the root connection service, which no sudo started.
func noSudo(t *testing.T) {
	t.Helper()
	for _, k := range []string{"SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

// writeRefusalUnderHome points the refusal record at HOME, as production does, and writes one.
func writeRefusalUnderHome(t *testing.T) {
	t.Helper()
	saved := connectRefusalFile
	connectRefusalFile = func() string {
		return filepath.Join(os.Getenv("HOME"), ".config", "whisper", "connect-refusal.json")
	}
	t.Cleanup(func() { connectRefusalFile = saved })
	writeConnectRefusal(connectRefusal{Reason: "refused for the test"})
}

// A sudo that kept HOME runs a failed connect: the refusal record is not written through a link
// at its name, and not into a directory a link at ~/.config/whisper points at.
func TestRealRootConnectRefusalFollowsNoLink(t *testing.T) {
	needRealRoot(t)
	t.Setenv("SUDO_USER", "nobody")
	t.Setenv("SUDO_UID", "65534")
	t.Setenv("SUDO_GID", "65534")

	t.Run("leaf", func(t *testing.T) {
		home := testenv.HermeticHome(t)
		dir := filepath.Join(home, ".config", "whisper")
		mustMkdir(t, dir)
		target := rootKeptFile(t)
		link := filepath.Join(dir, "connect-refusal.json")
		mustSymlink(t, target, link)
		giveAway(t, home, filepath.Join(home, ".config"), dir, link)

		writeRefusalUnderHome(t)

		assertKept(t, target)
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("the planted link was replaced or removed rather than refused (%v, %v)", fi, err)
		}
	})

	t.Run("parent", func(t *testing.T) {
		home := testenv.HermeticHome(t)
		outside := t.TempDir()
		mustMkdir(t, filepath.Join(home, ".config"))
		link := filepath.Join(home, ".config", "whisper")
		mustSymlink(t, outside, link)
		giveAway(t, home, filepath.Join(home, ".config"), link)

		writeRefusalUnderHome(t)

		assertDirEmpty(t, outside)
	})

	t.Run("a real record still lands", func(t *testing.T) {
		home := testenv.HermeticHome(t)
		giveAway(t, home)
		writeRefusalUnderHome(t)
		b, err := os.ReadFile(filepath.Join(home, ".config", "whisper", "connect-refusal.json"))
		if err != nil || !strings.Contains(string(b), "refused for the test") {
			t.Fatalf("the record was not written (%q, %v)", b, err)
		}
	})
}

// The root connection service, which no sudo started and which has no HOME of a user, writes
// its pidfile into a project a user owns: not through a link at .whisper/connect.pid, and not
// into a directory a link at .whisper points at.
func TestRealRootPIDFileFollowsNoLinkInAUsersProject(t *testing.T) {
	needRealRoot(t)
	testenv.NoHome(t)
	noSudo(t)

	project := func(t *testing.T) projcfg.Paths {
		root := filepath.Join(t.TempDir(), "proj")
		mustMkdir(t, root)
		return projcfg.PathsFor(root)
	}

	t.Run("leaf", func(t *testing.T) {
		p := project(t)
		mustMkdir(t, p.WhisperDir)
		target := rootKeptFile(t)
		mustSymlink(t, target, p.PIDFile)
		giveAway(t, p.Root, p.WhisperDir, p.PIDFile)

		_ = writePIDFile(p.PIDFile, 4242)

		assertKept(t, target)
		if fi, err := os.Lstat(p.PIDFile); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("the planted link was replaced or removed rather than refused (%v, %v)", fi, err)
		}
	})

	t.Run("parent", func(t *testing.T) {
		p := project(t)
		outside := t.TempDir()
		mustSymlink(t, outside, p.WhisperDir)
		giveAway(t, p.Root, p.WhisperDir)

		_ = writePIDFile(p.PIDFile, 4242)

		assertDirEmpty(t, outside)
	})

	t.Run("a real pidfile still lands", func(t *testing.T) {
		p := project(t)
		giveAway(t, p.Root)
		if err := writePIDFile(p.PIDFile, 4242); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(p.PIDFile); err != nil || string(b) != "4242\n" {
			t.Fatalf("pidfile %q, %v", b, err)
		}
	})
}
