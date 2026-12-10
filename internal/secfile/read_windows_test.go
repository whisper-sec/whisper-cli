// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package secfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// read_windows_test.go drives the elevated closed-chain read on a real Windows host: a file in
// a directory the account owns reads; a junction above it, a link at it, a file or directory
// another principal owns, a directory others can change and a second name are all refused, and
// the bytes behind them never come back.

const trustedBody = "the real file\n"

func writeBody(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTrusted(path, ownerDir string) (string, error) {
	f, err := OpenReadTrusted(path, ownerDir)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	return string(b), err
}

func assertUntrusted(t *testing.T, what, path, ownerDir string) {
	t.Helper()
	got, err := readTrusted(path, ownerDir)
	if err == nil {
		t.Fatalf("%s: read %q, want a refusal while elevated", what, got)
	}
	if !errors.Is(err, ErrUntrustedRead) {
		t.Fatalf("%s: refused for the wrong reason: %v", what, err)
	}
	if b, err := ReadFileTrusted(path); err == nil {
		t.Fatalf("%s: ReadFileTrusted read %q", what, b)
	}
}

func TestOpenReadTrustedReadsAFileTheAccountOwns(t *testing.T) {
	actElevated(t)
	p := filepath.Join(longPath(t.TempDir()), "key")
	writeBody(t, p, trustedBody)
	got, err := readTrusted(p, "")
	if err != nil || got != trustedBody {
		t.Fatalf("got %q, %v; want the file", got, err)
	}
	// A path spelled with 8.3 short names (a hosted runner's TEMP) is the same file, not a
	// redirection.
	short := filepath.Join(t.TempDir(), "key") // deliberately not longPath'd
	writeBody(t, short, trustedBody)
	if got, err := readTrusted(short, ""); err != nil || got != trustedBody {
		t.Fatalf("under %s: %q, %v", short, got, err)
	}
}

func TestOpenReadTrustedReportsAMissingFileAsNotExist(t *testing.T) {
	actElevated(t)
	d := longPath(t.TempDir())
	for _, p := range []string{filepath.Join(d, "key"), filepath.Join(d, "absent", "key")} {
		if _, err := ReadFileTrusted(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v, want ErrNotExist so callers keep treating it as absent", p, err)
		}
	}
}

func TestOpenReadTrustedRefusesAJunctionedParentAndGrandparent(t *testing.T) {
	for _, depth := range []int{1, 2} {
		actElevated(t)
		realDir := longPath(t.TempDir())
		base := longPath(t.TempDir())
		var p string
		if depth == 1 {
			writeBody(t, filepath.Join(realDir, "key"), trustedBody)
			junction(t, realDir, filepath.Join(base, "whisper"))
			p = filepath.Join(base, "whisper", "key")
		} else {
			if err := os.Mkdir(filepath.Join(realDir, "whisper"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeBody(t, filepath.Join(realDir, "whisper", "key"), trustedBody)
			junction(t, realDir, filepath.Join(base, ".config"))
			p = filepath.Join(base, ".config", "whisper", "key")
		}
		assertUntrusted(t, fmt.Sprintf("junction depth %d", depth), p, "")
	}
}

func TestOpenReadTrustedRefusesALeafSymlink(t *testing.T) {
	actElevated(t)
	target := keepFile(t)
	p := filepath.Join(longPath(t.TempDir()), "key")
	symlinkOrSkip(t, target, p)
	assertUntrusted(t, "leaf symlink", p, "")
}

func TestOpenReadTrustedRefusesAFileAnotherAccountOwns(t *testing.T) {
	actElevated(t)
	p := filepath.Join(longPath(t.TempDir()), "key")
	writeBody(t, p, trustedBody)
	setOwnerOrSkip(t, p, winUsersSID(t))
	assertUntrusted(t, "a file Users owns", p, "")
}

func TestOpenReadTrustedRefusesADirectoryAnotherAccountOwns(t *testing.T) {
	actElevated(t)
	d := filepath.Join(longPath(t.TempDir()), ".whisper")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "config")
	writeBody(t, p, trustedBody)
	setOwnerOrSkip(t, d, winUsersSID(t))
	assertUntrusted(t, "a directory Users owns", p, "")
}

func TestOpenReadTrustedRefusesADirectoryOthersCanChange(t *testing.T) {
	actElevated(t)
	d := longPath(t.TempDir())
	p := filepath.Join(d, "knowngood-verdicts")
	writeBody(t, p, trustedBody)
	grantUsersWrite(t, d)
	assertUntrusted(t, "a directory Users can change", p, "")
}

func TestOpenReadTrustedRefusesAFileOthersCanWrite(t *testing.T) {
	actElevated(t)
	p := filepath.Join(longPath(t.TempDir()), "rule.yml")
	writeBody(t, p, trustedBody)
	grantUsers(t, p, windows.FILE_WRITE_DATA, windows.NO_INHERITANCE)
	assertUntrusted(t, "a file Users can write", p, "")
}

func TestOpenReadTrustedRefusesASecondName(t *testing.T) {
	actElevated(t)
	d := longPath(t.TempDir())
	target := filepath.Join(d, "outside.txt")
	writeBody(t, target, keepBody)
	p := filepath.Join(d, "key")
	if err := os.Link(target, p); err != nil {
		t.Skipf("link: %v", err)
	}
	assertUntrusted(t, "a second name", p, "")
}

// The project's owner is trusted for that project's files, and only when the caller names the
// project: the same file is refused without it.
func TestOpenReadTrustedTrustsTheProjectOwnerOnlyWhenNamed(t *testing.T) {
	actElevated(t)
	owner, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(longPath(t.TempDir()), "proj")
	rules := filepath.Join(project, ".whisper", "sigma")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(rules, "rule.yml")
	writeBody(t, p, trustedBody)
	setOwnerOrSkip(t, p, owner)
	setOwnerOrSkip(t, project, owner)
	if got, err := readTrusted(p, project); err != nil || got != trustedBody {
		t.Fatalf("the project owner's own rule: %q, %v", got, err)
	}
	assertUntrusted(t, "the same rule with no project named", p, "")
}

// A broad principal owning the project does not make everyone its owner.
func TestOpenReadTrustedNeverTrustsABroadProjectOwner(t *testing.T) {
	actElevated(t)
	project := longPath(t.TempDir())
	p := filepath.Join(project, "rule.yml")
	writeBody(t, p, trustedBody)
	setOwnerOrSkip(t, p, winUsersSID(t))
	setOwnerOrSkip(t, project, winUsersSID(t))
	assertUntrusted(t, "a Users-owned project", p, project)
}

// The control: not elevated, OpenReadTrusted is os.Open and follows the user's own junction.
func TestOpenReadTrustedFollowsWhenNotElevated(t *testing.T) {
	saved := elevatedFn
	elevatedFn = func() bool { return false }
	t.Cleanup(func() { elevatedFn = saved })
	realDir := longPath(t.TempDir())
	writeBody(t, filepath.Join(realDir, "key"), trustedBody)
	base := longPath(t.TempDir())
	junction(t, realDir, filepath.Join(base, "whisper"))
	if got, err := readTrusted(filepath.Join(base, "whisper", "key"), ""); err != nil || got != trustedBody {
		t.Fatalf("an unelevated read through the user's own junction: %q, %v", got, err)
	}
}

func TestDirClosedToOthers(t *testing.T) {
	actElevated(t)
	own := longPath(t.TempDir())
	if !DirClosedToOthers(own) {
		t.Fatalf("%s: a directory only this account can change must be trusted", own)
	}
	shared := longPath(t.TempDir())
	grantUsers(t, shared, windows.FILE_APPEND_DATA, windows.NO_INHERITANCE) // may add a subdirectory
	if DirClosedToOthers(shared) {
		t.Fatal("a directory Users may add a subdirectory to must not be trusted")
	}
	foreign := longPath(t.TempDir())
	setOwnerOrSkip(t, foreign, winUsersSID(t))
	if DirClosedToOthers(foreign) {
		t.Fatal("a directory Users owns must not be trusted")
	}
	link := filepath.Join(longPath(t.TempDir()), "j")
	junction(t, own, link)
	if DirClosedToOthers(link) {
		t.Fatal("a junction must not be trusted, even to a trusted directory")
	}
	if DirClosedToOthers(`C:\`) {
		t.Fatal(`the volume root lets every authenticated user create C:\.whisper and must not be trusted`)
	}
}

// A missing file under a directory the read would refuse is still reported as absent, so "no
// config here" stays a normal answer; a file that is there is refused.
func TestOpenReadTrustedReportsAbsenceUnderAnUntrustedDirectory(t *testing.T) {
	actElevated(t)
	d := longPath(t.TempDir())
	grantUsersWrite(t, d)
	if _, err := ReadFileTrusted(filepath.Join(d, ".whisper", "config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file under an untrusted directory: %v, want ErrNotExist", err)
	}
	p := filepath.Join(d, "config")
	writeBody(t, p, trustedBody)
	assertUntrusted(t, "a present file under the same directory", p, "")
}
