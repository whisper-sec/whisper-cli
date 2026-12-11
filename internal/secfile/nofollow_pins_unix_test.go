// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// nofollow_pins_unix_test.go covers what the pin leaves behind and who it reaches: a pin directory
// stranded by a crash is put back on the next privileged open, an older copy kept beside a name is
// dropped, a pin still in use (locked) or one that is not ours is left alone, and a third
// account's file is read and re-permissioned only through the pin.

// strand leaves what a crash between pinLeaf's rename and restore leaves: dir/.<name>.whisper-pin-<hex>
// holding the file as "f", and nothing at the name.
func strand(t *testing.T, dir, name, content string) string {
	t.Helper()
	pin := filepath.Join(dir, "."+name+".whisper-pin-0123456789ab")
	if err := os.Mkdir(pin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pin, pinEntry), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return pin
}

func gone(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s should be gone: %v", p, err)
	}
}

func TestRootPutsAStrandedPinBackOnTheNextRead(t *testing.T) {
	ActAsRootForTest(t)
	dir := t.TempDir()
	pin := strand(t, dir, "config", "kept-content\n")
	b, err := readFileNoFollow(filepath.Join(dir, "config"))
	if err != nil || string(b) != "kept-content\n" {
		t.Fatalf("the stranded file was not put back and read: %q, %v", b, err)
	}
	gone(t, pin)
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(dir, "config"), &st); err != nil || st.Nlink != 1 {
		t.Fatalf("the restored file should have exactly one name: %v nlink=%d", err, st.Nlink)
	}
}

// keptNames lists dir's kept copies of name.
func keptNames(t *testing.T, dir, name string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if ownPinName(e.Name(), name, "kept") {
			out = append(out, e.Name())
		}
	}
	return out
}

func countNotices(t *testing.T) *int {
	t.Helper()
	n := 0
	saved := keptNotice
	keptNotice = func(string, string, string) { n++ }
	t.Cleanup(func() { keptNotice = saved })
	return &n
}

func sweepAt(t *testing.T, leaf string) bool {
	t.Helper()
	l, _, err := walkLeaf(leaf)
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	return sweepPins(l)
}

// A name taken while the file was pinned may be anybody's, so the stranded file is kept beside it
// under a kept name, never dropped, and the newcomer is left as it is.
func TestRootKeepsAStrandedPinWhoseNameWasTaken(t *testing.T) {
	ActAsRootForTest(t)
	notices := countNotices(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "config")
	pin := strand(t, dir, "config", "original\n")
	if err := os.WriteFile(leaf, []byte("newcomer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sweepAt(t, leaf)
	gone(t, pin)
	kept := keptNames(t, dir, "config")
	if len(kept) != 1 {
		t.Fatalf("want the stranded file kept under one kept name, got %v", kept)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, kept[0])); string(b) != "original\n" {
		t.Fatalf("the kept copy lost the original bytes: %q", b)
	}
	if b, _ := os.ReadFile(leaf); string(b) != "newcomer\n" {
		t.Fatalf("the file at the name was changed: %q", b)
	}
	if *notices != 1 {
		t.Fatalf("a differing kept copy should be named once on stderr, got %d", *notices)
	}
	sweepAt(t, leaf)
	if got := keptNames(t, dir, "config"); len(got) != 1 {
		t.Fatalf("a second sweep dropped the kept copy: %v", got)
	}
}

// In a directory everyone may write (sticky), another account can create the name in the moment
// a pin holds it free. The original must survive the next sweep.
func TestRootKeepsTheOriginalWhenTheNameIsCreatedInAStickyDirectory(t *testing.T) {
	ActAsRootForTest(t)
	countNotices(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(dir, "spool")
	strand(t, dir, "spool", "root-original\n")
	if err := os.WriteFile(leaf, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	sweepAt(t, leaf)
	kept := keptNames(t, dir, "spool")
	if len(kept) != 1 {
		t.Fatalf("the original was not kept: %v", kept)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, kept[0])); string(b) != "root-original\n" {
		t.Fatalf("the original bytes were lost: %q", b)
	}
}

// A kept copy that is the same bytes, with the same owner, as the file now at the name loses
// nothing when removed; any other kept copy stays.
func TestRootRemovesOnlyAKeptCopyIdenticalToTheName(t *testing.T) {
	ActAsRootForTest(t)
	notices := countNotices(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "config")
	if err := os.WriteFile(leaf, []byte("same\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	same := filepath.Join(dir, ".config.whisper-kept-abcdef012345")
	differ := filepath.Join(dir, ".config.whisper-kept-0123456789ab")
	if err := os.WriteFile(same, []byte("same\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(differ, []byte("other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sweepAt(t, leaf)
	gone(t, same)
	if b, err := os.ReadFile(differ); err != nil || string(b) != "other\n" {
		t.Fatalf("a kept copy with other bytes was removed: %q %v", b, err)
	}
	if *notices != 1 {
		t.Fatalf("want one notice for the copy left in place, got %d", *notices)
	}
	if err := os.Remove(leaf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(same, []byte("same\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sweepAt(t, leaf)
	if _, err := os.Lstat(same); err != nil {
		t.Fatalf("a kept copy was removed with nothing at the name to match: %v", err)
	}
}

func TestRootLeavesALockedPinAlone(t *testing.T) {
	ActAsRootForTest(t)
	dir := t.TempDir()
	pin := strand(t, dir, "config", "in-use\n")
	fd, err := unix.Open(pin, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	// The name is missing only because a live process holds the file pinned: a reader is told
	// to look again, never that there is no file.
	if !sweepAt(t, filepath.Join(dir, "config")) {
		t.Fatal("a locked pin was not reported as live")
	}
	if _, err := readFileNoFollow(filepath.Join(dir, "config")); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file pinned this instant read as absent (or was taken apart): %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(pin, pinEntry)); err != nil || string(b) != "in-use\n" {
		t.Fatalf("the pinned file was moved out from under its holder: %q %v", b, err)
	}
}

func TestRootLeavesPinLookAlikesAlone(t *testing.T) {
	ActAsRootForTest(t)
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Mode 0755: not one pinLeaf makes.
	wide := strand(t, dir, "a", "a\n")
	if err := os.Chmod(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	// A second entry beside f.
	extra := strand(t, dir, "b", "b\n")
	if err := os.WriteFile(filepath.Join(extra, "more"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A link where the pin directory would be.
	if err := os.Symlink(filepath.Dir(victim), filepath.Join(dir, ".c.whisper-pin-0123456789ab")); err != nil {
		t.Fatal(err)
	}
	// Wrong spelling: upper-case hex, and one digit short.
	upper := filepath.Join(dir, ".d.whisper-pin-0123456789AB")
	short := filepath.Join(dir, ".e.whisper-pin-0123456789a")
	for _, p := range []string{upper, short} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, pinEntry), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A kept name that is a directory.
	keptDir := filepath.Join(dir, ".f.whisper-kept-0123456789ab")
	if err := os.Mkdir(keptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		_, _ = readFileNoFollow(filepath.Join(dir, n))
	}
	for _, p := range []string{filepath.Join(wide, pinEntry), filepath.Join(extra, pinEntry), filepath.Join(upper, pinEntry), filepath.Join(short, pinEntry), keptDir, victim} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("%s was touched: %v", p, err)
		}
	}
	for _, n := range []string{"a", "b", "d", "e"} {
		gone(t, filepath.Join(dir, n))
	}
}

func TestOwnPinNameIsExact(t *testing.T) {
	for _, c := range []struct {
		entry, name, kind string
		want              bool
	}{
		{".key.whisper-pin-0123456789ab", "key", "pin", true},
		{".key.whisper-kept-0123456789ab", "key", "kept", true},
		{".key.whisper-pin-0123456789ab", "key", "kept", false},
		{".key.whisper-pin-0123456789abc", "key", "pin", false},
		{".key.whisper-pin-0123456789zz", "key", "pin", false},
		{".key.whisper-pin-0123456789AB", "key", "pin", false},
		{".other.whisper-pin-0123456789ab", "key", "pin", false},
		{"key.whisper-pin-0123456789ab", "key", "pin", false},
	} {
		if got := ownPinName(c.entry, c.name, c.kind); got != c.want {
			t.Errorf("ownPinName(%q, %q, %q) = %v, want %v", c.entry, c.name, c.kind, got, c.want)
		}
	}
}

// othersAccount makes every file the test writes read as a third account's: this process stands
// in for one with another uid, and no sudo user is named.
func othersAccount(t *testing.T) {
	t.Helper()
	saved := effectiveUID
	effectiveUID = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { effectiveUID = saved })
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
}

func TestRootReadsAThirdAccountsFileOnlyThroughThePin(t *testing.T) {
	ActAsRootForTest(t)
	othersAccount(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "config")
	if err := os.WriteFile(leaf, []byte("theirs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pinned := false
	LeafSwapForTest(t, func() {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if ownPinName(e.Name(), "config", "pin") {
				pinned = true
			}
		}
	}, nil)
	b, err := readFileNoFollow(leaf)
	if err != nil || string(b) != "theirs\n" {
		t.Fatalf("read: %q %v", b, err)
	}
	if !pinned {
		t.Fatal("a third account's file was read without being pinned first")
	}
	if _, err := os.Lstat(leaf); err != nil {
		t.Fatalf("the file was not put back: %v", err)
	}
}

func TestRootHardensAThirdAccountsFileThroughThePin(t *testing.T) {
	ActAsRootForTest(t)
	othersAccount(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "config")
	if err := os.WriteFile(leaf, []byte("theirs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(leaf, 0o644); err != nil {
		t.Fatal(err)
	}
	var before unix.Stat_t
	if err := unix.Lstat(leaf, &before); err != nil {
		t.Fatal(err)
	}
	pinned := false
	LeafSwapForTest(t, func() {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if ownPinName(e.Name(), "config", "pin") {
				pinned = true
			}
		}
	}, nil)
	if err := hardenNoFollow(leaf, false); err != nil {
		t.Fatal(err)
	}
	if !pinned {
		t.Fatal("a third account's file was re-permissioned without being pinned first")
	}
	var after unix.Stat_t
	if err := unix.Lstat(leaf, &after); err != nil {
		t.Fatal(err)
	}
	if !sameFile(&before, &after) || uint32(after.Mode)&0o7777 != uint32(FileMode) {
		t.Fatalf("want the same file at mode %04o, got mode %04o same=%v", FileMode, uint32(after.Mode)&0o7777, sameFile(&before, &after))
	}
}

func TestSudoUsersFileIsNotPinned(t *testing.T) {
	ActAsRootForTest(t)
	saved := effectiveUID
	effectiveUID = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { effectiveUID = saved })
	t.Setenv("SUDO_UID", itoa(os.Geteuid()))
	t.Setenv("SUDO_GID", itoa(os.Getegid()))
	var st unix.Stat_t
	p := filepath.Join(t.TempDir(), "mine")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	if othersFile(&st) {
		t.Fatal("the sudo user's own file was judged a third account's")
	}
	t.Setenv("SUDO_UID", "")
	if !othersFile(&st) {
		t.Fatal("with no sudo user, a file of another uid must be a third account's")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// A file another process holds pinned for a while (a read or a copy in progress) is waited for,
// with a growing pause, and read once it is put back: never reported absent, and never mistaken
// for the name being swapped underneath.
func TestRootWaitsForAPinHeldByAnotherProcess(t *testing.T) {
	ActAsRootForTest(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "config")
	pin := strand(t, dir, "config", "held\n")
	fd, err := unix.Open(pin, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	pauses := 0
	saved := pinSleep
	pinSleep = func(d time.Duration) { pauses++; time.Sleep(d) }
	t.Cleanup(func() { pinSleep = saved })
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer unix.Close(fd)
		time.Sleep(20 * time.Millisecond)
		// What restore does: the file back under its name, then the pin directory gone.
		_ = os.Link(filepath.Join(pin, pinEntry), leaf)
		_ = os.Remove(filepath.Join(pin, pinEntry))
		_ = os.Remove(pin)
	}()
	b, err := readFileNoFollow(leaf)
	<-done
	if err != nil || string(b) != "held\n" {
		t.Fatalf("the reader should get the file once the pin is released: %q %v", b, err)
	}
	if pauses == 0 {
		t.Fatal("the reader did not pause while the pin was held")
	}
}

// A non-identical kept copy is named once per process, not at every privileged open of its name.
func TestKeptCopyIsReportedOncePerProcess(t *testing.T) {
	ActAsRootForTest(t)
	notices := countNotices(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "config")
	if err := os.WriteFile(leaf, []byte("now\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".config.whisper-kept-0123456789ab"), []byte("then\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		sweepAt(t, leaf)
	}
	if *notices != 1 {
		t.Fatalf("want one notice across three sweeps, got %d", *notices)
	}
}
