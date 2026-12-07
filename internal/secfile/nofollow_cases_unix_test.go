// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// Once the walk has passed through a directory someone other than root can change, no link is
// followed below it, however root-owned and closed the directory holding the link looks: the
// user chose what everything under their directory looks like.
func TestRootTrustDoesNotComeBackBelowAnOpenDirectory(t *testing.T) {
	asRoot(t)
	trustMine(t)
	base := closedTempDir(t)
	target := filepath.Join(base, "target")
	open := filepath.Join(base, "open")
	looksTrusted := filepath.Join(open, "looks-trusted")
	for _, d := range []string{target, open, looksTrusted} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(looksTrusted, "link")); err != nil {
		t.Fatal(err)
	}
	err := WriteFile(filepath.Join(looksTrusted, "link", "key"), []byte("x"))
	assertRefusedSymlink(t, err)
	if !strings.Contains(err.Error(), open) {
		t.Fatalf("the refusal must name the directory that ended the trust (%s): %v", open, err)
	}
	emptyDir(t, target)
	// The same link one level up, where every directory is closed, is followed.
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(looksTrusted, "link", "key"), []byte("x")); err != nil {
		t.Fatalf("with the whole chain closed the link is trusted: %v", err)
	}
	assertFile(t, filepath.Join(target, "key"), "x")
}

// In a directory a user controls, root writes only into a regular file with one name: a fifo
// is refused without blocking (nothing is read out of it), as is a device.
func TestRootRefusesToWriteIntoAFifoTheUserPlanted(t *testing.T) {
	asRoot(t)
	dir := userDir(t)
	p := filepath.Join(dir, "key")
	if err := unix.Mkfifo(p, 0o666); err != nil {
		t.Skipf("no fifos here: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- WriteFile(p, []byte("secret")) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrForeignFileRefused) {
			t.Fatalf("want a refusal to write into a fifo, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WriteFile blocked on a fifo with no reader")
	}
	if f, err := OpenFile(p, os.O_WRONLY|os.O_APPEND); err == nil || !errors.Is(err, ErrForeignFileRefused) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("OpenFile into a planted fifo must refuse, got %v", err)
	}
}

// ReadFile refuses what WriteFile refuses, so a link or a second name cannot read a root-only
// file back into something the user sees.
func TestRootReadFileFollowsNoUserLink(t *testing.T) {
	asRoot(t)
	target, _ := canary(t)
	dir := userDir(t)
	link := filepath.Join(dir, "settings.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(link); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("want a link refusal, got %v", err)
	}
	hard := filepath.Join(dir, "second-name") // planted where a user can make names
	if err := os.Link(target, hard); err == nil {
		if _, err := ReadFile(hard); !errors.Is(err, ErrHardlinkRefused) {
			t.Fatalf("want a hard-link refusal, got %v", err)
		}
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadFile(plain); err != nil || string(b) != "ok" {
		t.Fatalf("a plain file reads: %q %v", b, err)
	}
	if _, err := ReadFile(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file reads as missing, got %v", err)
	}
}

// Rename, Link and Remove reach both ends without following a link in a parent.
func TestRootNameOperationsFollowNoParentLink(t *testing.T) {
	asRoot(t)
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "f")
	if err := os.WriteFile(outsideFile, []byte(canaryText), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := userDir(t)
	via := filepath.Join(dir, "via")
	if err := os.Symlink(outside, via); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(dir, "local")
	if err := os.WriteFile(local, []byte("l"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertRefusedSymlink(t, Remove(filepath.Join(via, "f")))
	assertRefusedSymlink(t, Link(local, filepath.Join(via, "g")))
	assertRefusedSymlink(t, Link(filepath.Join(via, "f"), filepath.Join(dir, "copied")))
	assertRefusedSymlink(t, Rename(local, filepath.Join(via, "h")))
	assertRefusedSymlink(t, Rename(filepath.Join(via, "f"), filepath.Join(dir, "moved")))
	SyncDir(via) // best effort: must neither panic nor follow
	if b, err := os.ReadFile(outsideFile); err != nil || string(b) != canaryText {
		t.Fatalf("the file behind the link moved: %q %v", b, err)
	}
	ents, _ := os.ReadDir(outside)
	if len(ents) != 1 {
		t.Fatalf("entries appeared behind the link: %v", ents)
	}

	// The control: the same calls on real paths work, and a link at the FINAL name is acted on
	// itself, never followed (as the path forms do).
	if err := Link(local, filepath.Join(dir, "second")); err != nil {
		t.Fatal(err)
	}
	if err := Rename(filepath.Join(dir, "second"), filepath.Join(dir, "third")); err != nil {
		t.Fatal(err)
	}
	if err := Remove(filepath.Join(dir, "third")); err != nil {
		t.Fatal(err)
	}
	if err := Remove(via); err != nil {
		t.Fatalf("removing the link itself is fine: %v", err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("removing a link must not touch its target: %v", err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Remove(sub); err != nil {
		t.Fatalf("Remove takes an empty directory, as os.Remove does: %v", err)
	}
	if err := Remove(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing name is reported missing, got %v", err)
	}
	SyncDir(dir)
}

// MkdirAll makes private the leaf it created, on the directory it verifiably made: with a umask
// that strips the owner's search bit, only the descriptor-level chmod after the made-callback
// brings it back to DirMode. (A deeper path cannot be tested this way without root: the umask
// would leave the intermediate directory untraversable.)
func TestRootMkdirAllMakesTheLeafItCreatedPrivate(t *testing.T) {
	asRoot(t)
	base := t.TempDir()
	leaf := filepath.Join(base, "b")
	old := unix.Umask(0o100)
	err := MkdirAll(leaf)
	unix.Umask(old)
	if err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	fi, err := os.Stat(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != DirMode {
		t.Fatalf("the leaf this call created is %v, want %v", fi.Mode().Perm(), DirMode)
	}
	// Found, not made: left exactly as it is.
	if err := os.Chmod(leaf, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(leaf); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(leaf); fi.Mode().Perm() != 0o750 {
		t.Fatalf("a directory MkdirAll found was re-permissioned: %v", fi.Mode().Perm())
	}
}

// The hop bound is per walk, the kernel's way: 40 links resolve, 41 are a loop.
func TestRootWalkBoundsTheLinksItFollows(t *testing.T) {
	asRoot(t)
	trustMine(t)
	d := filepath.Join(closedTempDir(t), "chain")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(d, "end"), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := "end"
	for i := 1; i <= maxSymlinkHops+1; i++ {
		name := fmt.Sprintf("l%02d", i)
		if err := os.Symlink(prev, filepath.Join(d, name)); err != nil {
			t.Fatal(err)
		}
		prev = name
	}
	if err := WriteFile(filepath.Join(d, fmt.Sprintf("l%02d", maxSymlinkHops), "k"), []byte("x")); err != nil {
		t.Fatalf("%d links must resolve: %v", maxSymlinkHops, err)
	}
	if err := WriteFile(filepath.Join(d, fmt.Sprintf("l%02d", maxSymlinkHops+1), "k"), []byte("x")); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("%d links must be a loop, got %v", maxSymlinkHops+1, err)
	}
}

// KeepOwner hands a rewritten file back to the owner an Lstat saw, and never through a link.
func TestRootKeepOwnerActsOnlyOnTheFileItSaw(t *testing.T) {
	asRoot(t)
	dir := userDir(t)
	p := filepath.Join(dir, "config")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	KeepOwner(p, before) // our own uid: a no-op chown that must not fail
	KeepOwner(p, nil)
	target, cbefore := canary(t)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	KeepOwner(p, before) // the name became a link after the stat: nothing is followed
	assertCanaryUntouched(t, target, cbefore)
	// The canary is this test's own file, so a chown that followed the link would not show on
	// it; what keeps it safe is that the walk KeepOwner uses refuses the link, so assert that.
	if _, err := openExisting(p); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("the walk KeepOwner acts through must refuse the link, got %v", err)
	}
	linkInfo, _ := os.Lstat(p)
	KeepOwner(p, linkInfo) // a link is never a file this keeps
	assertCanaryUntouched(t, target, cbefore)
}

// A file root writes into a directory a user controls must be root's own or the sudo user's:
// one the user made in advance would otherwise receive root's secret in their own inode.
func TestRootWritesNoSecretIntoAFileItDoesNotOwn(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs real root to make a file owned by someone else")
	}
	dir := userDir(t)
	p := filepath.Join(dir, "key")
	if err := os.WriteFile(p, []byte("theirs"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUDO_UID", "")
	if err := WriteFile(p, []byte("secret")); !errors.Is(err, ErrForeignFileRefused) {
		t.Fatalf("want a refusal, got %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "theirs" {
		t.Fatalf("the user's file received root's bytes: %q", b)
	}
	// Replacing by rename gives root a fresh inode of its own, so the secret never lands in theirs.
	if err := WriteFileAtomic(p, []byte("secret")); err != nil {
		t.Fatalf("WriteFileAtomic replaces: %v", err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 {
		t.Fatalf("the replacement belongs to uid %d, want root's own inode", st.Uid)
	}
}

// The ordinary user keeps the plain os calls; these are the same names on that path.
func TestNameOperationsForAnOrdinaryUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: the root path is what runs, and the tests above cover it")
	}
	if ActingAsRoot() {
		t.Fatal("not root, so not walking")
	}
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	if err := WriteFileAtomicMode(a, []byte("shared"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(a); fi.Mode().Perm() != 0o644 {
		t.Fatalf("WriteFileAtomicMode left %v, want 0644", fi.Mode().Perm())
	}
	if b, err := ReadFile(a); err != nil || string(b) != "shared" {
		t.Fatalf("ReadFile: %q %v", b, err)
	}
	if err := Link(a, filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	if err := Rename(filepath.Join(dir, "b"), filepath.Join(dir, "c")); err != nil {
		t.Fatal(err)
	}
	if err := Remove(filepath.Join(dir, "c")); err != nil {
		t.Fatal(err)
	}
	SyncDir(dir)
	SyncDir(filepath.Join(dir, "missing"))
}

// As root, WriteFileAtomicMode keeps the mode it is given, and a link at the leaf in a directory
// only root can change is replaced, not followed, as a rename by path replaces it.
func TestRootAtomicWriteReplacesATrustedLeafLink(t *testing.T) {
	asRoot(t)
	trustMine(t)
	base := closedTempDir(t)
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte(canaryText), 0o600); err != nil {
		t.Fatal(err)
	}
	leafLink := filepath.Join(base, "leaf")
	if err := os.Symlink(target, leafLink); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomicMode(leafLink, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(leafLink)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("the leaf is %v, want a regular file at 0644 in place of the link", fi.Mode())
	}
	if b, _ := os.ReadFile(target); string(b) != canaryText {
		t.Fatalf("the link's target was written: %q", b)
	}
	if b, err := ReadFile(leafLink); err != nil || string(b) != "new" {
		t.Fatalf("ReadFile: %q %v", b, err)
	}
}

// The handover itself, through the seam: it lands on the real file inside HOME, and a link there
// hands nothing over.
func TestRootReownLandsOnTheRealFileOnly(t *testing.T) {
	asRoot(t)
	home := closedTempDir(t)
	testenv.UseHome(t, home)
	me := os.Geteuid()
	t.Setenv("SUDO_UID", strconv.Itoa(me))
	t.Setenv("SUDO_GID", strconv.Itoa(os.Getegid()))
	saved := invokerHomeFn
	invokerHomeFn = func(int) (string, bool) { return home, true }
	t.Cleanup(func() { invokerHomeFn = saved })
	if me == 0 {
		t.Skip("SUDO_UID=0 is not a handover; the real-root test covers this as root")
	}
	f := filepath.Join(home, "key")
	if err := os.WriteFile(f, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	reownNoFollow(f) // a chown to our own uid: must reach the file and not fail
	target, before := canary(t)
	link := filepath.Join(home, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	reownNoFollow(link)
	assertCanaryUntouched(t, target, before)
	// A chown to our own uid would not show on the canary either; the refusal is the mechanism.
	if _, err := openExisting(link); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("the walk reownNoFollow acts through must refuse the link, got %v", err)
	}
	if _, _, _, ok := reownTarget(link, "linux", 0); ok {
		t.Fatal("a link out of HOME must not resolve to a path inside it")
	}
}

// In a directory only root can change, a second name can only be root's own: a key being
// hard-linked into place, or a temporary a crash left beside it. Refusing it there would lock
// root out of its own file, so only a directory a user controls refuses one.
func TestRootReadsItsOwnHardlinkedFileInATrustedDirectory(t *testing.T) {
	asRoot(t)
	trustMine(t)
	dir := closedTempDir(t)
	key := filepath.Join(dir, "id.pem")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(key, key+".link-1-2"); err != nil {
		t.Skipf("this filesystem cannot hard link: %v", err)
	}
	if b, err := ReadFile(key); err != nil || string(b) != "k" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	if err := Harden(key); err != nil {
		t.Fatalf("Harden: %v", err)
	}
	open := userDir(t)
	theirs := filepath.Join(open, "id.pem")
	if err := os.WriteFile(theirs, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(theirs, theirs+".second"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(theirs); !errors.Is(err, ErrHardlinkRefused) {
		t.Fatalf("a directory a user controls must still refuse a second name, got %v", err)
	}
}

// reportMade judges a directory it just made by its entries, not by st_nlink, which btrfs and
// some network filesystems report as 1 for every directory.
func TestDirIsEmptyReadsTheEntries(t *testing.T) {
	d := t.TempDir()
	isEmpty := func() bool {
		fd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		return dirIsEmpty(fd)
	}
	if !isEmpty() {
		t.Fatal("a new directory reads as not empty")
	}
	if err := os.WriteFile(filepath.Join(d, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if isEmpty() {
		t.Fatal("a directory with an entry reads as empty")
	}
}
