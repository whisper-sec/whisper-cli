// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// These tests drive the root-only walk in nofollow_unix.go. A test process is usually not root,
// so asRoot switches the walk on through its seam; the same tests run unchanged as real root
// (in a throwaway container), where the seam is a no-op.

const canaryText = "canary: must never change"

// asRoot makes this test take the path a root process takes.
func asRoot(t *testing.T) {
	t.Helper()
	savedTrust := trustedDir
	privilege.SetForTest(t, privilege.Root)
	t.Cleanup(func() { trustedDir = savedTrust })
}

// trustMine stands this test's own closed directories in for root's: a test cannot create
// root-owned directories, and a trusted walk has to start trusted at "/" and stay so. Root's own
// closed directories and the sticky /tmp stay trusted, so the test's TempDir under /tmp is
// reachable; a directory of the test's open to others is not (and, run as root, neither is a
// root directory open to others without the sticky bit).
func trustMine(t *testing.T) {
	t.Helper()
	me := uint32(os.Geteuid())
	trustedDir = func(st *unix.Stat_t) bool {
		closed := uint32(st.Mode)&0o022 == 0
		sticky := uint32(st.Mode)&unix.S_ISVTX != 0 // /tmp, where TempDir lives
		return (st.Uid == me && closed) || (st.Uid == 0 && (closed || sticky))
	}
}

// closedTempDir is a TempDir closed to everyone else (a umask of 002 leaves it group-writable),
// so it keeps a trustMine walk trusted.
func closedTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

// userDir is a directory someone other than root can change: the place a planted link lives.
// It is group-writable, so neither the default trust rule nor trustMine ever trusts it, whatever
// the umask (a closed 0700 directory of the test's own is exactly what trustMine DOES trust, which
// made this fixture trusted under a umask of 022). Run as root it is also handed to nobody when
// that uid is mapped; in a user namespace that does not map it the chown fails with EINVAL and
// the group-writable mode alone makes it a user's.
func userDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "user")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o770); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(d, 65534, 65534); err != nil && !errors.Is(err, syscall.EINVAL) {
			t.Fatal(err)
		}
	}
	return d
}

// canary is a file outside the user's directory that a planted link points at. Its content,
// mode and owner are what every refusal test checks did not move.
func canary(t *testing.T) (string, os.FileInfo) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "canary.txt")
	if err := os.WriteFile(p, []byte(canaryText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, fi
}

func assertCanaryUntouched(t *testing.T, p string, before os.FileInfo) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != canaryText {
		t.Fatalf("the link's target was written: %q", b)
	}
	after, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode() != before.Mode() {
		t.Fatalf("the link's target was re-permissioned: %v -> %v", before.Mode(), after.Mode())
	}
	bs, as := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	if bs.Uid != as.Uid || bs.Gid != as.Gid {
		t.Fatalf("the link's target changed hands: %d:%d -> %d:%d", bs.Uid, bs.Gid, as.Uid, as.Gid)
	}
}

func assertRefusedSymlink(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("want a refusal to follow the link, got %v", err)
	}
	if !strings.Contains(err.Error(), "without sudo") {
		t.Fatalf("the refusal must say what to do about it: %v", err)
	}
}

func emptyDir(t *testing.T, d string) {
	t.Helper()
	ents, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("%s gained entries through a link: %v", d, ents)
	}
}

func TestRootNeverFollowsASymlinkedLeaf(t *testing.T) {
	asRoot(t)
	target, before := canary(t)
	dir := userDir(t)
	key := filepath.Join(dir, "key")
	if err := os.Symlink(target, key); err != nil {
		t.Fatal(err)
	}
	for name, op := range map[string]func() error{
		"WriteFile":        func() error { return WriteFile(key, []byte("secret")) },
		"WriteMachineFile": func() error { return WriteMachineFile(key, []byte("secret")) },
		"WriteFileAtomic":  func() error { return WriteFileAtomic(key, []byte("secret")) },
		"OpenFile": func() error {
			f, err := OpenFile(key, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
			if f != nil {
				f.Close()
			}
			return err
		},
		"Harden": func() error { return Harden(key) },
		"Secure": func() error { return Secure(key) },
	} {
		t.Run(name, func(t *testing.T) {
			err := op()
			// Secure falls back to a read-only Verify, which judges the target and changes
			// nothing; every other call must refuse outright.
			if name != "Secure" {
				assertRefusedSymlink(t, err)
			}
			assertCanaryUntouched(t, target, before)
			if fi, err := os.Lstat(key); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("the link itself must be left alone: %v %v", fi, err)
			}
		})
	}
}

func TestRootNeverFollowsASymlinkedParent(t *testing.T) {
	asRoot(t)
	outside := t.TempDir()
	if err := os.Chmod(outside, 0o755); err != nil { // not DirMode whatever the umask, so a chmod would show
		t.Fatal(err)
	}
	home := userDir(t)
	cfg := filepath.Join(home, "whisper")
	if err := os.Symlink(outside, cfg); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(cfg, "key")
	for name, op := range map[string]func() error{
		"WriteFile":       func() error { return WriteFile(key, []byte("secret")) },
		"WriteFileAtomic": func() error { return WriteFileAtomic(key, []byte("secret")) },
		"MkdirAll":        func() error { return MkdirAll(filepath.Join(cfg, "sub")) },
		"MkdirAllFor":     func() error { return MkdirAllFor(filepath.Join(cfg, "sub", "key")) },
		"MkdirAllMachine": func() error { return MkdirAllMachine(filepath.Join(cfg, "sub")) },
		"HardenDir":       func() error { return HardenDir(cfg) },
		"OpenFile": func() error {
			f, err := OpenFile(key, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
			if f != nil {
				f.Close()
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			assertRefusedSymlink(t, op())
			emptyDir(t, outside)
		})
	}
	fi, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() == DirMode {
		t.Fatal("HardenDir re-permissioned the directory behind the link")
	}
}

// A HOME that reaches the user's real home only through a link the user planted is not their
// home: nothing is written through it and nothing is handed over inside it.
func TestRootRefusesASymlinkedHome(t *testing.T) {
	asRoot(t)
	realHome := t.TempDir()
	linkDir := userDir(t)
	link := filepath.Join(linkDir, "home")
	if err := os.Symlink(realHome, link); err != nil {
		t.Fatal(err)
	}
	testenv.UseHome(t, link)
	t.Setenv("SUDO_UID", "501")
	t.Setenv("SUDO_GID", "20")
	saved := invokerHomeFn
	invokerHomeFn = func(int) (string, bool) { return realHome, true }
	t.Cleanup(func() { invokerHomeFn = saved })

	if homeIsInvokers(501) {
		t.Fatal("a HOME that names the invoker's home through a planted link must not count as theirs")
	}
	if underInvokerHome(filepath.Join(link, ".config", "whisper", "key")) {
		t.Fatal("a path under a linked HOME cannot be judged inside it")
	}
	key := filepath.Join(link, ".config", "whisper", "key")
	assertRefusedSymlink(t, MkdirAllFor(key))
	assertRefusedSymlink(t, WriteFile(key, []byte("secret")))
	emptyDir(t, realHome)
}

// A second name for a file outside is how a user who cannot plant a link aims root at it.
func TestRootRefusesAHardlinkedLeaf(t *testing.T) {
	asRoot(t)
	target, before := canary(t)
	// Planted where a user can make names, on the same filesystem as the canary (both under
	// TMPDIR) so the link can be made. In a directory only root can change, a second name can
	// only be root's own, and is not refused (TestRootReadsItsOwnHardlinkedFileInATrustedDirectory).
	key := filepath.Join(userDir(t), "key")
	if err := os.Link(target, key); err != nil {
		t.Skipf("this filesystem cannot hard link: %v", err)
	}
	for name, op := range map[string]func() error{
		"WriteFile": func() error { return WriteFile(key, []byte("secret")) },
		"Harden":    func() error { return Harden(key) },
		"OpenFile": func() error {
			f, err := OpenFile(key, os.O_WRONLY|os.O_TRUNC)
			if f != nil {
				f.Close()
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := op(); !errors.Is(err, ErrHardlinkRefused) {
				t.Fatalf("want a hard-link refusal, got %v", err)
			}
			// O_TRUNC must not have run before the check.
			assertCanaryUntouched(t, target, before)
		})
	}
}

// The control: with no link anywhere the root path does exactly what the plain one did.
func TestRootPathStillWritesPrivateFiles(t *testing.T) {
	asRoot(t)
	base := t.TempDir()
	dir := filepath.Join(base, "a", "b")
	if err := MkdirAll(dir); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	for _, d := range []string{filepath.Join(base, "a"), dir} {
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() {
			t.Fatalf("%s not created: %v", d, err)
		}
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != DirMode {
		t.Fatalf("a directory this call created is %v, want %v", fi.Mode().Perm(), DirMode)
	}
	// An existing directory keeps the mode its owner chose.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o755 {
		t.Fatalf("MkdirAll re-permissioned a directory it did not create: %v", fi.Mode().Perm())
	}

	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("an older, longer value"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(key, []byte("v1")); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	assertFile(t, key, "v1")

	if err := WriteFileAtomic(key, []byte("v2")); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	assertFile(t, key, "v2")
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("WriteFileAtomic left a temp file behind: %v", ents)
	}

	excl := filepath.Join(dir, "excl")
	f, err := OpenFile(excl, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	_, _ = f.WriteString("x")
	f.Close()
	assertFile(t, excl, "x")
	if _, err := OpenFile(excl, os.O_WRONLY|os.O_CREATE|os.O_EXCL); !errors.Is(err, os.ErrExist) {
		t.Fatalf("O_EXCL on an existing file must still fail as exists, got %v", err)
	}

	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Secure(loose); err != nil {
		t.Fatalf("Secure: %v", err)
	}
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != FileMode {
		t.Fatalf("Harden left %v", fi.Mode().Perm())
	}
	if err := SecureDir(dir); err != nil {
		t.Fatalf("SecureDir: %v", err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != DirMode {
		t.Fatalf("HardenDir left %v", fi.Mode().Perm())
	}
	if err := Harden(dir); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Fatalf("Harden on a directory must refuse, got %v", err)
	}
	if err := HardenDir(key); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("HardenDir on a file must refuse, got %v", err)
	}
	if err := Harden(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Harden on a missing file must report it missing, got %v", err)
	}
	if err := WriteFileAtomic(dir, []byte("x")); err == nil {
		t.Fatal("WriteFileAtomic over a directory must refuse")
	}
}

func assertFile(t *testing.T, p, want string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != want {
		t.Fatalf("%s = %q, want %q", p, b, want)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != FileMode {
		t.Fatalf("%s is %v, want a regular file at %v", p, fi.Mode(), FileMode)
	}
}

// A link only root could have placed (the directory holding it is root's and closed to everyone
// else) is still followed: macOS's /etc, /var and /tmp are links like that, and refusing them
// would break every root write on that platform. trustedOwner stands this test's uid in for root.
func TestRootFollowsALinkOnlyRootCouldHavePlaced(t *testing.T) {
	asRoot(t)
	trustMine(t)
	base := closedTempDir(t)
	sys := filepath.Join(base, "sys")
	real := filepath.Join(base, "private")
	for _, d := range []string{sys, real} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(real, filepath.Join(sys, "etc")); err != nil {
		t.Fatal(err)
	}
	// A relative link with a ".." in it, as the system's own links are written.
	if err := os.Symlink("../private", filepath.Join(sys, "rel")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(sys, "etc", "a"), []byte("a")); err != nil {
		t.Fatalf("a trusted link must be followed: %v", err)
	}
	assertFile(t, filepath.Join(real, "a"), "a")
	if err := WriteFile(filepath.Join(sys, "rel", "r"), []byte("r")); err != nil {
		t.Fatalf("a trusted relative link must be followed: %v", err)
	}
	assertFile(t, filepath.Join(real, "r"), "r")
	if err := MkdirAll(filepath.Join(sys, "etc", "d")); err != nil {
		t.Fatalf("MkdirAll through a trusted link: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(real, "d")); err != nil || fi.Mode().Perm() != DirMode {
		t.Fatalf("a directory created through a trusted link must still be made private: %v %v", fi, err)
	}
	if err := os.Symlink(filepath.Join(real, "a"), filepath.Join(sys, "leaf")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(sys, "leaf"), []byte("b")); err != nil {
		t.Fatalf("a trusted leaf link must be followed: %v", err)
	}
	assertFile(t, filepath.Join(real, "a"), "b")

	got, err := resolveReal(filepath.Join(sys, "etc", "not-yet", "x"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(real)
	if got != filepath.Join(want, "not-yet", "x") {
		t.Fatalf("resolveReal = %q, want the link's real target with the missing tail kept", got)
	}

	// The same directory opened to others is no longer root's alone, so its links are not.
	if err := os.Chmod(sys, 0o777); err != nil {
		t.Fatal(err)
	}
	assertRefusedSymlink(t, WriteFile(filepath.Join(sys, "etc", "a"), []byte("c")))
	if err := os.Chmod(sys, 0o775); err != nil {
		t.Fatal(err)
	}
	assertRefusedSymlink(t, WriteFile(filepath.Join(sys, "etc", "a"), []byte("c")))
	assertFile(t, filepath.Join(real, "a"), "b")
}

func TestRootWalkStopsALinkLoop(t *testing.T) {
	asRoot(t)
	trustMine(t)
	d := filepath.Join(closedTempDir(t), "loop")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b", filepath.Join(d, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(d, "b")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(d, "a", "x"), []byte("x")); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("a parent loop must end in ELOOP, got %v", err)
	}
	if err := WriteFile(filepath.Join(d, "a"), []byte("x")); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("a leaf loop must end in ELOOP, got %v", err)
	}
}

// A fifo or device is skipped by Harden without being opened, so a fifo with no reader cannot
// hang it, and HardenDir refuses one.
func TestRootHardenLeavesAFifoAlone(t *testing.T) {
	asRoot(t)
	p := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(p, 0o644); err != nil {
		t.Skipf("no fifos here: %v", err)
	}
	if err := Harden(p); err != nil {
		t.Fatalf("Harden must skip a fifo, got %v", err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644&^currentUmask() {
		t.Fatalf("a fifo was re-permissioned: %v", fi.Mode().Perm())
	}
	if err := HardenDir(p); err == nil {
		t.Fatal("HardenDir must refuse a fifo")
	}
}

func currentUmask() os.FileMode {
	m := unix.Umask(0)
	unix.Umask(m)
	return os.FileMode(m)
}

// A ".." in the path a caller passes is cleaned lexically, as filepath.Abs does for every path
// this package takes; a ".." inside a trusted link's target is walked through the descriptor
// (the real parent), which TestRootFollowsALinkOnlyRootCouldHavePlaced covers with "../private".
func TestRootWalkHandlesDotDot(t *testing.T) {
	asRoot(t)
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(base, "a") + "/../b"
	if err := WriteFile(p, []byte("x")); err != nil {
		t.Fatal(err)
	}
	assertFile(t, filepath.Join(base, "b"), "x")
	if _, _, err := walkLeaf("/"); err == nil {
		t.Fatal("the root directory is not a leaf")
	}
}

// Real root, real sudo shape: the handover happens on a clean path and is refused through every
// kind of link. Runs only as root (a throwaway container); the seam-driven tests above
// cover the same decisions everywhere else.
func TestRealRootUnderPreservedHOME(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs real root to observe a chown; run in a disposable container as root")
	}
	const uid, gid = 65534, 65534
	home := filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(home, uid, gid); err != nil {
		t.Fatal(err)
	}

	testenv.UseHome(t, home)
	t.Setenv("SUDO_UID", strconv.Itoa(uid))
	t.Setenv("SUDO_GID", strconv.Itoa(gid))
	saved := invokerHomeFn
	invokerHomeFn = func(u int) (string, bool) { return home, u == uid }
	t.Cleanup(func() { invokerHomeFn = saved })

	owner := func(p string) uint32 {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Sys().(*syscall.Stat_t).Uid
	}

	t.Run("control: a clean path goes back to the user, every new directory too", func(t *testing.T) {
		key := filepath.Join(home, ".config", "whisper", "key")
		if err := MkdirAllFor(key); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(key, []byte("k")); err != nil {
			t.Fatal(err)
		}
		if err := WriteFileAtomic(filepath.Join(home, ".config", "whisper", "agent"), []byte("a")); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{filepath.Join(home, ".config"), filepath.Dir(key), key, filepath.Join(filepath.Dir(key), "agent")} {
			if got := owner(p); got != uid {
				t.Fatalf("%s owned by %d, want the sudo user %d", p, got, uid)
			}
		}
		if err := os.RemoveAll(filepath.Join(home, ".config")); err != nil {
			t.Fatal(err)
		}
	})

	// The identity keys are published by writing a temporary and hard-linking it into place.
	// While both names exist the file is not handed over (a second name in a directory the user
	// controls is never re-owned), so the publisher drops the temporary first, and then it is.
	t.Run("control: a key published by link is handed over once its temporary is gone", func(t *testing.T) {
		key := filepath.Join(home, ".config", "whisper", "id.pem")
		if err := MkdirAllFor(key); err != nil {
			t.Fatal(err)
		}
		tmp := key + ".link-1-2"
		f, err := OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte("k")); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := Link(tmp, key); err != nil {
			t.Fatal(err)
		}
		ReownForSudo(key)
		if got := owner(key); got != 0 {
			t.Fatalf("a file with two names was handed over (owner %d)", got)
		}
		if err := Remove(tmp); err != nil {
			t.Fatal(err)
		}
		ReownForSudo(key)
		if got := owner(key); got != uid {
			t.Fatalf("%s owned by %d after its temporary went, want the sudo user %d", key, got, uid)
		}
		if b, err := ReadFile(key); err != nil || string(b) != "k" {
			t.Fatalf("ReadFile = %q, %v", b, err)
		}
		if err := os.RemoveAll(filepath.Join(home, ".config")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("symlinked leaf", func(t *testing.T) {
		target, before := canary(t)
		dir := filepath.Join(home, ".config", "whisper")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(dir, uid, gid); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(dir, "key")
		if err := os.Symlink(target, key); err != nil {
			t.Fatal(err)
		}
		assertRefusedSymlink(t, WriteFile(key, []byte("k")))
		assertRefusedSymlink(t, WriteFileAtomic(key, []byte("k")))
		ReownForSudo(key)
		assertCanaryUntouched(t, target, before)
		if err := os.RemoveAll(filepath.Join(home, ".config")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("symlinked parent", func(t *testing.T) {
		outside := t.TempDir()
		cfg := filepath.Join(home, ".config")
		if err := os.Mkdir(cfg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(cfg, uid, gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(cfg, "whisper")); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(cfg, "whisper", "key")
		assertRefusedSymlink(t, MkdirAllFor(key))
		assertRefusedSymlink(t, WriteFile(key, []byte("k")))
		assertRefusedSymlink(t, WriteFileAtomic(key, []byte("k")))
		emptyDir(t, outside)
		if got := owner(outside); got != 0 {
			t.Fatalf("the directory behind the link changed hands to %d", got)
		}
		if err := os.RemoveAll(cfg); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("symlinked home", func(t *testing.T) {
		rootDir := t.TempDir()
		link := filepath.Join(home, "h")
		if err := os.Symlink(rootDir, link); err != nil {
			t.Fatal(err)
		}
		testenv.UseHome(t, link)
		key := filepath.Join(link, ".config", "whisper", "key")
		assertRefusedSymlink(t, MkdirAllFor(key))
		assertRefusedSymlink(t, WriteFile(key, []byte("k")))
		emptyDir(t, rootDir)
	})

	t.Run("hard-linked leaf", func(t *testing.T) {
		target, before := canary(t)
		key := filepath.Join(home, "key") // the sudo user's home: a user can make names in it
		t.Cleanup(func() { _ = os.Remove(key) })
		if err := os.Link(target, key); err != nil {
			t.Skipf("cannot hard link here: %v", err)
		}
		if err := WriteFile(key, []byte("k")); !errors.Is(err, ErrHardlinkRefused) {
			t.Fatalf("want a hard-link refusal, got %v", err)
		}
		assertCanaryUntouched(t, target, before)
	})
}
