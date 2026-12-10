// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package sysexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// actPrivileged makes this package resolve as a privileged process for the rest of the test.
func actPrivileged(t *testing.T) {
	t.Helper()
	saved := privileged
	privileged = func() bool { return true }
	t.Cleanup(func() { privileged = saved })
}

// trustDirs replaces the system directories with the test's own, and trusts files the test's
// user owns as the real check trusts root's, keeping the rest of the rule (no group or other
// write) exactly as production applies it.
func trustDirs(t *testing.T, dirs ...string) {
	t.Helper()
	savedDirs, savedUID := trustedDirs, trustedUID
	trustedDirs = dirs
	uid := uint32(os.Getuid())
	trustedUID = func(u uint32) bool { return u == 0 || u == uid }
	t.Cleanup(func() { trustedDirs, trustedUID = savedDirs, savedUID })
}

// closedDir is a fresh directory every ancestor of which passes the rule above. t.TempDir sits
// under /tmp, which is world-writable, so the chain starts at the test's own home-like dir.
func closedDir(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp(closedRoot(t), "d")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	return base
}

// closedRoot is a directory owned by the test's user (or root) whose whole chain up to "/" is
// closed to group and other writes, or the test skips: some CI homes are group-writable.
func closedRoot(t *testing.T) string {
	t.Helper()
	for _, c := range []string{os.Getenv("HOME"), "/var/tmp"} {
		if c == "" {
			continue
		}
		if chainClosed(c) {
			return c
		}
	}
	t.Skip("no directory on this host whose chain to / is closed to group and other writes")
	return ""
}

func chainClosed(dir string) bool {
	uid := uint32(os.Getuid())
	for d := dir; ; d = filepath.Dir(d) {
		var st syscall.Stat_t
		if syscall.Stat(d, &st) != nil || (st.Uid != 0 && st.Uid != uid) || st.Mode&0o022 != 0 {
			return false
		}
		if d == "/" {
			return true
		}
	}
}

func writeTool(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// A tool planted earlier in the inherited PATH is never run by a privileged process: the lookup
// goes to the trusted directories, and the child sees only the trusted PATH.
func TestPrivilegedNeverRunsAToolPlantedOnTheInheritedPath(t *testing.T) {
	actPrivileged(t)
	planted := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	writeTool(t, planted, "systool", "touch "+marker+"; echo planted")
	good := closedDir(t)
	writeTool(t, good, "systool", "echo trusted")
	trustDirs(t, good)
	t.Setenv("PATH", planted+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := Command("systool").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "trusted" {
		t.Fatalf("ran %q, want the trusted copy", out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the planted tool ran")
	}
}

// The same, against the real system directories and the real root-ownership rule: sh comes from
// /usr/bin or /bin, never from a directory the test put first on PATH, and the child's PATH is
// the trusted one, so a script's own commands resolve there too.
func TestPrivilegedResolvesTheRealShellAndHandsItTheTrustedPath(t *testing.T) {
	actPrivileged(t)
	planted := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	writeTool(t, planted, "sh", "touch "+marker)
	writeTool(t, planted, "env", "touch "+marker)
	t.Setenv("PATH", planted+string(os.PathListSeparator)+os.Getenv("PATH"))
	testenv.HermeticHome(t) // a HOME the child must not inherit

	out, err := Command("sh", "-c", `echo "$PATH|$HOME"; env >/dev/null`).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != TrustedPath()+"|" {
		t.Fatalf("child saw %q, want PATH=%s and no HOME", got, TrustedPath())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a planted tool ran")
	}
	found, err := LookPath("sh")
	if err != nil || !strings.HasPrefix(found, "/") || strings.HasPrefix(found, planted) {
		t.Fatalf("LookPath(sh) = %q, %v", found, err)
	}
}

// A binary in a directory its group can write is refused, not run, and the refusal says why.
func TestPrivilegedRefusesAGroupWritableDirectory(t *testing.T) {
	actPrivileged(t)
	good := closedDir(t)
	open := filepath.Join(good, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "ran")
	writeTool(t, open, "systool", "touch "+marker)
	if err := os.Chmod(open, 0o775); err != nil {
		t.Fatal(err)
	}
	trustDirs(t, open)

	err := Command("systool").Run()
	if err == nil || !errors.Is(err, errUntrusted) || !strings.Contains(err.Error(), open) {
		t.Fatalf("got %v, want a refusal naming %s", err, open)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("the tool in a group-writable directory ran")
	}
	if _, lerr := LookPath("systool"); lerr == nil {
		t.Fatal("LookPath trusted a group-writable directory")
	}
}

// A group-writable binary, and an absolute path through a group-writable ancestor, are refused.
func TestPrivilegedRefusesAWritableBinaryAndAWritableAncestor(t *testing.T) {
	actPrivileged(t)
	trustDirs(t)
	good := closedDir(t)
	tool := writeTool(t, good, "systool", "true")
	if err := os.Chmod(tool, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := Command(tool).Run(); !errors.Is(err, errUntrusted) {
		t.Fatalf("group-writable binary: got %v", err)
	}
	if err := os.Chmod(tool, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Command(tool).Run(); err != nil {
		t.Fatalf("the same binary closed again must run: %v", err)
	}
	if err := os.Chmod(good, 0o757); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(good, 0o755) })
	if err := Command(tool).Run(); !errors.Is(err, errUntrusted) {
		t.Fatalf("other-writable ancestor: got %v", err)
	}
}

// openDir is a directory everyone can write, without the sticky bit: anybody can replace what
// is in it, so nothing under it is root's alone. Set explicitly, so the test does not depend on
// the umask or on the sticky /tmp above it.
func openDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	return d
}

// A link from a trusted directory to a file elsewhere is judged by where it lands: the binary
// that runs is the verified target, and a target in a directory anybody can change is refused.
func TestPrivilegedJudgesALinkByItsTarget(t *testing.T) {
	actPrivileged(t)
	good := closedDir(t)
	elsewhere := writeTool(t, openDir(t), "real", "echo elsewhere")
	if err := os.Symlink(elsewhere, filepath.Join(good, "systool")); err != nil {
		t.Fatal(err)
	}
	trustDirs(t, good)
	if err := Command("systool").Run(); !errors.Is(err, errUntrusted) {
		t.Fatalf("a link into a world-writable tree: got %v", err)
	}
}

// Not found is a clear not-exist error that names the trusted PATH, never a silent fallback.
func TestPrivilegedMissingToolNamesTheTrustedPath(t *testing.T) {
	actPrivileged(t)
	trustDirs(t, closedDir(t))
	err := CommandContext(context.Background(), "no-such-whisper-tool").Run()
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "inherited PATH") {
		t.Fatalf("got %v", err)
	}
	if err := Command("bin/sh").Run(); err == nil || !strings.Contains(err.Error(), "relative path") {
		t.Fatalf("relative path: got %v", err)
	}
}

// argv[0] stays the name the caller gave, which a multi-call binary dispatches on.
func TestPrivilegedKeepsTheCallersArgvZero(t *testing.T) {
	actPrivileged(t)
	good := closedDir(t)
	writeTool(t, good, "systool", `echo "$0"`)
	trustDirs(t, good)
	c := Command("systool")
	if c.Args[0] != "systool" || !filepath.IsAbs(c.Path) {
		t.Fatalf("Args[0]=%q Path=%q", c.Args[0], c.Path)
	}
}

// Unprivileged, nothing changes: the inherited PATH and environment, exactly as exec.Command.
func TestUnprivilegedIsExecCommand(t *testing.T) {
	saved := privileged
	privileged = func() bool { return false }
	t.Cleanup(func() { privileged = saved })
	planted := t.TempDir()
	writeTool(t, planted, "systool", "echo planted-$WHISPER_SYSEXEC_T")
	t.Setenv("PATH", planted+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("WHISPER_SYSEXEC_T", "kept")
	out, err := Command("systool").Output()
	if err != nil || strings.TrimSpace(string(out)) != "planted-kept" {
		t.Fatalf("got %q %v", out, err)
	}
}

// Running as real root (the root suites), the real rule holds with no seam at all.
func TestAsRootTheRealRuleHolds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if !Privileged() {
		t.Fatal("root must be privileged")
	}
	// Not sticky and open to everyone: the sticky /tmp above it would, by the path_trust rule,
	// leave a root-owned file in root's own directory trusted.
	planted := openDir(t)
	marker := filepath.Join(planted, "ran")
	writeTool(t, planted, "sh", "touch "+marker)
	t.Setenv("PATH", planted+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := Command("sh", "-c", "true").Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("root ran a planted sh")
	}
	if err := Command(filepath.Join(planted, "sh")).Run(); !errors.Is(err, errUntrusted) {
		t.Fatalf("root ran a tool under /tmp: %v", err)
	}
}

// A link in a directory somebody else owns is refused even when it points at a root-owned
// binary, because its owner decides where it points (a link to /bin/sh named tailscale is still
// a root-owned binary). The candidate's own chain is judged as written, not only the target it
// resolves to.
func TestPrivilegedRefusesALinkInADirectoryAnotherAccountOwns(t *testing.T) {
	actPrivileged(t)
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	// The real rule for the owner: root only. The test's own directory is then "another account".
	userDir := closedDir(t)
	link := filepath.Join(userDir, "tailscale")
	if err := os.Symlink(sh, link); err != nil {
		t.Fatal(err)
	}
	savedDirs := trustedDirs
	trustedDirs = []string{userDir}
	t.Cleanup(func() { trustedDirs = savedDirs })
	if os.Geteuid() == 0 {
		// As real root the temp tree is root's; hand the directory to somebody else.
		if err := os.Lchown(userDir, 65534, -1); err != nil {
			t.Skipf("chown: %v", err)
		}
	}
	_, lerr := LookPath("tailscale")
	if lerr == nil || !errors.Is(lerr, errUntrusted) || !strings.Contains(lerr.Error(), userDir) {
		t.Fatalf("a link in a user-owned directory to %s: got %v, want a refusal naming %s", sh, lerr, userDir)
	}
	if err := Command(link, "-c", "true").Run(); !errors.Is(err, errUntrusted) {
		t.Fatalf("the absolute path through the same link: got %v", err)
	}
}

// On NixOS the system profile is a chain of root-owned links into a store that is
// root-owned, writable by the build group and sticky. Such a tree resolves; the same store
// without the sticky bit is refused, with a message that names the directory, its owner and mode
// and the command that fixes it.
func TestPrivilegedResolvesANixOSShapedProfile(t *testing.T) {
	actPrivileged(t)
	root := closedDir(t)
	store := filepath.Join(root, "nix", "store")
	pkg := filepath.Join(store, "abc-systool-1.0", "bin")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTool(t, pkg, "systool", "true")
	if err := os.Chmod(store, os.ModeSticky|0o775); err != nil {
		t.Fatal(err)
	}
	sw := filepath.Join(root, "run", "current-system", "sw", "bin")
	if err := os.MkdirAll(sw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(pkg, "systool"), filepath.Join(sw, "systool")); err != nil {
		t.Fatal(err)
	}
	trustDirs(t, "/nonexistent/usr/bin", sw)

	got, err := LookPath("systool")
	if err != nil || got != filepath.Join(sw, "systool") {
		t.Fatalf("NixOS-shaped profile: %q %v", got, err)
	}
	if err := Command("systool").Run(); err != nil {
		t.Fatalf("NixOS-shaped profile must run: %v", err)
	}

	// The same store, group-writable and not sticky: anyone in the build group can change it.
	if err := os.Chmod(store, 0o775); err != nil {
		t.Fatal(err)
	}
	_, err = LookPath("systool")
	if err == nil || !errors.Is(err, errUntrusted) {
		t.Fatalf("a group-writable, non-sticky store: got %v", err)
	}
	for _, want := range []string{"the directory " + store, "mode 0775", "owned by uid ", "fix: sudo chmod go-w " + store} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not say %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "only root can change") {
		t.Fatalf("refusal kept the old wording: %q", err)
	}
}

// The trusted directories carry the NixOS and Guix system profiles, after the standard four, so a
// distro's own tool is found there and never ahead of /usr/bin.
func TestTrustedDirsListTheSystemProfilesAfterTheStandardOnes(t *testing.T) {
	want := []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin",
		"/run/current-system/sw/bin", "/run/current-system/sw/sbin",
		"/run/current-system/profile/bin", "/run/current-system/profile/sbin"}
	if strings.Join(trustedDirs, ":") != strings.Join(want, ":") || TrustedPath() != strings.Join(want, ":") {
		t.Fatalf("trustedDirs = %v, want %v", trustedDirs, want)
	}
}

// The sticky rule is path_trust's (scripts/install.sh), case by case: a sticky directory passes
// whatever its group and other bits; a non-sticky one passes only closed to both; a link passes
// on its owner alone; a file passes only closed to both, sticky or not.
func TestTrustedNodeMatchesPathTrust(t *testing.T) {
	cases := []struct {
		mode uint32
		uid  uint32
		want bool
	}{
		{syscall.S_IFDIR | 0o755, 0, true},
		{syscall.S_IFDIR | 0o775, 0, false},
		{syscall.S_IFDIR | 0o757, 0, false},
		{syscall.S_IFDIR | syscall.S_ISVTX | 0o777, 0, true}, // /tmp
		{syscall.S_IFDIR | syscall.S_ISVTX | 0o775, 0, true}, // /nix/store
		{syscall.S_IFDIR | syscall.S_ISVTX | 0o776, 0, true}, // sticky, no other exec: path_trust's T
		{syscall.S_IFDIR | syscall.S_ISVTX | 0o755, 1000, false},
		{syscall.S_IFLNK | 0o777, 0, true},
		{syscall.S_IFLNK | 0o777, 1000, false},
		{syscall.S_IFREG | 0o755, 0, true},
		{syscall.S_IFREG | 0o775, 0, false},
		{syscall.S_IFREG | syscall.S_ISVTX | 0o777, 0, false},
		{syscall.S_IFDIR | 0o755, 1000, false},
	}
	for _, c := range cases {
		var st syscall.Stat_t
		reflect.ValueOf(&st).Elem().FieldByName("Mode").SetUint(uint64(c.mode)) // uint16 on the BSDs
		st.Uid = c.uid
		if got := trustedNode(&st); got != c.want {
			t.Errorf("mode %o uid %d: trustedNode = %v, want %v", c.mode, c.uid, got, c.want)
		}
	}
}
