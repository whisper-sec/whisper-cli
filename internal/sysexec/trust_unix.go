// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package sysexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// trustedDirs is where a privileged process looks for a tool named without a slash, in order.
// The standard four come first on every unix: they are where the system's own tools live, and on
// every platform whisper ships for they are root's alone. The system profiles of NixOS
// (/run/current-system/sw) and Guix System (/run/current-system/profile) follow, because there the
// standard four hold little more than sh and env and every other system tool lives in the profile.
// Their entries are links into a store (/nix/store, /gnu/store) that is root-owned, group-writable
// by the build users and sticky, which the sticky rule in trustedNode accepts as root's alone, as
// the installers' path_trust does.
var trustedDirs = []string{
	"/usr/sbin", "/usr/bin", "/sbin", "/bin",
	"/run/current-system/sw/bin", "/run/current-system/sw/sbin",
	"/run/current-system/profile/bin", "/run/current-system/profile/sbin",
}

// pinned names the tools whose one true home is known, so a privileged lookup goes straight there
// rather than taking the first match in trustedDirs.
var pinned = map[string]map[string]string{
	"darwin": {
		"networksetup": "/usr/sbin/networksetup",
		"open":         "/usr/bin/open",
		"launchctl":    "/bin/launchctl",
	},
}

// extra names further absolute homes for a tool that is not part of the base system and so is
// commonly installed elsewhere. Each is held to the same ownership check as everything else, as
// written and as resolved, so a directory a user owns (Homebrew's /usr/local/bin on an Intel Mac)
// is refused, not trusted, and so is a link there that points at a root-owned binary.
var extra = map[string][]string{
	"tailscale": {"/usr/local/bin/tailscale"},
}

// TrustedPath is the PATH a privileged process resolves tools from, and the PATH it hands them.
func TrustedPath() string { return strings.Join(trustedDirs, ":") }

// privileged reports whether tools must come from TrustedPath. A variable so a test can stand in
// for a privileged process; production never assigns it.
var privileged = Privileged

// trustedUID reports whether an owner is one a privileged process trusts: root. A variable so a
// test, which cannot create root-owned files, can stand its own uid in; the mode rule in
// trustedNode stays exactly as production applies it.
var trustedUID = func(uid uint32) bool { return uid == 0 }

// trustedNode reports whether one path component is root's alone, by the rule the installers'
// path_trust applies (scripts/install.sh), so the two never disagree about a directory:
//   - its owner is root, whatever it is;
//   - a symlink's mode means nothing, so its owner alone decides (where it leads is judged on
//     its own);
//   - a sticky directory passes even when its group or everyone can write it, because nobody
//     but root can then rename or remove what root owns in it (/tmp, /nix/store, /gnu/store);
//   - anything else must be closed to group and other writes.
func trustedNode(st *syscall.Stat_t) bool {
	if !trustedUID(st.Uid) {
		return false
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFLNK:
		return true
	case syscall.S_IFDIR:
		if st.Mode&syscall.S_ISVTX != 0 {
			return true
		}
	}
	return uint32(st.Mode)&0o022 == 0
}

// refuse is the one shape of a refusal: what would have run, the component that fails, its owner
// and mode, and the command that fixes it, so the operator reading it knows what to change.
func refuse(target, kind, node string, st *syscall.Stat_t) error {
	var fix []string
	if !trustedUID(st.Uid) {
		fix = append(fix, "sudo chown root "+node)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFLNK && uint32(st.Mode)&0o022 != 0 {
		fix = append(fix, "sudo chmod go-w "+node)
	}
	return fmt.Errorf("sysexec: refusing to run %s as root: %w: the %s %s is owned by uid %d with mode %04o, so an account other than root can change it; fix: %s",
		target, errUntrusted, kind, node, st.Uid, uint32(st.Mode)&0o7777, strings.Join(fix, " && "))
}

// Privileged reports whether this process holds more than an ordinary user's reach: it runs as
// root, or (on Linux) it holds any effective capability, which an exec would pass on to the
// binary it runs.
func Privileged() bool {
	if os.Geteuid() == 0 {
		return true
	}
	caps, _ := effectiveCaps()
	return caps != 0
}

// errUntrusted is wrapped by every refusal of a binary that fails the ownership check.
var errUntrusted = errors.New("its location is not root's alone")

// resolveTrusted finds name for a privileged process. found is the path it was found at, which a
// lookup reports; real is the verified file it resolves to, which is what gets executed.
func resolveTrusted(name string) (found, real string, err error) {
	if name == "" {
		return "", "", errors.New("sysexec: no command")
	}
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			return "", "", fmt.Errorf("sysexec: refusing the relative path %q while privileged; name a system tool or an absolute path", name)
		}
		real, err := verify(name)
		return name, real, err
	}
	var candidates []string
	if p, ok := pinned[runtime.GOOS][name]; ok {
		candidates = []string{p}
	} else {
		for _, d := range trustedDirs {
			candidates = append(candidates, filepath.Join(d, name))
		}
		candidates = append(candidates, extra[name]...)
	}
	for _, c := range candidates {
		if _, serr := os.Lstat(c); serr != nil {
			continue
		}
		// The first one present is the one: a system tool that fails the check is reported, never
		// passed over for a copy further down the list.
		real, err := verify(c)
		return c, real, err
	}
	return "", "", &os.PathError{Op: "exec", Path: name, Err: fmt.Errorf(
		"%w: not found in %s (running privileged, whisper does not run tools from the inherited PATH)",
		os.ErrNotExist, TrustedPath())}
}

// verify resolves path to the file it names and checks it twice, as path_trust does. As written:
// path itself and every directory above it to "/", each taken as itself without following a link
// at that name, so a link in a directory somebody else owns (Homebrew's /usr/local/bin on an Intel
// Mac) is refused even when it points at a root-owned binary, because they could re-point it. As
// resolved: the file it lands on and every directory above that. The returned path has no symlink
// left in it, so executing it cannot be redirected by a link anyone could change after the check.
func verify(path string) (string, error) {
	var st syscall.Stat_t
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		if err := syscall.Lstat(p, &st); err != nil {
			return "", fmt.Errorf("sysexec: %s: %w", p, err)
		}
		if !trustedNode(&st) {
			kind := "directory"
			switch {
			case st.Mode&syscall.S_IFMT == syscall.S_IFLNK:
				kind = "link"
			case p == filepath.Clean(path):
				kind = "file"
			}
			return "", refuse(path, kind, p, &st)
		}
		if p == "/" || p == "." {
			break
		}
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("sysexec: %s: %w", path, err)
	}
	if err := syscall.Stat(real, &st); err != nil {
		return "", fmt.Errorf("sysexec: %s: %w", real, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0o111 == 0 {
		return "", fmt.Errorf("sysexec: %s is not an executable file", real)
	}
	if !trustedNode(&st) {
		return "", refuse(real, "file", real, &st)
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		if err := syscall.Stat(dir, &st); err != nil {
			return "", fmt.Errorf("sysexec: %s: %w", dir, err)
		}
		if !trustedNode(&st) {
			return "", refuse(real, "directory", dir, &st)
		}
		if dir == "/" || dir == "." {
			break
		}
	}
	return real, nil
}
