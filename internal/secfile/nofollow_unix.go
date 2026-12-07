// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// nofollow_unix.go is how this package acts on a path when it runs as root.
//
// # Why root is different
//
// As an ordinary user, following a symlink is harmless: whatever the link points at, the
// kernel only lets this process do what the user could have done by hand. As root that stops
// being true. A sudo that keeps the invoking user's HOME (macOS by default, or a sudoers
// env_keep) points root at ~/.config/whisper, a directory the user controls, and every
// path-based call there (open, chmod, chown, mkdir, rename, link, remove) follows whatever link
// the user left in it, so a link at the leaf or in a parent would send root's write somewhere
// other than the file it meant to change.
//
// Checking first and acting by path afterwards does not close that, because a user who owns a
// directory on the path can swap a component between the check and the call. So when euid is
// 0, every operation here walks the path itself, from "/", one component at a time with
// openat(O_NOFOLLOW), holding a descriptor on each directory it passes through. Every step is
// taken relative to a descriptor the walk already verified, and the chmod, chown, create,
// rename, link and unlink land on descriptors (Fchmod, Fchown, openat, renameat, linkat,
// unlinkat), so what gets changed is exactly the object that was checked. (A path is spelled
// out again only to restart a walk at "/" after a trusted absolute link, and that walk is
// checked step by step like the first.)
//
// # Which symlinks root still follows
//
// The walk is TRUSTED while every directory it has passed through, from "/" down, is owned by
// root and writable by nobody else: then nothing on the way could have been put there by anyone
// but root. A symlink met while the walk is trusted is followed, which keeps the operating
// system's own links working (macOS's /etc, /var and /tmp, a distribution's /home -> /var/home).
// The first directory that fails that test taints the walk for good, and from then on no
// symlink is followed at all, however root-owned the directory holding it looks: below a
// directory a user controls, the user chooses what everything else looks like (a filesystem
// they mounted, a root-owned directory left over from an earlier sudo and renamed into place).
// Mode bits are what is judged; a macOS ACL granting a user add_file on a root-owned 0755
// directory is not seen, which is why the rule asks for root-owned AND closed rather than
// merely root-owned.
//
// Inside a tainted directory the leaf is judged too: an existing file that is not a regular
// file with one name, owned by root or by the user the file would be handed to, is refused, so
// a fifo, a device, a second name for someone else's file or a file a third user owns cannot
// be made to receive what root writes.
//
// # What this deliberately breaks
//
// A dotfile manager that links ~/.config into a repository, or a project reached through a
// link in the user's home, now fails under a HOME-keeping sudo with an error that says what to
// do (use the real path, or run without sudo). Following the link "because it stays in the
// user's own files" would need root to decide what the user could have done by hand, which is
// the kernel's job and not one to imitate here.
//
// # What it does NOT change
//
// A process that is not root keeps the plain os calls it always used. The walk exists for the
// one case where following a link crosses a privilege boundary.

// ErrSymlinkRefused is returned, wrapped, when a root process meets a symlink it will not
// follow. errors.Is matches it.
var ErrSymlinkRefused = errors.New("refusing to follow a symlink while running as root")

// ErrHardlinkRefused is returned, wrapped, when a root process is asked to act on a regular
// file that has more than one name. A second name is how a user who cannot plant a symlink can
// still aim root at a file they do not own.
var ErrHardlinkRefused = errors.New("refusing to act on a file with more than one hard link while running as root")

// ErrForeignFileRefused is returned, wrapped, when a root process would write into an existing
// object, in a directory a user controls, that is not a regular file belonging to root or to the
// user the file would be handed to.
var ErrForeignFileRefused = errors.New("refusing to write into a file root does not own while running as root")

// privileged reports whether this process must walk paths itself. A variable so a test that
// is not root can drive the walk; production never assigns it.
var privileged = func() bool { return os.Geteuid() == 0 }

// trustedDir reports whether a directory keeps the walk trusted: owned by root and writable by
// nobody else. A variable so a test, which cannot create root-owned directories, can stand its
// own directories in for root's.
var trustedDir = func(st *unix.Stat_t) bool { return st.Uid == 0 && uint32(st.Mode)&0o022 == 0 }

// maxSymlinkHops bounds how many links one walk may follow, as the kernel's own limit does
// (40 on Linux, 32 on darwin), so a loop of trusted links is an error rather than a spin.
const maxSymlinkHops = 40

// maxWalkSteps bounds the walk as a whole. Each step consumes a component or follows a link,
// so only a directory deleted and recreated underneath the walk over and over could reach it.
const maxWalkSteps = 4096

// probeFlags opens an existing object only to change its mode or owner. O_NONBLOCK keeps a fifo
// from blocking the open; nothing is ever read through it.
const probeFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

// errMagicLink marks a link whose target is not a path at all: Linux's /proc/<pid>/fd entries
// read as "pipe:[123]" or "socket:[456]" and can only be followed by the kernel. Only ever met in
// a trusted walk (procfs is root's), and only in a directory on procfs, where the leaf it names
// is opened through the kernel; a link elsewhere that merely reads like one is an ordinary link.
var errMagicLink = errors.New("a /proc magic link")

func isMagicTarget(target string) bool {
	return !strings.HasPrefix(target, "/") && !strings.Contains(target, "/") &&
		(strings.Contains(target, ":[") || strings.HasPrefix(target, "anon_inode:"))
}

// walker carries one walk's state: the directory it holds, the real path of that directory, how
// many links it has followed, and the first directory that tainted it, if any.
type walker struct {
	fd        int
	real      string
	hops      int
	tainted   bool
	taintPath string
	taintUID  uint32
	taintMode uint32
}

func (w *walker) close() {
	if w.fd >= 0 {
		_ = unix.Close(w.fd)
		w.fd = -1
	}
}

// enter makes fd, the directory at real, the walk's current directory and records whether it
// taints the walk.
func (w *walker) enter(fd int, real string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return &os.PathError{Op: "fstat", Path: real, Err: err}
	}
	w.close()
	w.fd, w.real = fd, real
	if !w.tainted && !trustedDir(&st) && !kernelTrusted(fd, &st) {
		w.tainted, w.taintPath, w.taintUID, w.taintMode = true, real, st.Uid, uint32(st.Mode)&0o7777
	}
	return nil
}

func (w *walker) refusal(path string) error {
	return &os.PathError{Op: "open", Path: path, Err: fmt.Errorf(
		"%w: %s (owned by uid %d, mode %04o) can be changed by someone other than root, and whisper "+
			"follows no link below such a directory while running as root (use the real path, for "+
			"example cd \"$(pwd -P)\", replace the link with a real directory or file, or run whisper "+
			"without sudo)", ErrSymlinkRefused, w.taintPath, w.taintUID, w.taintMode)}
}

// follow consumes the symlink name found in w's current directory: it refuses it once the walk
// is tainted, and otherwise returns the components of its target, restarting the walk at "/"
// for an absolute one.
func (w *walker) follow(name string) ([]string, error) {
	path := filepath.Join(w.real, name)
	if w.tainted {
		return nil, w.refusal(path)
	}
	w.hops++
	if w.hops > maxSymlinkHops {
		return nil, &os.PathError{Op: "open", Path: path, Err: unix.ELOOP}
	}
	target, err := readlinkat(w.fd, name)
	if err != nil {
		return nil, &os.PathError{Op: "readlink", Path: path, Err: err}
	}
	if isMagicTarget(target) && onProcfs(w.fd) {
		return nil, errMagicLink
	}
	if strings.HasPrefix(target, "/") {
		fd, err := openRoot()
		if err != nil {
			return nil, err
		}
		if err := w.enter(fd, "/"); err != nil {
			return nil, err
		}
	}
	return splitPath(target), nil
}

// splitPath turns a path into the components the walk consumes. A leading "/" is the caller's
// business (it restarts the walk at the root); empty and "." components are dropped.
func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

func openRoot() (int, error) {
	fd, err := unix.Open("/", walkDirFlags&^unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	return fd, nil
}

// reopenDir opens the directory w holds for reading, which an fchmod, fchown or fsync needs and
// a walk descriptor (O_PATH on Linux) does not allow.
func reopenDir(fd int) (int, error) {
	return unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// newWalker starts a walk at "/" carrying hops links already followed.
func newWalker(hops int) (*walker, error) {
	fd, err := openRoot()
	if err != nil {
		return nil, err
	}
	w := &walker{fd: -1, hops: hops}
	if err := w.enter(fd, "/"); err != nil {
		return nil, err
	}
	return w, nil
}

// walkDir walks to the DIRECTORY at abs, leaving w holding it, with hops links already followed
// by the caller. With mkdir, a missing component is created (mode DirMode) and, when it is
// verifiably the directory this call made, reported to made with a readable descriptor on it,
// which is how MkdirAll hands each directory it creates back to the sudo user.
func walkDir(abs string, hops int, mkdir bool, made func(fd int, real string)) (*walker, error) {
	w, err := newWalker(hops)
	if err != nil {
		return nil, err
	}
	queue := splitPath(abs)
	for steps := 0; len(queue) > 0; steps++ {
		if steps > maxWalkSteps {
			w.close()
			return nil, &os.PathError{Op: "open", Path: abs, Err: unix.ELOOP}
		}
		name := queue[0]
		queue = queue[1:]
		if name == ".." {
			// ".." of a directory held by descriptor is its real parent, never a link.
			nfd, err := unix.Openat(w.fd, "..", walkDirFlags, 0)
			if err != nil {
				w.close()
				return nil, &os.PathError{Op: "open", Path: filepath.Dir(w.real), Err: err}
			}
			if err := w.enter(nfd, filepath.Dir(w.real)); err != nil {
				w.close()
				return nil, err
			}
			continue
		}
		next := filepath.Join(w.real, name)
		nfd, oerr := unix.Openat(w.fd, name, walkDirFlags, 0)
		if oerr == nil {
			if err := w.enter(nfd, next); err != nil {
				w.close()
				return nil, err
			}
			continue
		}
		var st unix.Stat_t
		if serr := unix.Fstatat(w.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
			if mkdir && errors.Is(serr, unix.ENOENT) {
				merr := unix.Mkdirat(w.fd, name, uint32(DirMode))
				if merr != nil && !errors.Is(merr, unix.EEXIST) {
					w.close()
					return nil, &os.PathError{Op: "mkdir", Path: next, Err: merr}
				}
				if merr == nil && made != nil {
					reportMade(w.fd, name, next, made)
				}
				// Whatever is there now, created by us or raced in, the next pass judges it.
				queue = append([]string{name}, queue...)
				continue
			}
			w.close()
			return nil, &os.PathError{Op: "open", Path: next, Err: serr}
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			target, err := w.follow(name)
			if err != nil {
				w.close()
				if errors.Is(err, errMagicLink) {
					return nil, &os.PathError{Op: "open", Path: next, Err: unix.ENOTDIR}
				}
				return nil, err
			}
			queue = append(target, queue...)
			continue
		}
		w.close()
		return nil, &os.PathError{Op: "open", Path: next, Err: oerr}
	}
	return w, nil
}

// reportMade hands made the directory name just created in dirfd, but only after checking it is
// the empty directory this process made, so a directory a user renames into that name in the
// instant after mkdirat is never the one handed over.
func reportMade(dirfd int, name, real string, made func(int, string)) {
	cfd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(cfd)
	var st unix.Stat_t
	if unix.Fstat(cfd, &st) != nil || st.Uid != uint32(os.Geteuid()) || !dirIsEmpty(cfd) {
		return
	}
	made(cfd, real)
}

// dirIsEmpty reports whether the directory open on fd has no entries but "." and "..". It reads
// the entries rather than trusting st_nlink, which btrfs and some network filesystems report as
// 1 for every directory.
func dirIsEmpty(fd int) bool {
	buf := make([]byte, 4096)
	for {
		n, err := unix.ReadDirent(fd, buf)
		if err != nil {
			return false
		}
		if n <= 0 {
			return true
		}
		if _, count, _ := unix.ParseDirent(buf[:n], 1, nil); count > 0 {
			return false
		}
	}
}

// leaf is an object at the end of a walk: the directory holding it, its name there and its real
// path. The directory stays open so a caller can create, rename or remove beside it without
// naming any path again. magic marks a trusted /proc magic link the kernel must follow.
type leaf struct {
	dir   *walker
	name  string
	real  string
	magic bool
}

func (l *leaf) close() { l.dir.close() }

// walkParent walks to the directory holding path and returns the leaf name in it WITHOUT
// judging the leaf: for the operations (rename, link, unlink) that act on a name and never
// follow it.
func walkParent(path string) (*leaf, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if abs == "/" {
		return nil, &os.PathError{Op: "open", Path: abs, Err: unix.EISDIR}
	}
	w, err := walkDir(filepath.Dir(abs), 0, false, nil)
	if err != nil {
		return nil, err
	}
	name := filepath.Base(abs)
	return &leaf{dir: w, name: name, real: filepath.Join(w.real, name)}, nil
}

// walkLeaf walks to the directory holding path and settles what its final component is: a
// symlink there is followed (its target walked from the start) while the walk is trusted and
// refused once it is tainted; anything else is returned as is, existing or not. st is the leaf's
// lstat, or nil when it does not exist.
func walkLeaf(path string) (*leaf, *unix.Stat_t, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	hops := 0
	for {
		if abs == "/" {
			return nil, nil, &os.PathError{Op: "open", Path: abs, Err: unix.EISDIR}
		}
		w, err := walkDir(filepath.Dir(abs), hops, false, nil)
		if err != nil {
			return nil, nil, err
		}
		name := filepath.Base(abs)
		l := &leaf{dir: w, name: name, real: filepath.Join(w.real, name)}
		var st unix.Stat_t
		if err := unix.Fstatat(w.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return l, nil, nil
			}
			l.close()
			return nil, nil, &os.PathError{Op: "lstat", Path: l.real, Err: err}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			return l, &st, nil
		}
		target, err := w.follow(name)
		if errors.Is(err, errMagicLink) {
			l.magic = true
			return l, &st, nil
		}
		if err != nil {
			l.close()
			return nil, nil, err
		}
		hops = w.hops
		abs = filepath.Join(append([]string{w.real}, target...)...)
		l.close()
	}
}

func sameFile(a, b *unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }

func isReg(st *unix.Stat_t) bool { return st.Mode&unix.S_IFMT == unix.S_IFREG }
func isDir(st *unix.Stat_t) bool { return st.Mode&unix.S_IFMT == unix.S_IFDIR }

func hardlinkRefusal(path string, st *unix.Stat_t) error {
	return &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("%w: it has %d names", ErrHardlinkRefused, uint64(st.Nlink))}
}

// existing is an object openExisting reached: fd is -1 for a fifo, socket, device or magic
// link, which is never opened because opening a device can have side effects and this package
// never re-permissions one anyway.
type existing struct {
	fd   int
	st   unix.Stat_t
	real string
}

func (e *existing) close() {
	if e.fd >= 0 {
		_ = unix.Close(e.fd)
	}
}

// openExisting opens an existing object for an fchmod or fchown. The object opened is checked
// to be the one the walk lstat'ed, so a swap between the two is refused rather than acted on,
// and a regular file with a second name is refused in a directory a user controls. In a
// directory only root can change, a second name can only be root's own (a hard-link-into-place
// in flight, or one a crash left behind), and refusing it would lock root out of its own file.
func openExisting(path string) (*existing, error) {
	l, lst, err := walkLeaf(path)
	if err != nil {
		return nil, err
	}
	defer l.close()
	if lst == nil {
		return nil, &os.PathError{Op: "open", Path: l.real, Err: unix.ENOENT}
	}
	if l.magic || (!isReg(lst) && !isDir(lst)) {
		return &existing{fd: -1, st: *lst, real: l.real}, nil
	}
	fd, err := unix.Openat(l.dir.fd, l.name, probeFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: l.real, Err: err}
	}
	e := &existing{fd: fd, real: l.real}
	if err := unix.Fstat(fd, &e.st); err != nil {
		e.close()
		return nil, &os.PathError{Op: "fstat", Path: l.real, Err: err}
	}
	if !sameFile(&e.st, lst) {
		e.close()
		return nil, &os.PathError{Op: "open", Path: l.real, Err: errors.New("it changed while being opened")}
	}
	if l.dir.tainted && isReg(&e.st) && e.st.Nlink > 1 {
		e.close()
		return nil, hardlinkRefusal(l.real, &e.st)
	}
	return e, nil
}

// hardenNoFollow is Harden and HardenDir for a root process: the same guards, judged on the
// object the walk reached, and the chmod on its descriptor.
func hardenNoFollow(path string, wantDir bool) error {
	e, err := openExisting(path)
	if err != nil {
		return err
	}
	defer e.close()
	switch {
	case wantDir && !isDir(&e.st):
		return fmt.Errorf("%s is not a directory: Harden is the one that takes files", e.real)
	case !wantDir && isDir(&e.st):
		return fmt.Errorf("%s is a directory: HardenDir is the one that takes those", e.real)
	case e.fd < 0:
		// A fifo, socket or device the operator chose deliberately: Harden skips those.
		return nil
	}
	mode := FileMode
	if wantDir {
		mode = DirMode
	}
	if err := unix.Fchmod(e.fd, uint32(mode)); err != nil {
		return &os.PathError{Op: "chmod", Path: e.real, Err: err}
	}
	return nil
}

// reownNoFollow is ReownForSudo's chown for a root process: the decision is taken on the real
// path the walk reached, and the chown lands on its descriptor.
func reownNoFollow(path string) {
	e, err := openExisting(path)
	if err != nil {
		return
	}
	defer e.close()
	if e.fd >= 0 {
		reownFD(e.fd, e.real)
	}
}

// reownFD hands the object open on fd to the sudo user when its real path qualifies.
func reownFD(fd int, real string) {
	if _, uid, gid, ok := reownTarget(real, "unix", 0); ok {
		_ = unix.Fchown(fd, uid, gid)
	}
}

// keepOwner is KeepOwner on unix.
func keepOwner(path string, before os.FileInfo) {
	if before == nil || !privileged() || !before.Mode().IsRegular() {
		return
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 || st.Nlink != 1 {
		return
	}
	e, err := openExisting(path)
	if err != nil {
		return
	}
	defer e.close()
	if e.fd >= 0 && isReg(&e.st) {
		_ = unix.Fchown(e.fd, int(st.Uid), int(st.Gid))
	}
}

// mayReceive reports whether root may write into (or, with read, read from) the existing object
// st at real, found in a directory a user controls: only a regular file with one name and, for a
// write, one that belongs to root or to the user it would be handed to. Reading a file the user
// owns is harmless; reading one that is a second name for root's is what the link check stops.
// In a directory only root can change, anything goes, as it always did (an operator's
// /dev/stdout, a service account's file under /var/lib).
func mayReceive(w *walker, real string, st *unix.Stat_t, read bool) error {
	if !w.tainted {
		return nil
	}
	if !isReg(st) {
		return &os.PathError{Op: "open", Path: real, Err: fmt.Errorf("%w: it is not a regular file", ErrForeignFileRefused)}
	}
	if st.Nlink > 1 {
		return hardlinkRefusal(real, st)
	}
	if read || st.Uid == uint32(os.Geteuid()) { // root's own, as root
		return nil
	}
	if _, uid, _, ok := reownTarget(real, "unix", 0); ok && st.Uid == uint32(uid) {
		return nil
	}
	return &os.PathError{Op: "open", Path: real, Err: fmt.Errorf("%w: it belongs to uid %d", ErrForeignFileRefused, st.Uid)}
}

// openFileNoFollow is os.OpenFile for a root process. The leaf is opened with O_NOFOLLOW from a
// descriptor on its verified directory; in a directory a user controls it is opened
// non-blocking and must be a regular file with one name that root may write into (mayReceive),
// checked again on the descriptor; and O_TRUNC is applied only after those checks, by
// ftruncate.
func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, *leaf, error) {
	l, lst, err := walkLeaf(path)
	if err != nil {
		return nil, nil, err
	}
	read := flag&(unix.O_WRONLY|unix.O_RDWR) == 0
	if lst != nil && !l.magic {
		// Judged before the open too, so a planted fifo is refused for what it is rather than
		// by the open's ENXIO; the descriptor is judged again below, after the open.
		if err := mayReceive(l.dir, l.real, lst, read); err != nil {
			l.close()
			return nil, nil, err
		}
	}
	oflag := (flag &^ unix.O_TRUNC) | unix.O_CLOEXEC
	if l.magic {
		// procfs is root's own, and the kernel is the only thing that can follow this link.
		fd, err := unix.Openat(l.dir.fd, l.name, oflag, uint32(perm))
		if err != nil {
			l.close()
			return nil, nil, &os.PathError{Op: "open", Path: l.real, Err: err}
		}
		return os.NewFile(uintptr(fd), l.real), l, nil
	}
	oflag |= unix.O_NOFOLLOW
	if l.dir.tainted {
		oflag |= unix.O_NONBLOCK
	}
	fd, err := unix.Openat(l.dir.fd, l.name, oflag, uint32(perm))
	if err != nil {
		l.close()
		if errors.Is(err, unix.ELOOP) {
			// A link appeared after the walk looked: refuse it like any other.
			return nil, nil, &os.PathError{Op: "open", Path: l.real, Err: fmt.Errorf(
				"%w: a link appeared at the leaf after it was checked (%w); run whisper without sudo, or remove the link",
				ErrSymlinkRefused, err)}
		}
		return nil, nil, &os.PathError{Op: "open", Path: l.real, Err: err}
	}
	fail := func(err error) (*os.File, *leaf, error) {
		_ = unix.Close(fd)
		l.close()
		return nil, nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fail(&os.PathError{Op: "fstat", Path: l.real, Err: err})
	}
	if err := mayReceive(l.dir, l.real, &st, read); err != nil {
		return fail(err)
	}
	if oflag&unix.O_NONBLOCK != 0 && flag&unix.O_NONBLOCK == 0 {
		if err := unix.SetNonblock(fd, false); err != nil {
			return fail(&os.PathError{Op: "fcntl", Path: l.real, Err: err})
		}
	}
	if isReg(&st) {
		if l.dir.tainted && st.Nlink > 1 {
			return fail(hardlinkRefusal(l.real, &st))
		}
		if flag&unix.O_TRUNC != 0 {
			if err := unix.Ftruncate(fd, 0); err != nil {
				return fail(&os.PathError{Op: "truncate", Path: l.real, Err: err})
			}
		}
	}
	return os.NewFile(uintptr(fd), l.real), l, nil
}

// fchmodRegular sets mode on f when it is a regular file, and leaves a fifo or device alone, as
// Harden does.
func fchmodRegular(f *os.File, mode os.FileMode) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory: HardenDir is the one that takes those", f.Name())
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	return f.Chmod(mode)
}

// openPrivateNoFollow is OpenFile for a root process: the private mode lands on the descriptor
// before the caller writes a byte, exactly as the path-based OpenFile does.
func openPrivateNoFollow(path string, flag int) (*os.File, error) {
	f, l, err := openFileNoFollow(path, flag, FileMode)
	if err != nil {
		return nil, err
	}
	defer l.close()
	if err := fchmodRegular(f, FileMode); err != nil {
		f.Close()
		if flag&os.O_EXCL != 0 && flag&os.O_CREATE != 0 {
			_ = unix.Unlinkat(l.dir.fd, l.name, 0)
		}
		return nil, err
	}
	return f, nil
}

// writeFileNoFollow is WriteFile and WriteMachineFile for a root process.
func writeFileNoFollow(path string, data []byte) error {
	f, l, err := openFileNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, FileMode)
	if err != nil {
		return err
	}
	defer l.close()
	if err := fchmodRegular(f, FileMode); err != nil {
		f.Close()
		return err
	}
	_, werr := f.Write(data)
	reownFD(int(f.Fd()), l.real)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// readFileNoFollow is os.ReadFile for a root process: the same walk, and a regular file with a
// second name is refused, so a user cannot read a root-only file back through a link of theirs.
func readFileNoFollow(path string) ([]byte, error) {
	f, l, err := openFileNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	l.close()
	defer f.Close()
	return io.ReadAll(f)
}

// mkdirAllNoFollow is MkdirAll for a root process. Each directory it creates is made private
// (DirMode exactly, whatever the umask) and, inside the sudo user's home, handed back to them,
// not only the leaf: a root-owned ~/.config left behind would lock the user out of their own
// config the next time they ran without sudo. Both happen on a descriptor on the directory this
// call verifiably made (reportMade). A directory that was already there is left as it is, the
// rule MkdirAll states.
func mkdirAllNoFollow(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var chmodErr error
	w, err := walkDir(abs, 0, true, func(fd int, real string) {
		if err := unix.Fchmod(fd, uint32(DirMode)); err != nil && chmodErr == nil {
			chmodErr = &os.PathError{Op: "chmod", Path: real, Err: err}
		}
		reownFD(fd, real)
	})
	if err != nil {
		return err
	}
	w.close()
	return chmodErr
}

// writeFileAtomicNoFollow is WriteFileAtomic for a root process. The temp file is created with
// O_EXCL|O_NOFOLLOW beside the leaf through a descriptor on the verified directory, given its
// mode and handed to the sudo user before the rename, and renamed with renameat on that same
// descriptor, so a linked parent cannot redirect it. A link at the leaf is replaced, never
// followed, exactly as a rename by path replaces it; in a directory a user controls such a link
// is refused instead, so a planted link is reported rather than silently removed.
func writeFileAtomicNoFollow(path string, data []byte, mode os.FileMode) error {
	l, err := walkParent(path)
	if err != nil {
		return err
	}
	defer l.close()
	var lst unix.Stat_t
	if err := unix.Fstatat(l.dir.fd, l.name, &lst, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		switch {
		case isDir(&lst):
			return &os.PathError{Op: "rename", Path: l.real, Err: unix.EISDIR}
		case lst.Mode&unix.S_IFMT == unix.S_IFLNK && l.dir.tainted:
			return l.dir.refusal(l.real)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "lstat", Path: l.real, Err: err}
	}
	var (
		fd  = -1
		tmp string
	)
	for attempt := 0; attempt < 16; attempt++ {
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		tmp = "." + l.name + ".tmp-" + hex.EncodeToString(b[:])
		fd, err = unix.Openat(l.dir.fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
		if !errors.Is(err, unix.EEXIST) {
			break
		}
	}
	if err != nil {
		return &os.PathError{Op: "open", Path: filepath.Join(l.dir.real, tmp), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(l.dir.real, tmp))
	cleanup := func() { _ = unix.Unlinkat(l.dir.fd, tmp, 0) }
	if err := f.Chmod(mode); err != nil {
		f.Close()
		cleanup()
		return err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	if werr == nil && serr == nil {
		reownFD(int(f.Fd()), l.real)
	}
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		cleanup()
		return errors.Join(werr, serr, cerr)
	}
	if err := unix.Renameat(l.dir.fd, tmp, l.dir.fd, l.name); err != nil {
		cleanup()
		return &os.PathError{Op: "rename", Path: l.real, Err: err}
	}
	syncDirFD(l.dir.fd)
	return nil
}

// syncDirFD makes a directory's entries durable. Best effort: a directory that cannot be opened
// for the sync only ever weakens a guarantee, never fails a write that already happened.
func syncDirFD(fd int) {
	if rfd, err := reopenDir(fd); err == nil {
		_ = unix.Fsync(rfd)
		_ = unix.Close(rfd)
	}
}

// renameNoFollow, linkNoFollow, removeNoFollow and syncDirNoFollow are Rename, Link, Remove and
// SyncDir for a root process: both ends are walked, and the call lands on the verified
// directories' descriptors. None of them ever follows the final name, as their path forms do
// not either.
func renameNoFollow(oldpath, newpath string) error {
	o, err := walkParent(oldpath)
	if err != nil {
		return err
	}
	defer o.close()
	n, err := walkParent(newpath)
	if err != nil {
		return err
	}
	defer n.close()
	if err := unix.Renameat(o.dir.fd, o.name, n.dir.fd, n.name); err != nil {
		return &os.LinkError{Op: "rename", Old: o.real, New: n.real, Err: err}
	}
	return nil
}

func linkNoFollow(oldpath, newpath string) error {
	o, err := walkParent(oldpath)
	if err != nil {
		return err
	}
	defer o.close()
	n, err := walkParent(newpath)
	if err != nil {
		return err
	}
	defer n.close()
	if err := unix.Linkat(o.dir.fd, o.name, n.dir.fd, n.name, 0); err != nil {
		return &os.LinkError{Op: "link", Old: o.real, New: n.real, Err: err}
	}
	return nil
}

func removeNoFollow(path string) error {
	l, err := walkParent(path)
	if err != nil {
		return err
	}
	defer l.close()
	err = unix.Unlinkat(l.dir.fd, l.name, 0)
	if errors.Is(err, unix.EISDIR) || errors.Is(err, unix.EPERM) {
		if derr := unix.Unlinkat(l.dir.fd, l.name, unix.AT_REMOVEDIR); derr == nil || !errors.Is(derr, unix.ENOTDIR) {
			err = derr
		}
	}
	if err != nil {
		return &os.PathError{Op: "remove", Path: l.real, Err: err}
	}
	return nil
}

func syncDirNoFollow(dir string) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return
	}
	w, err := walkDir(abs, 0, false, nil)
	if err != nil {
		return
	}
	defer w.close()
	syncDirFD(w.fd)
}

// resolveReal is the real path of path for a judgement about where it lives: the walk's own
// answer, so it follows exactly the links the walk would, and refuses the ones it refuses. A
// path whose tail does not exist yet resolves its deepest existing ancestor and keeps the rest.
func resolveReal(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	l, _, err := walkLeaf(abs)
	if err == nil {
		real := l.real
		l.close()
		return real, nil
	}
	if !errors.Is(err, unix.ENOENT) || abs == "/" {
		return "", err
	}
	parent, perr := resolveReal(filepath.Dir(abs))
	if perr != nil {
		return "", perr
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
}

// readlinkat reads a link's target, growing the buffer until it fits.
func readlinkat(dirfd int, name string) (string, error) {
	for size := 256; size <= 1<<16; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(dirfd, name, buf)
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
	return "", unix.ENAMETOOLONG
}
