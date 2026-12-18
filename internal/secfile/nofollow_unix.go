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
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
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
// Judging the leaf is not enough on its own, because the name can change between the look and
// the open: a user loops link(/etc/target, X) and unlink(X), and an open that lands while X is
// the second name, followed by an fstat after the unlink, sees a root-owned file with one name.
// So inside a tainted directory the object root acts on is fixed by construction:
//
//   - an existing leaf is opened only if the descriptor is the inode the walk lstat'ed, with one
//     name at both looks; anything else is the name changing underneath, retried a few times
//     with a fresh walk and then refused;
//   - a missing leaf is created with O_CREAT|O_EXCL, so the descriptor is a file this process
//     made and never one a user linked in;
//   - a root-owned leaf that was already there is never written, truncated, re-permissioned or
//     re-owned in place unless this process created that inode itself: it is replaced by a
//     fresh O_EXCL file renamed over the name (its bytes copied first when the caller appends);
//   - an owner changes only on a descriptor this process created (createdHere), so a chown can
//     never hand a user a root file that a link swap put under the name;
//   - a root-owned file this process did not make is read (or copied up) only after it has been
//     moved, under the directory's own lock, into a private directory this process made beside it
//     (pinLeaf), where its link count is the truth and no user can change it; it is put back
//     under its name afterwards. A file a third account owns (neither root nor the sudo user) is
//     read or re-permissioned the same way: a second name for it is as easy to slip in where the
//     kernel lets a user link a file they do not own (macOS does; Linux with protected_hardlinks
//     does not). A single look at a link count proves nothing: on Linux an unlink
//     drops the count before the name disappears, so a second name being removed is briefly
//     visible with a count of one.
//
// None of this applies in a directory only root can change, where nothing can be swapped in.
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

// ErrSymlinkRefused, ErrHardlinkRefused and ErrForeignFileRefused are declared in secfile.go.

// privileged reports whether this process must walk paths itself: it runs as root, or it holds a
// capability that overrides file permissions (CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER;
// Linux only). The second is a service run under an operator's User= with the sensor unit's
// ambient capabilities: not root, but able to read what its user could not, so following a link a
// user left in a directory it reads is as dangerous for it as for root. The answer is the privilege
// package's FollowsNoLinks, whose one test seam lets a test that is not root drive the walk.
func privileged() bool { return privilege.FollowsNoLinks() }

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
	noteCreated(cfd, true)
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
	fd      int
	st      unix.Stat_t
	real    string
	tainted bool
}

func (e *existing) close() {
	if e.fd >= 0 {
		_ = unix.Close(e.fd)
		e.fd = -1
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
		return &existing{fd: -1, st: *lst, real: l.real, tainted: l.dir.tainted}, nil
	}
	// The link count is judged on the lstat as well as on the descriptor: a second name that a
	// user removes between the open and the fstat is gone by the time the descriptor is asked,
	// and the inode it named (someone else's file) would pass on the fstat alone.
	if l.dir.tainted && isReg(lst) && lst.Nlink > 1 {
		return nil, hardlinkRefusal(l.real, lst)
	}
	fd, err := unix.Openat(l.dir.fd, l.name, probeFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: l.real, Err: err}
	}
	testHookAfterLeafOpen()
	e := &existing{fd: fd, real: l.real, tainted: l.dir.tainted}
	if err := unix.Fstat(fd, &e.st); err != nil {
		e.close()
		return nil, &os.PathError{Op: "fstat", Path: l.real, Err: err}
	}
	if !sameFile(&e.st, lst) {
		e.close()
		return nil, leafChanged(l.real)
	}
	if l.dir.tainted && isReg(&e.st) && e.st.Nlink > 1 {
		e.close()
		return nil, hardlinkRefusal(l.real, &e.st)
	}
	return e, nil
}

// leafChanged is the refusal for a name that stopped naming the object the walk looked at
// before the open reached it. It wraps ErrHardlinkRefused because a second name swapped in and
// out is how that happens to root, and a caller that sets a refused file aside (the sensor
// spool) treats the two alike.
func leafChanged(real string) error {
	return &os.PathError{Op: "open", Path: real, Err: fmt.Errorf(
		"%w: the name was replaced while it was being opened, which is how a second name for "+
			"another file is slipped past the check; run whisper without sudo, or find out who is "+
			"changing this directory", ErrHardlinkRefused)}
}

// testHookAfterLeafOpen runs between the openat of an existing or created leaf and the fstat
// that judges it, and testHookBeforeLeafOpen between the walk's lstat and that openat. Tests
// set them to land a link swap in exactly those windows; production never assigns them.
var (
	testHookAfterLeafOpen  = func() {}
	testHookBeforeLeafOpen = func() {}
)

// createdTTL bounds how long an inode this process created stays its own. A handover
// (ReownForSudo, KeepOwner) follows the write within milliseconds.
const createdTTL = 2 * time.Minute

// maxCreated bounds the registry, which holds a descriptor per entry.
const maxCreated = 64

// madeEntry is one inode this process made: a descriptor held on it, so the inode cannot be freed
// and its number reused by some other file while the entry lives (an inode number alone is
// recycled within moments on ext4), and when. own is false for a copy-up (replaceLeaf keeping an
// old file's bytes): those bytes came from a file this process did not make, so the copy may be
// written and re-permissioned in place but is never handed to another owner.
type madeEntry struct {
	fd  int
	st  unix.Stat_t
	at  time.Time
	own bool
}

// created is the registry of inodes this process made with O_CREAT|O_EXCL (or mkdirat) in a walk,
// oldest first.
var created struct {
	sync.Mutex
	list []madeEntry
}

// noteCreated records the object open on fd as one this process just made; own as madeEntry says.
func noteCreated(fd int, own bool) {
	held, err := unix.Dup(fd)
	if err != nil {
		return
	}
	unix.CloseOnExec(held)
	var st unix.Stat_t
	if unix.Fstat(held, &st) != nil {
		_ = unix.Close(held)
		return
	}
	created.Lock()
	defer created.Unlock()
	pruneCreatedLocked(time.Now())
	if len(created.list) >= maxCreated {
		_ = unix.Close(created.list[0].fd)
		created.list = created.list[1:]
	}
	created.list = append(created.list, madeEntry{fd: held, st: st, at: time.Now(), own: own})
}

func pruneCreatedLocked(now time.Time) {
	keep := created.list[:0]
	for _, e := range created.list {
		if now.Sub(e.at) > createdTTL {
			_ = unix.Close(e.fd)
			continue
		}
		keep = append(keep, e)
	}
	created.list = keep
}

// madeHere reports whether st is an inode this process made within createdTTL (with own, one
// whose bytes are all its own) and that root still owns.
func madeHere(st *unix.Stat_t, own bool) bool {
	if st.Uid != uint32(os.Geteuid()) {
		return false
	}
	created.Lock()
	defer created.Unlock()
	pruneCreatedLocked(time.Now())
	for i := len(created.list) - 1; i >= 0; i-- {
		e := &created.list[i]
		if sameFile(&e.st, st) {
			return e.own || !own
		}
	}
	return false
}

// createdHere is the test for a handover: an inode this process created, every byte its own.
// Only these change owner in a tainted directory.
func createdHere(st *unix.Stat_t) bool { return madeHere(st, true) }

// writableHere is the test for writing or re-permissioning in place in a tainted directory: an
// inode this process made, a copy-up included.
func writableHere(st *unix.Stat_t) bool { return madeHere(st, false) }

// rootsForeign reports whether st, found in a tainted directory, is a root-owned regular file
// this process did not make: what a link swap hands root, and so never written, truncated,
// re-permissioned or re-owned in place.
func rootsForeign(st *unix.Stat_t) bool {
	return isReg(st) && st.Uid == uint32(effectiveUID()) && !writableHere(st)
}

// effectiveUID is os.Geteuid for rootsForeign and othersFile, a variable so a test, whose files
// are all its own, can stand in for a process those files are foreign to. Production never
// assigns it.
var effectiveUID = os.Geteuid

// othersFile reports whether st, found in a tainted directory, is a regular file of a third
// account: neither this process's nor the sudo user's. Reading one, or changing its mode, could
// land on a second name a user slipped in for that account's file, so both happen only once it is
// pinned (openPinned), where its one name is the truth. The sudo user's own files need no pin: a
// swap there can only show root another file that user already owns.
func othersFile(st *unix.Stat_t) bool {
	if !isReg(st) || st.Uid == uint32(effectiveUID()) {
		return false
	}
	if uid, _, ok := sudoInvoker(); ok && st.Uid == uint32(uid) {
		return false
	}
	return true
}

// errPinReadOnly is pinLeaf finding the directory on a read-only filesystem, where the leaf
// cannot change and the plain identity-checked open is exact.
var errPinReadOnly = errors.New("read-only filesystem")

// pinEntry is the one name inside a pin directory.
const pinEntry = "f"

// pinned is a leaf moved by pinLeaf into a private directory this process made beside it.
type pinned struct {
	l     *leaf
	pfd   int
	pname string
	pst   unix.Stat_t
	st    unix.Stat_t
}

// pinLeaf moves whatever l names into a fresh directory this process creates beside it (mode
// 0700, root's, verified empty and held by descriptor), and stats it there. The rename takes the
// directory's lock, as unlink and link do, so what it moves is the name's settled state: never an
// unlink caught halfway, with the count already dropped and the name not yet gone. Inside the pin
// directory no user can add or remove a name, so the link count read there is the object's
// true one, and the object cannot be swapped before it is opened. The caller puts it back
// (restore) or, having replaced it, drops it (discard).
//
// While a file is pinned its name is missing from the directory, for the few system calls between
// the rename out and the link back. Another process that opens the name in that instant gets
// ENOENT, the same answer it gets during any rewrite by rename; whisper's own readers retry or
// treat it as absent. The pin directory is held under flock for as long as it is in use, so a pin
// a crash left behind (the only way one outlives its process) is told from a live one exactly:
// sweepPins, run before each pin and whenever a privileged open finds the name missing, puts the
// stranded file back under its name.
func pinLeaf(l *leaf) (*pinned, error) {
	sweepPins(l)
	var (
		pname string
		err   error
	)
	for attempt := 0; attempt < 16; attempt++ {
		var b [6]byte
		if _, err = rand.Read(b[:]); err != nil {
			return nil, err
		}
		pname = "." + l.name + ".whisper-pin-" + hex.EncodeToString(b[:])
		err = unix.Mkdirat(l.dir.fd, pname, 0o700)
		if !errors.Is(err, unix.EEXIST) {
			break
		}
	}
	if errors.Is(err, unix.EROFS) {
		// Nothing can link or unlink on a read-only filesystem, so no swap is possible there.
		return nil, errPinReadOnly
	}
	if err != nil {
		return nil, &os.PathError{Op: "mkdir", Path: filepath.Join(l.dir.real, pname), Err: fmt.Errorf(
			"%w (root reads a root-owned file it did not create, in a directory a user controls, "+
				"only after moving it aside where nobody else can change it)", err)}
	}
	pfd, err := unix.Openat(l.dir.fd, pname, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Unlinkat(l.dir.fd, pname, unix.AT_REMOVEDIR)
		return nil, raced(l.real)
	}
	p := &pinned{l: l, pfd: pfd, pname: pname}
	if unix.Fstat(pfd, &p.pst) != nil || !isDir(&p.pst) || p.pst.Uid != uint32(os.Geteuid()) ||
		!dirIsEmpty(pfd) || unix.Fchmod(pfd, 0o700) != nil {
		// Not the directory this call made (a user renamed another into its name): leave it.
		_ = unix.Close(pfd)
		return nil, raced(l.real)
	}
	if err := unix.Flock(pfd, unix.LOCK_EX|unix.LOCK_NB); errors.Is(err, unix.EWOULDBLOCK) {
		// A sweep holds it: it found the directory empty and is about to remove it.
		p.dropDir()
		return nil, raced(l.real)
	}
	// Any other flock error is a filesystem without locks: the pin goes on unlocked, and a
	// sweep there cannot prove it stale, so it leaves it alone (sweepPin).
	testHookBeforeLeafOpen()
	if err := unix.Renameat(l.dir.fd, l.name, pfd, pinEntry); err != nil {
		p.dropDir()
		if errors.Is(err, unix.ENOENT) {
			return nil, raced(l.real)
		}
		return nil, &os.PathError{Op: "rename", Path: l.real, Err: err}
	}
	testHookAfterLeafOpen()
	if err := unix.Fstatat(pfd, pinEntry, &p.st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		p.restore()
		return nil, &os.PathError{Op: "lstat", Path: l.real, Err: err}
	}
	return p, nil
}

// restore puts the pinned object back under its name, never over something that took the name
// meanwhile: that newcomer keeps the name, and the object is kept beside it under a fresh one.
func (p *pinned) restore() {
	if unix.Linkat(p.pfd, pinEntry, p.l.dir.fd, p.l.name, 0) != nil {
		for attempt := 0; attempt < 16; attempt++ {
			var b [6]byte
			if _, err := rand.Read(b[:]); err != nil {
				break
			}
			kept := "." + p.l.name + ".whisper-kept-" + hex.EncodeToString(b[:])
			if err := unix.Renameat(p.pfd, pinEntry, p.l.dir.fd, kept); !errors.Is(err, unix.EEXIST) {
				break
			}
		}
	}
	p.discard()
}

// discard removes the pinned name (the object has a name elsewhere, or was replaced) and the pin
// directory.
func (p *pinned) discard() {
	_ = unix.Unlinkat(p.pfd, pinEntry, 0)
	p.dropDir()
}

// dropDir removes the pin directory, but only while its name still holds the directory this
// process made.
func (p *pinned) dropDir() {
	var st unix.Stat_t
	if unix.Fstatat(p.l.dir.fd, p.pname, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && sameFile(&st, &p.pst) {
		_ = unix.Unlinkat(p.l.dir.fd, p.pname, unix.AT_REMOVEDIR)
	}
	_ = unix.Close(p.pfd)
}

// pinSuffixHex is the length of the random part of a pin or kept name: six bytes, hex.
const pinSuffixHex = 12

// ownPinName reports whether entry is name's pin directory (".<name>.whisper-pin-<12 hex>") or,
// with kept, an older copy restore kept beside it (".<name>.whisper-kept-<12 hex>"), spelled
// exactly as pinLeaf and restore spell them.
func ownPinName(entry, name, kind string) bool {
	prefix := "." + name + ".whisper-" + kind + "-"
	if !strings.HasPrefix(entry, prefix) || len(entry) != len(prefix)+pinSuffixHex {
		return false
	}
	_, err := hex.DecodeString(entry[len(prefix):])
	return err == nil && strings.ToLower(entry[len(prefix):]) == entry[len(prefix):]
}

// sweepPins mends what a crash in the middle of a pin leaves beside l: a pin directory still
// holding the file, and an older copy kept under a .whisper-kept- name. It reports whether a pin
// of l's name is still in use by a live process (locked), which a caller that found the name
// missing must treat as "being read right now", not as "absent". It reads only l's own
// directory, through the descriptor the walk verified, and touches only entries spelled for l's
// own name. A pin directory is acted on only when it is a real directory this process's account
// owns, mode 0700, holding nothing but the pinned name, and nobody holds its lock: a live pin is
// always locked, and the kernel drops the lock with the process that took it. The stranded file is
// linked back under its name when the name is free (never over anything), or, when something has
// taken the name since, moved to a .whisper-kept- name beside it: whatever took the name may be
// anybody's (in a directory others can write, any account can create it while the pin holds the
// name free), so the file is never dropped on the strength of a name existing. A kept copy is
// removed only when it is the same bytes, with the same owner, as the file now at the name, so
// nothing is lost; any other is left in place, and said once on stderr.
// Best effort: whatever cannot be shown to be ours is left exactly as it is.
func sweepPins(l *leaf) (live bool) {
	fd, err := unix.Openat(l.dir.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	d := os.NewFile(uintptr(fd), l.dir.real)
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		return false
	}
	for _, n := range names {
		if ownPinName(n, l.name, "pin") && sweepPin(l, n) {
			live = true
		}
	}
	// Kept copies after the pins, so one a pin was just moved to is judged too.
	if names, err = readNames(l); err != nil {
		return live
	}
	for _, n := range names {
		if ownPinName(n, l.name, "kept") {
			sweepKept(l, n)
		}
	}
	return live
}

// readNames lists l's directory through the walk's descriptor.
func readNames(l *leaf) ([]string, error) {
	fd, err := unix.Openat(l.dir.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), l.dir.real)
	defer d.Close()
	return d.Readdirnames(-1)
}

// keptReported holds the kept copies already named by this process, so a copy left in place is
// reported once, not at every privileged open of its name.
var keptReported sync.Map

// keptNotice says where an older copy was left; a variable so a test can count it.
var keptNotice = func(dir, kept, name string) {
	fmt.Fprintf(os.Stderr, "whisper: kept an older copy of %s as %s; remove it if it is not needed\n",
		filepath.Join(dir, name), filepath.Join(dir, kept))
}

// sweepKept removes the kept copy n only when it is a regular file with one name whose owner and
// bytes match the regular file now at l's name; otherwise it leaves it and says so.
func sweepKept(l *leaf, n string) {
	var kst, nst unix.Stat_t
	if unix.Fstatat(l.dir.fd, n, &kst, unix.AT_SYMLINK_NOFOLLOW) != nil || !isReg(&kst) {
		return
	}
	if unix.Fstatat(l.dir.fd, l.name, &nst, unix.AT_SYMLINK_NOFOLLOW) == nil && isReg(&nst) &&
		kst.Nlink == 1 && kst.Uid == nst.Uid && kst.Size == nst.Size && !sameFile(&kst, &nst) &&
		sameBytes(l.dir.fd, n, l.name, &kst, &nst) {
		_ = unix.Unlinkat(l.dir.fd, n, 0)
		return
	}
	if _, seen := keptReported.LoadOrStore(filepath.Join(l.dir.real, n), true); !seen {
		keptNotice(l.dir.real, n, l.name)
	}
}

// maxCompare bounds how much sameBytes reads; a kept copy larger than this is simply kept.
const maxCompare = 4 << 20

// sameBytes reports whether names a and b in dirfd hold the same bytes, opened without following
// a link and shown to be the inodes ast and bst.
func sameBytes(dirfd int, a, b string, ast, bst *unix.Stat_t) bool {
	if ast.Size > maxCompare {
		return false
	}
	read := func(name string, want *unix.Stat_t) ([]byte, bool) {
		fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, false
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || !sameFile(&st, want) || !isReg(&st) {
			return nil, false
		}
		b, err := io.ReadAll(io.LimitReader(f, maxCompare+1))
		return b, err == nil
	}
	ab, ok := read(a, ast)
	if !ok {
		return false
	}
	bb, ok := read(b, bst)
	return ok && string(ab) == string(bb)
}

// keepAside moves the entry from in dirfd from to a fresh .<name>.whisper-kept-<hex> name in
// l's directory, never over anything, and reports whether it did.
func keepAside(l *leaf, fromfd int, from string) bool {
	for attempt := 0; attempt < 16; attempt++ {
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return false
		}
		kept := "." + l.name + ".whisper-kept-" + hex.EncodeToString(b[:])
		var st unix.Stat_t
		if unix.Fstatat(l.dir.fd, kept, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
			continue
		}
		// linkat never replaces, so a name that appears in between is not clobbered.
		if err := unix.Linkat(fromfd, from, l.dir.fd, kept, 0); err != nil {
			if errors.Is(err, unix.EEXIST) {
				continue
			}
			return false
		}
		return unix.Unlinkat(fromfd, from, 0) == nil
	}
	return false
}

// sweepPin mends one stranded pin directory, as sweepPins describes, and reports whether it is a
// live pin (a real pin directory of ours whose lock somebody holds).
func sweepPin(l *leaf, pname string) (live bool) {
	pfd, err := unix.Openat(l.dir.fd, pname, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(pfd)
	var pst unix.Stat_t
	if unix.Fstat(pfd, &pst) != nil || !isDir(&pst) || pst.Uid != uint32(os.Geteuid()) || pst.Mode&0o7777 != 0o700 {
		return false
	}
	if err := unix.Flock(pfd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		// Held: a live pin. Any other answer (no lock support here) proves nothing, and a pin
		// that cannot be shown stale is left alone.
		return errors.Is(err, unix.EWOULDBLOCK)
	}
	d := os.NewFile(uintptr(mustDup(pfd)), pname)
	if d == nil {
		return false
	}
	ents, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil || len(ents) > 1 || (len(ents) == 1 && ents[0] != pinEntry) {
		return false
	}
	if len(ents) == 1 {
		var fst unix.Stat_t
		if unix.Fstatat(pfd, pinEntry, &fst, unix.AT_SYMLINK_NOFOLLOW) != nil || !isReg(&fst) {
			return false
		}
		var nst unix.Stat_t
		if unix.Fstatat(l.dir.fd, l.name, &nst, unix.AT_SYMLINK_NOFOLLOW) != nil {
			// The name is free: put the file back. linkat never replaces what is there.
			if unix.Linkat(pfd, pinEntry, l.dir.fd, l.name, 0) != nil {
				return false
			}
			if unix.Unlinkat(pfd, pinEntry, 0) != nil {
				return false
			}
		} else if !keepAside(l, pfd, pinEntry) {
			// Something holds the name. Whoever made it, the stranded file is kept beside it.
			return false
		}
	}
	var st unix.Stat_t
	if unix.Fstatat(l.dir.fd, pname, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && sameFile(&st, &pst) {
		_ = unix.Unlinkat(l.dir.fd, pname, unix.AT_REMOVEDIR)
	}
	return false
}

// pinNamesOnly judges a regular file st found with more than one name, as the object named by
// name in dirfd. Restore leaves exactly that for the instant between linking the file back under
// its name and unlinking it from the pin directory: a second name, but one inside a directory only
// this account can change, held under flock by the process restoring it. pinNamesBusy says every
// name beyond one is the entry of a live pin of l's own name other than skip (the caller's own
// pin); pinNamesChanged says the link count moved while the pins were counted, so the count
// proves nothing and the caller looks again; pinNamesForeign is anything else, and the refusal
// stands. A busy or changed answer only makes the caller wait or walk again and judge the name
// from the start, so this never admits a file; it stops a concurrent reader refusing one for a
// name that is about to go.
func pinNamesOnly(l *leaf, st *unix.Stat_t, skip string, dirfd int, name string) pinNames {
	if !isReg(st) || st.Nlink < 2 {
		return pinNamesForeign
	}
	names, err := readNames(l)
	if err != nil {
		return pinNamesForeign
	}
	pinned := uint64(0)
	for _, n := range names {
		if n != skip && ownPinName(n, l.name, "pin") && livePinHolds(l, n, st) {
			pinned++
		}
	}
	// Read the count again after the pins: a restore that finished meanwhile took its name away
	// with it, and the first count is stale.
	var now unix.Stat_t
	if unix.Fstatat(dirfd, name, &now, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameFile(&now, st) || now.Nlink != st.Nlink {
		return pinNamesChanged
	}
	if uint64(st.Nlink)-pinned == 1 {
		return pinNamesBusy
	}
	return pinNamesForeign
}

// pinNames is what pinNamesOnly found.
type pinNames int

const (
	pinNamesForeign pinNames = iota // a name nobody can account for: refuse
	pinNamesBusy                    // every extra name is a live pin's: wait, then look again
	pinNamesChanged                 // the count moved while it was judged: look again
)

// livePinHolds reports whether pname is a pin directory of ours (a real directory this account
// owns, mode 0700) whose lock another holder has, with its entry naming the inode st.
func livePinHolds(l *leaf, pname string, st *unix.Stat_t) bool {
	pfd, err := unix.Openat(l.dir.fd, pname, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(pfd)
	var pst, fst unix.Stat_t
	if unix.Fstat(pfd, &pst) != nil || !isDir(&pst) || pst.Uid != uint32(os.Geteuid()) || pst.Mode&0o7777 != 0o700 {
		return false
	}
	if unix.Fstatat(pfd, pinEntry, &fst, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameFile(&fst, st) {
		return false
	}
	// A lock this call wins proves the pin is not live; closing pfd releases it.
	return errors.Is(unix.Flock(pfd, unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK)
}

// mustDup returns a duplicate of fd, or -1 (which os.NewFile turns into nil).
func mustDup(fd int) int {
	n, err := unix.Dup(fd)
	if err != nil {
		return -1
	}
	unix.CloseOnExec(n)
	return n
}

// openPinned pins a root-owned file this process did not make and opens it read-only from the
// pin directory, once it is shown there to be the inode the walk lstat'ed with exactly one name.
// The caller restores or discards p.
func openPinned(l *leaf, lst *unix.Stat_t) (*pinned, int, error) {
	p, err := pinLeaf(l)
	if err != nil {
		return nil, -1, err
	}
	switch {
	case !sameFile(&p.st, lst):
		p.restore()
		return nil, -1, raced(l.real)
	case isReg(&p.st) && p.st.Nlink != 1:
		names := pinNamesOnly(l, &p.st, p.pname, p.pfd, pinEntry)
		p.restore()
		switch names {
		case pinNamesBusy:
			// Pinned in the instant another process's restore had linked it back (openFileOnce).
			return nil, -1, &os.PathError{Op: "open", Path: l.real, Err: errPinBusy}
		case pinNamesChanged:
			return nil, -1, raced(l.real)
		}
		return nil, -1, hardlinkRefusal(l.real, &p.st)
	}
	fd, err := unix.Openat(p.pfd, pinEntry, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		p.restore()
		return nil, -1, &os.PathError{Op: "open", Path: l.real, Err: err}
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !sameFile(&st, lst) || st.Nlink != 1 {
		_ = unix.Close(fd)
		p.restore()
		return nil, -1, raced(l.real)
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		p.restore()
		return nil, -1, &os.PathError{Op: "fcntl", Path: l.real, Err: err}
	}
	return p, fd, nil
}

// fchownFD is the one chown this file makes, a variable so a test can see which descriptor it
// lands on (a process that is not root cannot observe a chown it was refused).
var fchownFD = unix.Fchown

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
	case !wantDir && e.tainted && rootsForeign(&e.st):
		// A leaf that changed under the walk can show root someone else's file here with one name
		// (see pinLeaf), and a mode change on that inode is refused just as a write is. So the
		// mode is not changed on that inode: the file is replaced by a private copy of itself
		// (replaceLeaf), made by this process at FileMode, and the old inode is left as it was.
		e.close()
		f, l, _, err := openFileNoFollow(path, unix.O_WRONLY|unix.O_APPEND, FileMode)
		if err != nil {
			return err
		}
		defer l.close()
		defer f.Close()
		return fchmodRegular(f, FileMode)
	case !wantDir && e.tainted && othersFile(&e.st):
		// A third account's file: re-permissioned only once pinned, where its one name is the
		// truth, so the chmod cannot land on a second name slipped in for another file.
		e.close()
		return fchmodPinned(path, FileMode)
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

// fchmodPinned sets the mode of a third account's file in a tainted directory on the descriptor
// openPinned hands back, once the file is shown, alone in the pin directory, to be the inode the
// walk looked at with exactly one name; then puts it back under its name.
func fchmodPinned(path string, mode os.FileMode) error {
	l, lst, err := walkLeaf(path)
	if err != nil {
		return err
	}
	defer l.close()
	if lst == nil {
		return &os.PathError{Op: "chmod", Path: l.real, Err: unix.ENOENT}
	}
	if !l.dir.tainted || !othersFile(lst) {
		// The name changed between the two walks: refuse rather than judge it a third time.
		return leafChanged(l.real)
	}
	p, fd, err := openPinned(l, lst)
	if err != nil {
		if errors.Is(err, errLeafRaced) {
			return leafChanged(l.real)
		}
		return err
	}
	defer p.restore()
	defer unix.Close(fd)
	if err := unix.Fchmod(fd, uint32(mode)); err != nil {
		return &os.PathError{Op: "chmod", Path: l.real, Err: err}
	}
	return nil
}

// sweepOutcome is what sweepRestored found for a missing leaf.
type sweepOutcome int

const (
	sweepAbsent   sweepOutcome = iota // nothing there: the file does not exist
	sweepNameBack                     // the name exists now (a stranded pin was put back): walk again
	sweepPinLive                      // another process holds it pinned this instant: wait, then walk again
)

// sweepRestored runs sweepPins for a leaf the walk found missing and says what the caller should
// do: the name exists now (a pin a crash left behind was put back), another process holds the
// file pinned and will put it back in a moment, or there really is nothing.
func sweepRestored(l *leaf) sweepOutcome {
	if sweepPins(l) {
		return sweepPinLive
	}
	var st unix.Stat_t
	if unix.Fstatat(l.dir.fd, l.name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
		return sweepNameBack
	}
	return sweepAbsent
}

// reownNoFollow is ReownForSudo's chown for a root process: the decision is taken on the real
// path the walk reached, and the chown lands on its descriptor.
// In a tainted directory (the sudo user's home always is one) it re-owns only an object this
// process created (createdHere): a root-owned file a user's link swap put under the name, or one
// left there by anyone else, keeps root as its owner.
func reownNoFollow(path string) {
	e, err := openExisting(path)
	if err != nil {
		return
	}
	defer e.close()
	if e.fd < 0 || (e.tainted && !createdHere(&e.st)) {
		return
	}
	reownFD(e.fd, e.real)
}

// reownFD hands the object open on fd to the sudo user when its real path qualifies. Callers
// pass only a descriptor this process created, or one found in a directory only root controls.
func reownFD(fd int, real string) {
	if _, uid, gid, ok := reownTarget(real, "unix", 0); ok {
		_ = fchownFD(fd, uid, gid)
	}
}

// keepOwner is KeepOwner on unix. In a tainted directory (a project a user owns) the owner
// moves only on a file this process created, which is what a rewrite leaves at the name; a
// file it did not create keeps its owner, so a link swap cannot steer the chown.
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
	if e.fd < 0 || !isReg(&e.st) || (e.tainted && !createdHere(&e.st)) {
		return
	}
	_ = fchownFD(e.fd, int(st.Uid), int(st.Gid))
}

// mayReceive reports whether root may write into (or, with read, read from) the existing object
// st at real, found in a directory a user controls: only a regular file with one name and, for a
// write, one that belongs to root or to the user it would be handed to. Reading a file the user
// owns is harmless; reading one that is a second name for root's is what the link check stops.
// In a directory only root can change, anything is accepted (an operator's /dev/stdout, a
// service account's file under /var/lib).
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
// descriptor on its verified directory, and O_TRUNC is applied only after the checks, by
// ftruncate. In a directory a user controls the object is fixed by construction (see the top of
// this file): an existing leaf must be the inode the walk lstat'ed with one name, a missing one
// is created with O_EXCL, and a root-owned one this process did not create is replaced rather
// than written. created reports that the returned descriptor is a file this call made, the only
// kind a caller may hand to another owner.
func openFileNoFollow(path string, flag int, perm os.FileMode) (f *os.File, l *leaf, created bool, err error) {
	waited := time.Duration(0)
	for attempt, busy := 0, 0; ; {
		f, l, created, err = openFileOnce(path, flag, perm)
		if errors.Is(err, errPinBusy) {
			// Another process has the file pinned, for as long as a read or a copy takes. That
			// is not the name changing underneath us, so it has its own budget, with a pause.
			busy++
			pause := min(time.Duration(busy)*time.Millisecond, maxPinPause)
			if waited+pause > maxPinWait {
				return nil, nil, false, err
			}
			pinSleep(pause)
			waited += pause
			continue
		}
		if !errors.Is(err, errLeafRaced) {
			return f, l, created, err
		}
		attempt++
		if attempt > maxLeafRetries {
			var pe *os.PathError
			real := path
			if errors.As(err, &pe) {
				real = pe.Path
			}
			return nil, nil, false, leafChanged(real)
		}
	}
}

// maxPinPause and maxPinWait bound the wait for a file another process holds pinned: the pause
// grows a millisecond per try up to maxPinPause, and the whole wait stops at maxPinWait, after
// which the open reports the file busy.
const (
	maxPinPause = 50 * time.Millisecond
	maxPinWait  = 2 * time.Second
)

// pinSleep is time.Sleep, a variable so a test can count the pauses.
var pinSleep = time.Sleep

// errPinBusy marks an open that found its name missing because another process holds the file
// pinned right now (see pinLeaf).
var errPinBusy = fmt.Errorf("%w: another whisper process is reading it this moment; try again", unix.EBUSY)

// maxLeafRetries is how many fresh walks an open takes when the name keeps changing between the
// look and the open. A user who only renames their own files now and then never reaches it; a
// loop swapping links in and out does, and is refused.
const maxLeafRetries = 8

// errLeafRaced marks an attempt that met the name changing underneath it; openFileNoFollow walks
// again.
var errLeafRaced = errors.New("the leaf changed between the walk and the open")

func raced(real string) error { return &os.PathError{Op: "open", Path: real, Err: errLeafRaced} }

func openFileOnce(path string, flag int, perm os.FileMode) (*os.File, *leaf, bool, error) {
	l, lst, err := walkLeaf(path)
	if err != nil {
		return nil, nil, false, err
	}
	read := flag&(unix.O_WRONLY|unix.O_RDWR) == 0
	if lst != nil && !l.magic {
		// Judged before the open too, so a planted fifo is refused for what it is rather than
		// by the open's ENXIO; the descriptor is judged again below, after the open.
		if err := mayReceive(l.dir, l.real, lst, read); err != nil {
			if errors.Is(err, ErrHardlinkRefused) {
				// The second name may be another whisper process's pin, in the instant its restore
				// has linked the file back and not yet unlinked the pinned name: wait, then judge
				// the name afresh. A name anyone else gave it is refused.
				switch pinNamesOnly(l, lst, "", l.dir.fd, l.name) {
				case pinNamesBusy:
					err = &os.PathError{Op: "open", Path: l.real, Err: errPinBusy}
				case pinNamesChanged:
					err = raced(l.real)
				}
			}
			l.close()
			return nil, nil, false, err
		}
	}
	oflag := (flag &^ unix.O_TRUNC) | unix.O_CLOEXEC
	if l.magic {
		// procfs is root's own, and the kernel is the only thing that can follow this link.
		fd, err := unix.Openat(l.dir.fd, l.name, oflag, uint32(perm))
		if err != nil {
			l.close()
			return nil, nil, false, &os.PathError{Op: "open", Path: l.real, Err: err}
		}
		return os.NewFile(uintptr(fd), l.real), l, false, nil
	}
	oflag |= unix.O_NOFOLLOW
	fail := func(err error) (*os.File, *leaf, bool, error) {
		l.close()
		return nil, nil, false, err
	}
	excl := flag&unix.O_CREAT != 0 && flag&unix.O_EXCL != 0
	rofs := false // a read-only filesystem, where pinLeaf cannot run and no swap can happen
	if l.dir.tainted {
		oflag |= unix.O_NONBLOCK
		switch {
		case lst == nil && flag&unix.O_CREAT == 0:
			// Nothing was there when the walk looked. An open without O_CREAT that finds
			// something now finds what a user linked in after the look, so it is not attempted.
			// A pin a crash left behind is mended first, and the walk looks again.
			switch sweepRestored(l) {
			case sweepPinLive:
				return fail(&os.PathError{Op: "open", Path: l.real, Err: errPinBusy})
			case sweepNameBack:
				return fail(raced(l.real))
			}
			return fail(&os.PathError{Op: "open", Path: l.real, Err: unix.ENOENT})
		case lst == nil:
			// Created, never found: the descriptor is a file this call made.
			oflag |= unix.O_EXCL
		case excl:
			return fail(&os.PathError{Op: "open", Path: l.real, Err: unix.EEXIST})
		case !read && rootsForeign(lst):
			// A root-owned file this process did not make: never written in place.
			return replaceLeaf(l, lst, flag, perm)
		case read && (rootsForeign(lst) || othersFile(lst)):
			// Read only once pinned, where its one name is the truth.
			p, fd, err := openPinned(l, lst)
			if err == nil {
				p.restore()
				return os.NewFile(uintptr(fd), l.real), l, false, nil
			}
			if !errors.Is(err, errPinReadOnly) {
				return fail(err)
			}
			rofs = true
		}
	}
	testHookBeforeLeafOpen()
	fd, err := unix.Openat(l.dir.fd, l.name, oflag, uint32(perm))
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			// A link appeared after the walk looked: refuse it like any other.
			return fail(&os.PathError{Op: "open", Path: l.real, Err: fmt.Errorf(
				"%w: a link appeared at the leaf after it was checked (%w); run whisper without sudo, or remove the link",
				ErrSymlinkRefused, err)})
		}
		if l.dir.tainted && lst == nil && !excl && errors.Is(err, unix.EEXIST) {
			// Something took the name between the look and the create: look again.
			return fail(raced(l.real))
		}
		return fail(&os.PathError{Op: "open", Path: l.real, Err: err})
	}
	testHookAfterLeafOpen()
	made := l.dir.tainted && lst == nil
	failFD := func(err error) (*os.File, *leaf, bool, error) {
		_ = unix.Close(fd)
		if made {
			_ = unix.Unlinkat(l.dir.fd, l.name, 0)
		}
		return fail(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return failFD(&os.PathError{Op: "fstat", Path: l.real, Err: err})
	}
	if l.dir.tainted && lst != nil && (!sameFile(&st, lst) || st.Nlink != 1 ||
		((rootsForeign(&st) || (read && othersFile(&st))) && !rofs)) {
		// Not the inode the walk judged, it gained a name on the way, or it is root's file this
		// process did not make, or a third account's file being read (both take the pinned
		// path): look again.
		_ = unix.Close(fd)
		return fail(raced(l.real))
	}
	if err := mayReceive(l.dir, l.real, &st, read); err != nil {
		return failFD(err)
	}
	if made {
		noteCreated(fd, true)
	}
	if oflag&unix.O_NONBLOCK != 0 && flag&unix.O_NONBLOCK == 0 {
		if err := unix.SetNonblock(fd, false); err != nil {
			return failFD(&os.PathError{Op: "fcntl", Path: l.real, Err: err})
		}
	}
	if isReg(&st) && flag&unix.O_TRUNC != 0 {
		if err := unix.Ftruncate(fd, 0); err != nil {
			return failFD(&os.PathError{Op: "truncate", Path: l.real, Err: err})
		}
	}
	return os.NewFile(uintptr(fd), l.real), l, made, nil
}

// replaceLeaf is how a root-owned file this process did not create, found in a directory a user
// controls, is written: a fresh O_EXCL file beside it takes the caller's bytes and is renamed
// over the name, so nothing is ever written into, truncated, re-permissioned or re-owned on an
// inode a user could have swapped in. When the caller keeps the content (no O_TRUNC: an append,
// a read-write), the old file's bytes are copied into the new one first, read from the file
// pinned by openPinned, shown there to be the inode the walk lstat'ed with no other name. The descriptor returned is the new file, already at
// the name; created is true only when no old bytes were copied, because a copy-up is never one
// this process may hand to another owner.
func replaceLeaf(l *leaf, lst *unix.Stat_t, flag int, perm os.FileMode) (*os.File, *leaf, bool, error) {
	fail := func(err error) (*os.File, *leaf, bool, error) {
		l.close()
		return nil, nil, false, err
	}
	var (
		old *os.File
		pin *pinned
	)
	if flag&unix.O_TRUNC == 0 {
		// The bytes to keep are read from the pinned file, the one the walk judged, shown in the
		// pin directory to have no other name.
		p, ofd, err := openPinned(l, lst)
		if err != nil {
			return fail(err)
		}
		pin = p
		old = os.NewFile(uintptr(ofd), l.real)
		defer old.Close()
	}
	failPinned := func(err error) (*os.File, *leaf, bool, error) {
		if pin != nil {
			pin.restore()
		}
		return fail(err)
	}
	tflag := (flag &^ (unix.O_TRUNC | unix.O_EXCL | unix.O_CREAT | unix.O_NONBLOCK)) |
		unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
	var (
		fd  = -1
		tmp string
		err error
	)
	for attempt := 0; attempt < 16; attempt++ {
		var b [6]byte
		if _, err = rand.Read(b[:]); err != nil {
			return failPinned(err)
		}
		tmp = "." + l.name + ".tmp-" + hex.EncodeToString(b[:])
		fd, err = unix.Openat(l.dir.fd, tmp, tflag, uint32(perm))
		if !errors.Is(err, unix.EEXIST) {
			break
		}
	}
	if err != nil {
		return failPinned(&os.PathError{Op: "open", Path: filepath.Join(l.dir.real, tmp), Err: err})
	}
	f := os.NewFile(uintptr(fd), l.real)
	cleanup := func(err error) (*os.File, *leaf, bool, error) {
		f.Close()
		_ = unix.Unlinkat(l.dir.fd, tmp, 0)
		return failPinned(err)
	}
	if err := unix.Fchmod(fd, uint32(perm)); err != nil {
		return cleanup(&os.PathError{Op: "chmod", Path: l.real, Err: err})
	}
	if old != nil {
		if _, err := io.Copy(f, old); err != nil {
			return cleanup(&os.PathError{Op: "copy", Path: l.real, Err: err})
		}
	}
	if err := unix.Renameat(l.dir.fd, tmp, l.dir.fd, l.name); err != nil {
		return cleanup(&os.PathError{Op: "rename", Path: l.real, Err: err})
	}
	if pin != nil {
		// Replaced: the old file's one name was the pinned one.
		pin.discard()
	}
	// A copy-up's bytes are the old file's, so it is never one to hand over.
	noteCreated(fd, old == nil)
	return f, l, old == nil, nil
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
	f, l, _, err := openFileNoFollow(path, flag, FileMode)
	if err != nil {
		return nil, err
	}
	defer l.close()
	// In a tainted directory the descriptor is a file this call created, one this process
	// created earlier, or the sudo user's own (mayReceive); a root file it did not make was
	// replaced rather than opened, so this chmod never lands on one.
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
	f, l, made, err := openFileNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, FileMode)
	if err != nil {
		return err
	}
	defer l.close()
	if err := fchmodRegular(f, FileMode); err != nil {
		f.Close()
		return err
	}
	_, werr := f.Write(data)
	// The owner moves only on a file this call created. In a tainted directory anything else
	// that reached here is already the sudo user's (mayReceive), and in a directory only root
	// controls the handover was never in scope (reownTarget wants the sudo user's home).
	if made || !l.dir.tainted {
		reownFD(int(f.Fd()), l.real)
	}
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// readFileNoFollow is os.ReadFile for a root process: the same walk, and a regular file with a
// second name is refused, so a user cannot read a root-only file back through a link of theirs.
// In a tainted directory the descriptor must be the inode the walk lstat'ed, with one name at
// both looks, and a root-owned file this process did not make is read from where pinLeaf put
// it, so a link slipped in between the look and the open is not what gets read.
func readFileNoFollow(path string) ([]byte, error) {
	f, l, _, err := openFileNoFollow(path, os.O_RDONLY, 0)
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
	noteCreated(fd, true)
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

// openReadNoFollow opens path for reading as readFileNoFollow does, and hands back the open file.
func openReadNoFollow(path string) (*os.File, error) {
	f, l, _, err := openFileNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	l.close()
	return f, nil
}

// removeIfSameNoFollow is RemoveIfSame for a root process.
func removeIfSameNoFollow(path string, fi os.FileInfo) error {
	want, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("secfile: RemoveIfSame needs a unix file identity")
	}
	l, err := walkParent(path)
	if err != nil {
		return err
	}
	defer l.close()
	var st unix.Stat_t
	if err := unix.Fstatat(l.dir.fd, l.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "lstat", Path: l.real, Err: err}
	}
	if uint64(st.Dev) != uint64(want.Dev) || uint64(st.Ino) != uint64(want.Ino) {
		return &os.PathError{Op: "remove", Path: l.real, Err: ErrChangedUnderneath}
	}
	if err := unix.Unlinkat(l.dir.fd, l.name, 0); err != nil {
		return &os.PathError{Op: "remove", Path: l.real, Err: err}
	}
	return nil
}
