// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package secfile

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// These tests cover a leaf that changes between the walk's look and the open: in a directory a
// user controls, a second name for root's file that appears before the open (and is removed again
// before the fstat) is never written, read, re-permissioned or re-owned. "Root's file" is a file
// this test's uid owns outside the user's directory; the walk is driven through the privileged
// seam, and every test directory is tainted (under /tmp, which others can write, and owned by the
// test's user). LeafSwapForTest lands the change in the exact window every time; the soak tests run
// a concurrent loop that relinks the name, and no write, read or chown may land on the outside file.

const rootContent = "ROOT-ONLY\n"

func actAsRoot(t *testing.T) {
	t.Helper()
	ActAsRootForTest(t)
}

// rootFile makes the outside file: one name, outside the user's directory, mode 0644.
func rootFile(t *testing.T) (string, unix.Stat_t) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outside-file")
	if err := os.WriteFile(p, []byte(rootContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return p, st
}

func assertRootFileIntact(t *testing.T, p string, want unix.Stat_t) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != rootContent {
		t.Fatalf("root's file was written through the second name: %q", b)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	if !sameFile(&st, &want) || st.Mode&0o7777 != want.Mode&0o7777 || st.Uid != want.Uid {
		t.Fatalf("root's file changed: mode %04o uid %d, was %04o uid %d", st.Mode&0o7777, st.Uid, want.Mode&0o7777, want.Uid)
	}
}

// once wraps a hook so it fires on its first call only.
func once(f func()) func() {
	var o sync.Once
	return func() { o.Do(f) }
}

// linkIn adds a second name for the outside file at leaf; unlinkIfOutside removes the name again,
// but only while it still names that file, so a file the code under test made there is left alone.
func linkIn(t *testing.T, outside, leaf string) func() {
	return func() {
		if err := os.Link(outside, leaf); err != nil {
			t.Errorf("link: %v", err)
		}
	}
}

func unlinkIfOutside(leaf string, outside unix.Stat_t) func() {
	return func() {
		var st unix.Stat_t
		if unix.Lstat(leaf, &st) == nil && sameFile(&st, &outside) {
			_ = unix.Unlink(leaf)
		}
	}
}

// chownLog records every descriptor this package hands to another owner.
type chownLog struct {
	mu  sync.Mutex
	ids []unix.Stat_t
}

func recordChowns(t *testing.T) *chownLog {
	t.Helper()
	log := &chownLog{}
	saved := fchownFD
	fchownFD = func(fd, _, _ int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err == nil {
			log.mu.Lock()
			log.ids = append(log.ids, st)
			log.mu.Unlock()
		}
		return nil
	}
	t.Cleanup(func() { fchownFD = saved })
	return log
}

func (c *chownLog) touched(st unix.Stat_t) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.ids {
		if sameFile(&c.ids[i], &st) {
			return true
		}
	}
	return false
}

func (c *chownLog) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ids)
}

// sudoHome sets up a sudo whose invoker's home is a fresh directory, and returns a directory in
// it, so reownTarget says yes for every path there.
func sudoHome(t *testing.T) string {
	t.Helper()
	home := testenv.HermeticHome(t)
	t.Setenv("SUDO_UID", "4242")
	t.Setenv("SUDO_GID", "4242")
	saved := invokerHomeFn
	invokerHomeFn = func(int) (string, bool) { return home, true }
	t.Cleanup(func() { invokerHomeFn = saved })
	dir := filepath.Join(home, ".config")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Landed every time: the leaf is missing when the walk looks, a second name
// for root's file appears before the open and is gone before the fstat.
func TestLeafSwapAtOpenForWriteIsNotWrittenThrough(t *testing.T) {
	actAsRoot(t)
	outside, ost := rootFile(t)
	leaf := filepath.Join(sudoHome(t), "resolver.json")
	chowns := recordChowns(t)
	LeafSwapForTest(t, once(linkIn(t, outside, leaf)), unlinkIfOutside(leaf, ost))
	// The create is O_EXCL, so it meets the second name and walks again; the next look sees
	// root's file under two names and refuses it.
	if err := writeFileNoFollow(leaf, []byte("CLOBBERED")); !errors.Is(err, ErrHardlinkRefused) {
		t.Fatalf("want the second name refused, got %v", err)
	}
	assertRootFileIntact(t, outside, ost)
	if chowns.touched(ost) {
		t.Fatal("root's file was handed to the sudo user")
	}
	// Once the second name is gone the write goes to a fresh file of its own.
	_ = os.Remove(leaf)
	if err := writeFileNoFollow(leaf, []byte("CLOBBERED")); err != nil {
		t.Fatal(err)
	}
	assertRootFileIntact(t, outside, ost)
	if b, err := os.ReadFile(leaf); err != nil || string(b) != "CLOBBERED" {
		t.Fatalf("leaf = %q, %v", b, err)
	}
}

// The same swap at OpenFile, the path every append and O_EXCL writer takes.
func TestLeafSwapAtOpenFileIsNotWrittenThrough(t *testing.T) {
	actAsRoot(t)
	outside, ost := rootFile(t)
	leaf := filepath.Join(t.TempDir(), "out.log")
	for _, flag := range []int{
		os.O_CREATE | os.O_WRONLY | os.O_APPEND,
		os.O_CREATE | os.O_WRONLY | os.O_TRUNC,
		os.O_CREATE | os.O_RDWR,
	} {
		t.Run(fmt.Sprintf("flag=%#x", flag), func(t *testing.T) {
			_ = os.Remove(leaf)
			LeafSwapForTest(t, once(linkIn(t, outside, leaf)), unlinkIfOutside(leaf, ost))
			f, err := openPrivateNoFollow(leaf, flag)
			if err == nil {
				_, _ = f.WriteString("CLOBBERED")
				f.Close()
			}
			assertRootFileIntact(t, outside, ost)
		})
	}
}

// The read side: a second name for a root-only file, present only between the open and the
// fstat, is not what gets read.
func TestLeafSwapAtOpenForReadIsNotRead(t *testing.T) {
	actAsRoot(t)
	outside, ost := rootFile(t)
	leaf := filepath.Join(t.TempDir(), "bound")
	LeafSwapForTest(t, once(linkIn(t, outside, leaf)), unlinkIfOutside(leaf, ost))
	b, err := readFileNoFollow(leaf)
	if bytes.Contains(b, []byte(rootContent)) {
		t.Fatalf("root's file was read through a swapped link: %q", b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the read should find nothing there, as the walk did: %v", err)
	}
	LeafSwapForTest(t, once(linkIn(t, outside, leaf)), unlinkIfOutside(leaf, ost))
	if f, err := openReadNoFollow(leaf); err == nil {
		b, _ := readAllClose(f)
		if bytes.Contains(b, []byte(rootContent)) {
			t.Fatalf("OpenRead returned root's file through a swapped link: %q", b)
		}
	}
}

func readAllClose(f *os.File) ([]byte, error) {
	defer f.Close()
	var buf bytes.Buffer
	_, err := buf.ReadFrom(f)
	return buf.Bytes(), err
}

// ReownForSudo's chown: the leaf is a second name for root's file when the walk looks and stops
// being one before the fstat, so the descriptor alone shows root's file with one name.
func TestLeafSwapAtReownIsNotChowned(t *testing.T) {
	actAsRoot(t)
	outside, ost := rootFile(t)
	leaf := filepath.Join(sudoHome(t), "bound")
	chowns := recordChowns(t)
	if err := os.Link(outside, leaf); err != nil {
		t.Fatal(err)
	}
	LeafSwapForTest(t, nil, unlinkIfOutside(leaf, ost))
	reownNoFollow(leaf)
	if chowns.touched(ost) {
		t.Fatal("root's file was handed to the sudo user through a swapped link")
	}
	assertRootFileIntact(t, outside, ost)
}

// KeepOwner's chown, which needs no SUDO_UID at all: before is the project file's stat (owned by
// a user, one name), and the name is a second name for root's file only around the open.
func TestLeafSwapAtKeepOwnerIsNotChowned(t *testing.T) {
	actAsRoot(t)
	outside, ost := rootFile(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "config")
	if err := os.WriteFile(leaf, []byte("project"), 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		// KeepOwner hands back only a file a non-root user owned.
		if err := os.Chown(leaf, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.Lstat(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if st := before.Sys().(*syscall.Stat_t); st.Uid == 0 || st.Nlink != 1 {
		t.Fatalf("before should be a user's file with one name: uid %d nlink %d", st.Uid, st.Nlink)
	}
	chowns := recordChowns(t)
	if err := os.Remove(leaf); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, leaf); err != nil {
		t.Fatal(err)
	}
	LeafSwapForTest(t, nil, unlinkIfOutside(leaf, ost))
	keepOwner(leaf, before)
	if chowns.touched(ost) {
		t.Fatal("KeepOwner handed root's file to the project's owner through a swapped link")
	}
	assertRootFileIntact(t, outside, ost)
}

// An existing leaf replaced by another file between the look and the open is refused: the
// descriptor is not the inode the walk judged. Every attempt meets a fresh swap, so the read
// runs out of walks and says why.
func TestLeafSwapLeafReplacedBetweenLstatAndOpenIsRefused(t *testing.T) {
	actAsRoot(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "state")
	if err := os.WriteFile(leaf, []byte("judged"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	LeafSwapForTest(t, func() {
		n++
		tmp := filepath.Join(dir, "swap-"+strconv.Itoa(n))
		if err := os.WriteFile(tmp, []byte("SWAPPED-"+strconv.Itoa(n)), 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Rename(tmp, leaf); err != nil {
			t.Error(err)
		}
	}, nil)
	b, err := readFileNoFollow(leaf)
	if err == nil {
		t.Fatalf("a leaf that kept changing under the open was read: %q", b)
	}
	if !errors.Is(err, ErrHardlinkRefused) {
		t.Fatalf("want the changed-underneath refusal, got %v", err)
	}
	// One swap, then quiet: the next walk reads the file that is there now.
	LeafSwapForTest(t, once(func() {
		if err := os.WriteFile(leaf+".n", []byte("SETTLED"), 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Rename(leaf+".n", leaf); err != nil {
			t.Error(err)
		}
	}), func() {})
	if b, err := readFileNoFollow(leaf); err != nil || string(b) != "SETTLED" {
		t.Fatalf("after one swap the read should settle on the new file: %q %v", b, err)
	}
}

// A root-owned file with one name, planted in the user's directory (by an earlier root, or as
// what a link swap leaves behind), is never written through, re-permissioned or re-owned: the
// write replaces the name with a fresh file, and the handovers leave the planted inode alone.
func TestLeafSwapPlantedRootFileIsNotWrittenOrChowned(t *testing.T) {
	actAsRoot(t)
	dir := sudoHome(t)
	leaf := filepath.Join(dir, "bound")
	if err := os.WriteFile(leaf, []byte(rootContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(leaf, 0o644); err != nil {
		t.Fatal(err)
	}
	planted, err := os.Open(leaf)
	if err != nil {
		t.Fatal(err)
	}
	defer planted.Close()
	var pst unix.Stat_t
	if err := unix.Fstat(int(planted.Fd()), &pst); err != nil {
		t.Fatal(err)
	}
	chowns := recordChowns(t)

	before, err := os.Lstat(leaf)
	if err != nil {
		t.Fatal(err)
	}
	reownNoFollow(leaf)
	keepOwner(leaf, before)
	if chowns.touched(pst) {
		t.Fatal("a root-owned file this process did not create was re-owned")
	}

	if err := writeFileNoFollow(leaf, []byte("NEW")); err != nil {
		t.Fatal(err)
	}
	var now unix.Stat_t
	if err := unix.Fstat(int(planted.Fd()), &now); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 64)
	n, _ := planted.ReadAt(got, 0)
	if string(got[:n]) != rootContent || now.Mode&0o7777 != 0o644 {
		t.Fatalf("the planted file was written or re-permissioned: %q mode %04o", got[:n], now.Mode&0o7777)
	}
	if chowns.touched(pst) {
		t.Fatal("the planted file was re-owned by the write")
	}
	var lst unix.Stat_t
	if err := unix.Lstat(leaf, &lst); err != nil {
		t.Fatal(err)
	}
	if sameFile(&lst, &pst) {
		t.Fatal("the name still holds the planted inode: it was written in place")
	}
	if b, _ := os.ReadFile(leaf); string(b) != "NEW" || uint32(lst.Mode)&0o777 != uint32(FileMode) {
		t.Fatalf("leaf = %q mode %04o", b, uint32(lst.Mode)&0o777)
	}
	// The fresh file is this process's own, so the handover the callers rely on still happens.
	if !chowns.touched(lst) {
		t.Fatal("the file this write created was not handed to the sudo user")
	}
	n0 := chowns.count()
	reownNoFollow(leaf)
	if chowns.count() != n0+1 {
		t.Fatal("ReownForSudo after a write must still hand the written file over")
	}
}

// An append to a root-owned spool this process did not create keeps every byte already in it,
// in a fresh file, and leaves the old inode untouched.
func TestLeafSwapAppendToPlantedRootFileCopiesUp(t *testing.T) {
	actAsRoot(t)
	dir := t.TempDir()
	leaf := filepath.Join(dir, "sensor.ndjson")
	if err := os.WriteFile(leaf, []byte("line1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(leaf)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	f, err := openPrivateNoFollow(leaf, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("line2\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if b, _ := os.ReadFile(leaf); string(b) != "line1\nline2\n" {
		t.Fatalf("appended spool = %q", b)
	}
	got := make([]byte, 64)
	n, _ := old.ReadAt(got, 0)
	if string(got[:n]) != "line1\n" {
		t.Fatalf("the old inode was appended to: %q", got[:n])
	}
	// The second open finds the file this process made, and appends in place.
	var st1, st2 unix.Stat_t
	_ = unix.Lstat(leaf, &st1)
	f, err = openPrivateNoFollow(leaf, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("line3\n")
	f.Close()
	_ = unix.Lstat(leaf, &st2)
	if !sameFile(&st1, &st2) {
		t.Fatal("a file this process created should be appended in place")
	}
	if b, _ := os.ReadFile(leaf); string(b) != "line1\nline2\nline3\n" {
		t.Fatalf("spool = %q", b)
	}
}

// The spool's own sequence, as the sensor's spool runs it as root over a user's .whisper/: the
// live file is renamed aside and reopened with O_CREATE|O_WRONLY|O_APPEND, and the swap lands in
// that reopen.
func TestLeafSwapSpoolRotationUnderTheSwap(t *testing.T) {
	actAsRoot(t)
	outside, ost := rootFile(t)
	dir := t.TempDir()
	live := filepath.Join(dir, "sensor.ndjson")
	f, err := OpenFile(live, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("gen0\n")
	f.Close()
	for i := 0; i < 3; i++ {
		_ = Remove(live + ".1")
		if err := Rename(live, live+".1"); err != nil {
			t.Fatal(err)
		}
		LeafSwapForTest(t, once(linkIn(t, outside, live)), unlinkIfOutside(live, ost))
		f, err := OpenFile(live, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
		if errors.Is(err, ErrHardlinkRefused) {
			// What the sensor does with a refused spool: move the name aside
			// (renaming a name moves no bytes) and open a fresh one.
			if err := Rename(live, live+".foreign-"+strconv.Itoa(i)); err != nil {
				t.Fatal(err)
			}
			f, err = OpenFile(live, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
		}
		if err != nil {
			t.Fatalf("rotation %d: %v", i, err)
		}
		_, _ = f.WriteString("event\n")
		f.Close()
		assertRootFileIntact(t, outside, ost)
	}
}

// The soak: a concurrent loop links root's file in and out of the name as fast as it can, against
// each entry point, and no write, read or chown may land on the outside file. Bounded by
// WHISPER_RACE_SOAK (a duration, default 2s per entry point).
func TestLeafSwapSoakNeverLands(t *testing.T) {
	if testing.Short() {
		t.Skip("soak")
	}
	budget := 2 * time.Second
	if v := os.Getenv("WHISPER_RACE_SOAK"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatalf("WHISPER_RACE_SOAK: %v", err)
		}
		budget = d
	}
	actAsRoot(t)
	// Each entry point gets its own log, taken after its outside file exists: inode numbers of
	// files an earlier entry created and chowned are recycled into later outside files, and a
	// shared log would report those as hits.
	var chowns *chownLog
	type entry struct {
		name string
		run  func(leaf string) (hit bool)
	}
	var outside string
	var ost unix.Stat_t
	entries := []entry{
		{"WriteFile", func(leaf string) bool {
			_ = os.WriteFile(outside, []byte(rootContent), 0o644)
			_ = writeFileNoFollow(leaf, []byte("CLOBBERED"))
			b, _ := os.ReadFile(outside)
			return string(b) != rootContent
		}},
		{"OpenFile-append", func(leaf string) bool {
			_ = os.WriteFile(outside, []byte(rootContent), 0o644)
			if f, err := openPrivateNoFollow(leaf, os.O_CREATE|os.O_WRONLY|os.O_APPEND); err == nil {
				_, _ = f.WriteString("CLOBBERED")
				f.Close()
			}
			_ = os.Remove(leaf)
			b, _ := os.ReadFile(outside)
			return string(b) != rootContent
		}},
		{"ReadFile", func(leaf string) bool {
			b, _ := readFileNoFollow(leaf)
			return bytes.Contains(b, []byte(rootContent))
		}},
		{"Harden", func(leaf string) bool {
			_ = hardenNoFollow(leaf, false)
			var st unix.Stat_t
			_ = unix.Stat(outside, &st)
			return st.Mode&0o777 != 0o644
		}},
		{"ReownForSudo", func(leaf string) bool {
			reownNoFollow(leaf)
			return chowns.touched(ost)
		}},
	}
	for _, e := range entries {
		t.Run(e.name, func(t *testing.T) {
			outside, ost = rootFile(t)
			leaf := filepath.Join(sudoHome(t), "leaf")
			chowns = recordChowns(t)
			var stop atomic.Bool
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for !stop.Load() {
					_ = unix.Link(outside, leaf)
					_ = unix.Unlink(leaf)
				}
			}()
			tries, hits := 0, 0
			for d := time.Now().Add(budget); time.Now().Before(d); tries++ {
				if e.run(leaf) {
					hits++
				}
			}
			stop.Store(true)
			wg.Wait()
			t.Logf("%s: %d tries, %d hits", e.name, tries, hits)
			if hits != 0 {
				t.Fatalf("%s: root acted on the second name %d times in %d tries", e.name, hits, tries)
			}
		})
	}
}
