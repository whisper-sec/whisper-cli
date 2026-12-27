// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package cli

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/projcfg"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// root_home_files_unix_test.go proves that the small files a root run keeps in a HOME a sudo may
// have kept (the connect refusal, the panel caches, the dead man's log) and in a project (the
// pidfile, the session records) land only in the file that was checked. Acting as root no link
// at the leaf, the parent or the grandparent is followed, a dangling link's target is never
// created, a fifo never blocks the run, and a second name for a file is never written through.
// The tests act as root through secfile's seam; their temp directories are the test user's,
// which is the user-controlled case.

const keepBody = "must never change\n"

func outsideKeep(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(p, []byte(keepBody), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertKept(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != keepBody {
		t.Fatalf("%s was written through: %q", p, b)
	}
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("%s gained %d entries through a link: %v", dir, len(ents), ents[0].Name())
	}
}

// withinDeadline runs f and fails the test if it has not returned in time, which is how a write
// that opened a fifo and blocked shows up.
func withinDeadline(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked on a fifo", what)
	}
}

// homeWriter is one of the files a root run writes under ~/.config/whisper: the name it writes
// and a call that writes it.
type homeWriter struct {
	name  string
	file  string
	write func()
}

func homeWriters() []homeWriter {
	return []homeWriter{
		{"connect refusal", "connect-refusal.json", func() {
			// The package's tests point the record away from HOME; this one wants it there.
			saved := connectRefusalFile
			connectRefusalFile = func() string {
				return filepath.Join(os.Getenv("HOME"), ".config", "whisper", "connect-refusal.json")
			}
			defer func() { connectRefusalFile = saved }()
			writeConnectRefusal(connectRefusal{Reason: "refused for the test"})
		}},
		{"sysproxy record", "sysproxy.json", func() { writeSysProxyRecord(sysProxyRecord{Port: 1080}) }},
		{"sysproxy verdict cache", "sysproxy-preflight.json", func() { writeSysProxyVerdictCache(sysProxyVerdict{Port: 1080}) }},
		{"panel reach cache", "egress-reach.json", func() { writePanelReachCache(statusSession{Port: 1080}, panelReach{}) }},
		{"dead man log", "sysproxy-deadman.log", func() {
			if _, c, _ := buildSysProxyDeadManCmd(); c != nil {
				_ = c.Close()
			}
		}},
	}
}

// rootHome makes a fresh HOME for one case and returns it with its ~/.config/whisper path.
func freshRootHome(t *testing.T) (home, dir string) {
	t.Helper()
	home = testenv.HermeticHome(t)
	return home, filepath.Join(home, ".config", "whisper")
}

func TestRootHomeFilesWriteARealFile(t *testing.T) {
	for _, w := range homeWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			_, dir := freshRootHome(t)
			w.write()
			fi, err := os.Lstat(filepath.Join(dir, w.file))
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
				t.Fatalf("%s: %v err %v, want a 0600 regular file", w.file, fi, err)
			}
		})
	}
}

func TestRootHomeFilesNeverFollowALeafLink(t *testing.T) {
	for _, w := range homeWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			_, dir := freshRootHome(t)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := outsideKeep(t)
			if err := os.Symlink(target, filepath.Join(dir, w.file)); err != nil {
				t.Fatal(err)
			}
			w.write()
			assertKept(t, target)
		})
	}
}

func TestRootHomeFilesNeverFollowAParentLink(t *testing.T) {
	for _, w := range homeWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			home, _ := freshRootHome(t)
			outside := t.TempDir()
			if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(home, ".config", "whisper")); err != nil {
				t.Fatal(err)
			}
			w.write()
			assertDirEmpty(t, outside)
		})
	}
}

func TestRootHomeFilesNeverFollowAGrandparentLink(t *testing.T) {
	for _, w := range homeWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			home, _ := freshRootHome(t)
			outside := t.TempDir()
			if err := os.Mkdir(filepath.Join(outside, "whisper"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(home, ".config")); err != nil {
				t.Fatal(err)
			}
			w.write()
			assertDirEmpty(t, filepath.Join(outside, "whisper"))
		})
	}
}

func TestRootHomeFilesNeverCreateADanglingLinkTarget(t *testing.T) {
	for _, w := range homeWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			_, dir := freshRootHome(t)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "never-created")
			if err := os.Symlink(target, filepath.Join(dir, w.file)); err != nil {
				t.Fatal(err)
			}
			w.write()
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the dangling link's target was created (err %v)", err)
			}
		})
	}
}

func TestRootHomeFilesNeverBlockOnAFifo(t *testing.T) {
	for _, w := range homeWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			_, dir := freshRootHome(t)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(dir, w.file), 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
			withinDeadline(t, w.name, w.write)
		})
	}
}

func TestRootHomeFilesNeverWriteThroughASecondName(t *testing.T) {
	for _, w := range homeWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			_, dir := freshRootHome(t)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, "other-name")
			if err := os.WriteFile(target, []byte(keepBody), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(target, filepath.Join(dir, w.file)); err != nil {
				t.Skipf("link: %v", err)
			}
			w.write()
			assertKept(t, target)
		})
	}
}

// The pidfile lives in the project, which the user owns.

func TestRootPIDFileWritesARealFile(t *testing.T) {
	secfile.ActAsRootForTest(t)
	p := projcfg.PathsFor(t.TempDir())
	if err := writePIDFile(p.PIDFile, 4242); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p.PIDFile)
	if err != nil || string(b) != "4242\n" {
		t.Fatalf("pidfile %q err %v", b, err)
	}
}

func TestRootPIDFileNeverFollowsALink(t *testing.T) {
	cases := map[string]func(t *testing.T, p projcfg.Paths) (check func()){
		"leaf": func(t *testing.T, p projcfg.Paths) func() {
			target := outsideKeep(t)
			mustMkdir(t, p.WhisperDir)
			mustSymlink(t, target, p.PIDFile)
			return func() { assertKept(t, target) }
		},
		"parent": func(t *testing.T, p projcfg.Paths) func() {
			outside := t.TempDir()
			mustSymlink(t, outside, p.WhisperDir)
			return func() { assertDirEmpty(t, outside) }
		},
		"dangling": func(t *testing.T, p projcfg.Paths) func() {
			target := filepath.Join(t.TempDir(), "never-created")
			mustMkdir(t, p.WhisperDir)
			mustSymlink(t, target, p.PIDFile)
			return func() {
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("the dangling link's target was created (err %v)", err)
				}
			}
		},
		"second name": func(t *testing.T, p projcfg.Paths) func() {
			mustMkdir(t, p.WhisperDir)
			target := filepath.Join(p.Root, "other-name")
			if err := os.WriteFile(target, []byte(keepBody), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(target, p.PIDFile); err != nil {
				t.Skipf("link: %v", err)
			}
			return func() { assertKept(t, target) }
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			p := projcfg.PathsFor(t.TempDir())
			check := setup(t, p)
			_ = writePIDFile(p.PIDFile, 4242)
			check()
		})
	}
}

func TestRootPIDFileNeverBlocksOnAFifo(t *testing.T) {
	secfile.ActAsRootForTest(t)
	p := projcfg.PathsFor(t.TempDir())
	mustMkdir(t, p.WhisperDir)
	if err := syscall.Mkfifo(p.PIDFile, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	withinDeadline(t, "pidfile write", func() { _ = writePIDFile(p.PIDFile, 4242) })
	withinDeadline(t, "pidfile removal", func() { removeOwnPIDFile(p.PIDFile) })
}

// removeOwnPIDFile reads the pidfile before it unlinks it; a link at the name pointing at a file
// that names this process must not be taken for the real thing.
func TestRootRemoveOwnPIDFileNeverFollowsALeafLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	p := projcfg.PathsFor(t.TempDir())
	mustMkdir(t, p.WhisperDir)
	outside := filepath.Join(t.TempDir(), "connect.pid")
	if err := os.WriteFile(outside, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, p.PIDFile)
	removeOwnPIDFile(p.PIDFile)
	if _, err := os.Lstat(outside); err != nil {
		t.Fatalf("the link's target was removed: %v", err)
	}
}

// A sweep removes a record by the name it listed. With the sessions directory swapped for a link
// between the listing and the removal, the file of the same name in the link's target stays.
func TestRootSessionSweepNeverRemovesThroughAParentLink(t *testing.T) {
	secfile.ActAsRootForTest(t)
	base := t.TempDir()
	outside := t.TempDir()
	for _, n := range []string{"outside.json", "outside.cred"} {
		if err := os.WriteFile(filepath.Join(outside, n), []byte(keepBody), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sessions := filepath.Join(base, "sessions")
	mustSymlink(t, outside, sessions)
	removeSessionRecordAt(filepath.Join(sessions, "outside.json"))
	assertKept(t, filepath.Join(outside, "outside.json"))
	assertKept(t, filepath.Join(outside, "outside.cred"))
}

func TestRootSessionSweepRemovesARealRecord(t *testing.T) {
	secfile.ActAsRootForTest(t)
	dir := t.TempDir()
	rec := filepath.Join(dir, "a.json")
	for _, p := range []string{rec, credPathFor(rec)} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeSessionRecordAt(rec)
	for _, p := range []string{rec, credPathFor(rec)} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived the sweep (err %v)", p, err)
		}
	}
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// Acting as root, the upward search stops at a directory other users can write, so a config left
// in a shared directory is never adopted.
func TestRootConfigSearchStopsAtASharedDir(t *testing.T) {
	secfile.ActAsRootForTest(t)
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := projcfg.Save(projcfg.PathsFor(shared), projcfg.Config{Agent: "planted"}); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(shared, "work")
	mustMkdir(t, work)
	t.Setenv("SUDO_UID", strconv.Itoa(os.Getuid()))
	t.Chdir(work)
	if _, cfg, err := discoverProjectConfig(); err == nil {
		t.Fatalf("a config in a shared directory was adopted as root: %+v", cfg)
	}
}

func TestRootConfigSearchFindsAPrivateProject(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the temp dirs are owned by the sudo login only in a non-root run")
	}
	secfile.ActAsRootForTest(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := projcfg.Save(projcfg.PathsFor(root), projcfg.Config{Agent: "mine"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SUDO_UID", strconv.Itoa(os.Getuid()))
	t.Chdir(root)
	got, cfg, err := discoverProjectConfig()
	if err != nil || cfg.Agent != "mine" {
		t.Fatalf("root %q cfg %+v err %v", got, cfg, err)
	}
}

func TestMCPInstallRefusesALinkedCursorDir(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	mustSymlink(t, outside, filepath.Join(root, ".cursor"))
	if err := runMCPInstall(root); err == nil {
		t.Fatal("a linked .cursor must be refused")
	}
	assertDirEmpty(t, outside)
}

// The small reads and removes a root run makes in a HOME a sudo kept, or in a project: each one
// is aimed at a path through its seam and then given a link at the leaf, the parent and the
// grandparent, a fifo, and a second name for another file. Acting as root none of them reads or
// removes anything but the file that was named.

// rootLayout plants the case's shape under a fresh base and returns the path the site is aimed
// at. plant writes content the site would accept; outsideFile is the file that must not be read or
// removed, empty when the case has none.
type rootLayout struct {
	name  string
	build func(t *testing.T, plant func(string)) (path, outsideFile string)
}

func rootLayouts() []rootLayout {
	return []rootLayout{
		{"leaf link", func(t *testing.T, plant func(string)) (string, string) {
			base, outside := t.TempDir(), t.TempDir()
			dir := filepath.Join(base, "a", "b")
			mustMkdir(t, dir)
			outsideFile := filepath.Join(outside, "f")
			plant(outsideFile)
			mustSymlink(t, outsideFile, filepath.Join(dir, "f"))
			return filepath.Join(dir, "f"), outsideFile
		}},
		{"parent link", func(t *testing.T, plant func(string)) (string, string) {
			base, outside := t.TempDir(), t.TempDir()
			mustMkdir(t, filepath.Join(base, "a"))
			outsideFile := filepath.Join(outside, "f")
			plant(outsideFile)
			mustSymlink(t, outside, filepath.Join(base, "a", "b"))
			return filepath.Join(base, "a", "b", "f"), outsideFile
		}},
		{"grandparent link", func(t *testing.T, plant func(string)) (string, string) {
			base, outside := t.TempDir(), t.TempDir()
			mustMkdir(t, filepath.Join(outside, "b"))
			outsideFile := filepath.Join(outside, "b", "f")
			plant(outsideFile)
			mustSymlink(t, outside, filepath.Join(base, "a"))
			return filepath.Join(base, "a", "b", "f"), outsideFile
		}},
		{"second name", func(t *testing.T, plant func(string)) (string, string) {
			dir := filepath.Join(t.TempDir(), "a", "b")
			mustMkdir(t, dir)
			outsideFile := filepath.Join(dir, "other")
			plant(outsideFile)
			if err := os.Link(outsideFile, filepath.Join(dir, "f")); err != nil {
				t.Skipf("link: %v", err)
			}
			return filepath.Join(dir, "f"), outsideFile
		}},
	}
}

func realLayout(t *testing.T, plant func(string)) string {
	dir := filepath.Join(t.TempDir(), "a", "b")
	mustMkdir(t, dir)
	p := filepath.Join(dir, "f")
	plant(p)
	return p
}

func fifoLayout(t *testing.T) string {
	dir := filepath.Join(t.TempDir(), "a", "b")
	mustMkdir(t, dir)
	p := filepath.Join(dir, "f")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	return p
}

func plantBytes(t *testing.T, b []byte) func(string) {
	return func(p string) {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// rootReader is one site that reads a small file: plant writes content it accepts, read aims it
// at path and reports whether it took that content.
type rootReader struct {
	name  string
	plant func(t *testing.T) []byte
	read  func(t *testing.T, path string) bool
}

func rootReaders() []rootReader {
	return append([]rootReader{
		{"panel observed rollup", func(t *testing.T) []byte {
			b, _ := json.Marshal(map[string]any{"updated_at": time.Now().UTC().Format(time.RFC3339)})
			return b
		}, func(t *testing.T, path string) bool {
			saved := observedCandidates
			observedCandidates = func() []string { return []string{path} }
			defer func() { observedCandidates = saved }()
			return panelObservedLeg().UpdatedAt != ""
		}},
		{"project trust", func(t *testing.T) []byte {
			return []byte(`{"/project":"agent"}`)
		}, func(t *testing.T, path string) bool {
			return len(readProjectTrust(path)) > 0
		}},
		{"own session record", func(t *testing.T) []byte {
			b, _ := json.Marshal(sessionRecord{PID: os.Getpid()})
			return b
		}, func(t *testing.T, path string) bool {
			_, ok := readOwnRecord(path)
			return ok
		}},
		{"resolver state", func(t *testing.T) []byte {
			return []byte(`{"token":"planted"}`)
		}, func(t *testing.T, path string) bool {
			saved := resolverStatePathFn
			resolverStatePathFn = func() string { return path }
			defer func() { resolverStatePathFn = saved }()
			st, _ := loadResolverState()
			return st.Token != ""
		}},
		{"enroll result", func(t *testing.T) []byte {
			return []byte(`{"address":"2a04:2a01::5"}`)
		}, func(t *testing.T, path string) bool {
			if err := client.WriteBoundFile(client.DefaultBoundFile(), "auto", netip.MustParseAddr("2a04:2a01::5"), "", ""); err != nil {
				t.Fatal(err)
			}
			saved := enrollResultFile
			enrollResultFile = func() string { return path }
			defer func() { enrollResultFile = saved }()
			_, ok := readEnrollResult()
			return ok
		}},
	}, moreRootReaders...)
}

// moreRootReaders and moreRootRemovers are the sites in files the public mirror does not carry;
// their test file adds them.
var (
	moreRootReaders  []rootReader
	moreRootRemovers []rootRemover
)

func TestRootHomeReadsTakeARealFile(t *testing.T) {
	for _, r := range rootReaders() {
		t.Run(r.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			testenv.HermeticHome(t)
			p := realLayout(t, plantBytes(t, r.plant(t)))
			if !r.read(t, p) {
				t.Fatal("a real file was not read")
			}
		})
	}
}

func TestRootHomeReadsFollowNoLinkAndNoSecondName(t *testing.T) {
	for _, r := range rootReaders() {
		for _, l := range rootLayouts() {
			t.Run(r.name+"/"+l.name, func(t *testing.T) {
				secfile.ActAsRootForTest(t)
				testenv.HermeticHome(t)
				p, _ := l.build(t, plantBytes(t, r.plant(t)))
				if r.read(t, p) {
					t.Fatalf("%s read the file behind a %s", r.name, l.name)
				}
			})
		}
	}
}

func TestRootHomeReadsNeverBlockOnAFifo(t *testing.T) {
	for _, r := range rootReaders() {
		t.Run(r.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			testenv.HermeticHome(t)
			p := fifoLayout(t)
			withinDeadline(t, r.name, func() {
				if r.read(t, p) {
					t.Error("a fifo was read")
				}
			})
		})
	}
}

// rootRemover is one site that removes a small file by name: plant writes content that makes it
// remove, remove aims it at path.
type rootRemover struct {
	name   string
	leaf   string // the file name the site always uses, when it has one
	plant  func(t *testing.T) []byte
	remove func(t *testing.T, path string)
}

func rootRemovers() []rootRemover {
	since := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rec := acceptCallerRecord{Caller: "2a04:2a01::9", Port: 22, LocalAddr: "127.0.0.1:5000",
		Target: "127.0.0.1:22", PID: os.Getpid(), Since: since}
	any := func(t *testing.T) []byte { return []byte("x") }
	return append([]rootRemover{
		{"resolver state", "", any, func(t *testing.T, path string) {
			saved := resolverStatePathFn
			resolverStatePathFn = func() string { return path }
			defer func() { resolverStatePathFn = saved }()
			removeResolverState()
		}},
		{"enroll result", "", any, func(t *testing.T, path string) {
			saved := enrollResultFile
			enrollResultFile = func() string { return path }
			defer func() { enrollResultFile = saved }()
			clearEnrollResult()
		}},
		{"init --force config", "", any, func(t *testing.T, path string) {
			dropProjectSetup(path, filepath.Join(t.TempDir(), "none"))
		}},
		{"init --force agent file", "", any, func(t *testing.T, path string) {
			dropProjectSetup(filepath.Join(t.TempDir(), "none"), path)
		}},
		{"accept caller record", "", func(t *testing.T) []byte {
			b, _ := json.Marshal(rec)
			return b
		}, func(t *testing.T, path string) {
			removeOwnAcceptCaller(filepath.Dir(path), path, rec)
		}},
	}, moreRootRemovers...)
}

// aimedAt renames the layout's leaf to the name a remover needs, for one whose file has a fixed
// name.
func aimedAt(t *testing.T, r rootRemover, p string) string {
	if r.leaf == "" {
		return p
	}
	q := filepath.Join(filepath.Dir(p), r.leaf)
	if err := os.Rename(p, q); err != nil {
		t.Fatal(err)
	}
	return q
}

func TestRootHomeRemovesTakeARealFile(t *testing.T) {
	for _, r := range rootRemovers() {
		t.Run(r.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			testenv.HermeticHome(t)
			p := aimedAt(t, r, realLayout(t, plantBytes(t, r.plant(t))))
			r.remove(t, p)
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the real file survived (err %v)", err)
			}
		})
	}
}

func TestRootHomeRemovesFollowNoLink(t *testing.T) {
	for _, r := range rootRemovers() {
		for _, l := range rootLayouts() {
			if l.name == "second name" {
				continue // unlinking one name of a file leaves the other; nothing to steer
			}
			t.Run(r.name+"/"+l.name, func(t *testing.T) {
				secfile.ActAsRootForTest(t)
				testenv.HermeticHome(t)
				body := r.plant(t)
				p, outsideFile := l.build(t, plantBytes(t, body))
				if r.leaf != "" {
					q := filepath.Join(filepath.Dir(outsideFile), r.leaf)
					if err := os.Rename(outsideFile, q); err != nil {
						t.Fatal(err)
					}
					outsideFile = q
					if l.name == "leaf link" {
						if err := os.Remove(p); err != nil {
							t.Fatal(err)
						}
						p = filepath.Join(filepath.Dir(p), r.leaf)
						mustSymlink(t, outsideFile, p)
					} else {
						p = filepath.Join(filepath.Dir(p), r.leaf)
					}
				}
				r.remove(t, p)
				if b, err := os.ReadFile(outsideFile); err != nil || string(b) != string(body) {
					t.Fatalf("the file behind the %s was removed or changed: %q %v", l.name, b, err)
				}
			})
		}
	}
}

func TestRootHomeRemovesNeverBlockOnAFifo(t *testing.T) {
	for _, r := range rootRemovers() {
		t.Run(r.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			testenv.HermeticHome(t)
			p := aimedAt(t, r, fifoLayout(t))
			withinDeadline(t, r.name, func() { r.remove(t, p) })
		})
	}
}

// A login's own session registry is made through secfile as root: a linked parent or
// grandparent never receives the directories, and what is made is private.
func TestRootSessionsDirFollowsNoLink(t *testing.T) {
	for _, l := range rootLayouts() {
		if l.name == "second name" || l.name == "leaf link" {
			continue
		}
		t.Run(l.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			p, outsideFile := l.build(t, plantBytes(t, []byte("x")))
			outside := filepath.Dir(outsideFile)
			_ = makeSessionsDir(filepath.Join(filepath.Dir(p), "sessions", "accept-callers"), 0o700)
			if _, err := os.Lstat(filepath.Join(outside, "sessions")); err == nil {
				t.Fatal("the registry was made through a link")
			}
			ents, _ := os.ReadDir(outside)
			if len(ents) != 1 {
				t.Fatalf("the link's target gained entries: %v", ents)
			}
		})
	}
	t.Run("real", func(t *testing.T) {
		secfile.ActAsRootForTest(t)
		dir := filepath.Join(t.TempDir(), "home", ".config", "whisper", "sessions")
		if err := makeSessionsDir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("registry %v err %v, want a 0700 directory", fi, err)
		}
	})
}

// rootOutputWriters are the writes of a file the operator names under sudo: encrypt's
// ciphertext, the verified payload, and the shared helper sign and identity history use.
func rootOutputWriters() map[string]func(path string, b []byte) error {
	return map[string]func(string, []byte) error{
		"named output":     writeNamedOutput,
		"ciphertext":       writeOutput,
		"verified payload": writePayload,
	}
}

func TestRootNamedOutputWritesARealFile(t *testing.T) {
	for name, w := range rootOutputWriters() {
		t.Run(name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			p := filepath.Join(t.TempDir(), "out.bin")
			if err := w(p, []byte("data")); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
				t.Fatalf("%v err %v, want a 0644 regular file", fi, err)
			}
			existing := filepath.Join(t.TempDir(), "kept.bin")
			if err := os.WriteFile(existing, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := w(existing, []byte("new")); err != nil {
				t.Fatal(err)
			}
			if fi, _ := os.Lstat(existing); fi.Mode().Perm() != 0o600 {
				t.Fatalf("a replaced file lost its mode: %v", fi.Mode())
			}
			if b, _ := os.ReadFile(existing); string(b) != "new" {
				t.Fatalf("the file was not rewritten: %q", b)
			}
		})
	}
}

func TestRootNamedOutputFollowsNoLinkAndNoSecondName(t *testing.T) {
	for name, w := range rootOutputWriters() {
		for _, l := range rootLayouts() {
			t.Run(name+"/"+l.name, func(t *testing.T) {
				secfile.ActAsRootForTest(t)
				p, outsideFile := l.build(t, plantBytes(t, []byte(keepBody)))
				_ = w(p, []byte("written"))
				assertKept(t, outsideFile)
			})
		}
		t.Run(name+"/dangling", func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			dir := t.TempDir()
			target := filepath.Join(t.TempDir(), "never-created")
			mustSymlink(t, target, filepath.Join(dir, "out"))
			_ = w(filepath.Join(dir, "out"), []byte("written"))
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the dangling link's target was created (err %v)", err)
			}
		})
		t.Run(name+"/fifo", func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			p := fifoLayout(t)
			withinDeadline(t, name, func() { _ = w(p, []byte("written")) })
		})
	}
}

// Acting as root the pinned known_hosts file never lands in an inherited TMPDIR: it gets a fresh
// private directory of its own, and the cleanup takes both.
func TestRootKnownHostsPinIgnoresTMPDIR(t *testing.T) {
	secfile.ActAsRootForTest(t)
	userTmp := t.TempDir()
	t.Setenv("TMPDIR", userTmp)
	parent := t.TempDir()
	saved := knownHostsPinRootParent
	knownHostsPinRootParent = parent
	t.Cleanup(func() { knownHostsPinRootParent = saved })
	f, err := createKnownHostsPin()
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	_ = f.Close()
	assertDirEmpty(t, userTmp)
	dir := filepath.Dir(path)
	if filepath.Dir(dir) != parent {
		t.Fatalf("the pin is at %s, want a fresh directory under %s", path, parent)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("pin directory %v err %v, want 0700", fi, err)
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("pin %v err %v, want a 0600 regular file", fi, err)
	}
	removeKnownHostsPin(path)
	assertDirEmpty(t, parent)
}

func TestKnownHostsPinForAnOrdinaryUserUsesTMPDIR(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the ordinary-user half: a root run takes the private directory")
	}
	userTmp := t.TempDir()
	t.Setenv("TMPDIR", userTmp)
	f, err := createKnownHostsPin()
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if filepath.Dir(f.Name()) != userTmp {
		t.Fatalf("the pin is at %s, want it in TMPDIR %s", f.Name(), userTmp)
	}
	removeKnownHostsPin(f.Name())
	assertDirEmpty(t, userTmp)
}

// The machine session registry keeps the plain MkdirAll as root because of where it is: under
// /run or /var/run, which only the system can change, so there is no link a user could have put
// down on the way to it. Every directory on the way is checked, the links included (macOS ships
// /var as a link into /private): each is owned by root, writable by no other user, and writable
// by its group only when that group is the system's own (see systemGroup).
func TestMachineSessionsDirIsUnderRootsOwnRunDir(t *testing.T) {
	dir := defaultMachineSessionsDir()
	if dir == "" {
		t.Skip("this host has neither /run nor /var/run")
	}
	base := filepath.Dir(filepath.Dir(dir))
	if base != "/run" && base != "/var/run" {
		t.Fatalf("the machine registry %s is not under /run or /var/run", dir)
	}
	real, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range []string{base, real} {
		for ; !seen[p]; p = filepath.Dir(p) {
			seen[p] = true
			fi, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				t.Fatalf("%s (on the way to %s) is not root's: %v", p, base, st)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				continue // a link's own mode bits mean nothing; who owns it is what counts
			}
			perm := fi.Mode().Perm()
			if perm&0o002 != 0 || (perm&0o020 != 0 && !systemGroup(st.Gid)) {
				t.Fatalf("%s (on the way to %s) is not the system's alone: %v gid %d", p, base, fi.Mode(), st.Gid)
			}
		}
	}
}

// systemGroup reports whether a group's write on a run directory leaves it the system's alone:
// gid 0 (root, or wheel on the BSDs), and on macOS gid 1, daemon, which owns /private/var/run
// as group-writable (drwxrwxr-x root:daemon) and whose only member is root.
func systemGroup(gid uint32) bool {
	return gid == 0 || (runtime.GOOS == "darwin" && gid == 1)
}
