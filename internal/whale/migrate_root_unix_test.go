// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin || freebsd || netbsd || openbsd

package whale

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// migrate_root_unix_test.go proves that the migration plan and the collected node state, written
// and read under a sudo in a directory a user controls, touch only the file that was named: no
// link at the leaf, the parent or the grandparent is followed, a dangling link's target is never
// created, a second name for another file is never written through or read, and a fifo never
// blocks. The tests act as root through secfile's seam.

type migrateWriter struct {
	name  string
	write func(t *testing.T, path string) error
}

func migrateWriters() []migrateWriter {
	return []migrateWriter{
		{"plan", func(t *testing.T, path string) error { return SavePlan(path, buildFixturePlan(t)) }},
		{"collected", func(t *testing.T, path string) error {
			return SaveCollected(path, CollectLocal(runnerFrom(map[string]string{
				"tailscale version":              "1.78.1",
				"tailscale serve status --json":  "{}",
				"tailscale funnel status --json": "{}",
			}, nil)))
		}},
	}
}

func TestRootMigrateFilesWriteARealFile(t *testing.T) {
	for _, w := range migrateWriters() {
		t.Run(w.name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			p := filepath.Join(t.TempDir(), "out.json")
			if err := w.write(t, p); err != nil {
				t.Fatal(err)
			}
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
				t.Fatalf("%v err %v, want a 0600 regular file", fi, err)
			}
		})
	}
	t.Run("plan read back", func(t *testing.T) {
		secfile.ActAsRootForTest(t)
		p := filepath.Join(t.TempDir(), "plan.json")
		if err := SavePlan(p, buildFixturePlan(t)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPlan(p); err != nil {
			t.Fatalf("a real plan must load: %v", err)
		}
	})
}

func TestRootMigrateFilesFollowNoLink(t *testing.T) {
	for _, w := range migrateWriters() {
		t.Run(w.name+"/leaf", func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			outsideFile := outsideServeFile(t)
			p := filepath.Join(t.TempDir(), "out.json")
			if err := os.Symlink(outsideFile, p); err != nil {
				t.Fatal(err)
			}
			_ = w.write(t, p)
			assertServeKept(t, outsideFile)
		})
		t.Run(w.name+"/parent", func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			base, outside := t.TempDir(), t.TempDir()
			if err := os.Symlink(outside, filepath.Join(base, "work")); err != nil {
				t.Fatal(err)
			}
			_ = w.write(t, filepath.Join(base, "work", "out.json"))
			assertMigrateDirEmpty(t, outside)
		})
		t.Run(w.name+"/grandparent", func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			base, outside := t.TempDir(), t.TempDir()
			if err := os.Mkdir(filepath.Join(outside, "work"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(base, "top")); err != nil {
				t.Fatal(err)
			}
			_ = w.write(t, filepath.Join(base, "top", "work", "out.json"))
			assertMigrateDirEmpty(t, filepath.Join(outside, "work"))
		})
		t.Run(w.name+"/dangling", func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			target := filepath.Join(t.TempDir(), "never-created")
			p := filepath.Join(t.TempDir(), "out.json")
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			_ = w.write(t, p)
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the dangling link's target was created (err %v)", err)
			}
		})
	}
}

// A plan read through a link, a linked parent, a second name or a fifo is never loaded.
func TestRootLoadPlanFollowsNoLink(t *testing.T) {
	good := func(t *testing.T) string {
		p := filepath.Join(t.TempDir(), "real.json")
		secfile.ActAsRootForTest(t)
		if err := SavePlan(p, buildFixturePlan(t)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]func(t *testing.T) string{
		"leaf": func(t *testing.T) string {
			p := filepath.Join(t.TempDir(), "plan.json")
			if err := os.Symlink(good(t), p); err != nil {
				t.Fatal(err)
			}
			return p
		},
		"parent": func(t *testing.T) string {
			base := t.TempDir()
			if err := os.Symlink(filepath.Dir(good(t)), filepath.Join(base, "work")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(base, "work", "real.json")
		},
		"second name": func(t *testing.T) string {
			real := good(t)
			p := filepath.Join(filepath.Dir(real), "plan.json")
			if err := os.Link(real, p); err != nil {
				t.Skipf("link: %v", err)
			}
			return p
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			secfile.ActAsRootForTest(t)
			if _, err := LoadPlan(build(t)); err == nil {
				t.Fatalf("a plan behind a %s was loaded", name)
			}
		})
	}
	t.Run("fifo", func(t *testing.T) {
		secfile.ActAsRootForTest(t)
		p := filepath.Join(t.TempDir(), "plan.json")
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		done := make(chan struct{})
		go func() { defer close(done); _, _ = LoadPlan(p) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the plan read blocked on a fifo")
		}
	})
}

func assertMigrateDirEmpty(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("%s gained %d entries through a link: %s", dir, len(ents), ents[0].Name())
	}
}
