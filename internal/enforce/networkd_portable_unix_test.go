// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package enforce

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The portable reader (the one every platform but Linux uses) looks at a file before it opens
// it. Whatever is swapped in between, it reads only the file it looked at: a FIFO is refused
// without waiting, and another regular file is refused rather than read.
func TestPortableReadUnderReadsOnlyTheFileItLookedAt(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "systemd", "network")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "10-whisper.network")
	write := func() {
		// Replaced, never written through: the case before may have left a FIFO here.
		_ = os.Remove(conf)
		if err := os.WriteFile(conf, []byte("[Match]\nName=wg0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { portableOpenHook = nil })

	t.Run("unchanged", func(t *testing.T) {
		write()
		portableOpenHook = nil
		b, fi, err := readUnderPortable(root, "/etc/systemd/network/10-whisper.network")
		if err != nil || fi == nil || string(b) != "[Match]\nName=wg0\n" {
			t.Fatalf("read = %q, %v, %v", b, fi, err)
		}
	})

	t.Run("a fifo swapped in", func(t *testing.T) {
		write()
		portableOpenHook = func(name string) {
			_ = os.Remove(name)
			if err := syscall.Mkfifo(name, 0o644); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		}
		done := make(chan []byte, 1)
		go func() {
			b, _, _ := readUnderPortable(root, "/etc/systemd/network/10-whisper.network")
			done <- b
		}()
		select {
		case b := <-done:
			if len(b) != 0 {
				t.Fatalf("read %q from a fifo", b)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the read waited on a fifo swapped in after the look")
		}
	})

	t.Run("another file swapped in", func(t *testing.T) {
		write()
		other := filepath.Join(root, "other")
		if err := os.WriteFile(other, []byte("[Match]\nName=*\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		portableOpenHook = func(name string) {
			if err := os.Rename(other, name); err != nil {
				t.Fatal(err)
			}
		}
		b, _, err := readUnderPortable(root, "/etc/systemd/network/10-whisper.network")
		if err == nil || len(b) != 0 {
			t.Fatalf("read %q, err %v: a file swapped in after the look was read", b, err)
		}
	})
}
