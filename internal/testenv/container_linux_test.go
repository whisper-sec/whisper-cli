// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package testenv

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
)

// The image DialContainer imports is the host's top-level userland and nothing else: every link
// copied as the same link, every real directory an empty mount point lent read-only, /usr first.
func TestHostUserlandLinksMirrorTheHost(t *testing.T) {
	rootfs, mounts, err := hostUserlandLinks()
	if err != nil {
		t.Fatalf("hostUserlandLinks: %v", err)
	}
	if len(mounts) == 0 || mounts[0] != "/usr" {
		t.Fatalf("mounts %v: /usr must be the first", mounts)
	}
	lent := map[string]bool{}
	for _, m := range mounts {
		lent[m] = true
	}
	tr := tar.NewReader(bytes.NewReader(rootfs))
	seen := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("the image tar does not read back: %v", err)
		}
		seen++
		fi, err := os.Lstat("/" + trimSlash(h.Name))
		if err != nil {
			t.Fatalf("the image carries %q, which the host does not have: %v", h.Name, err)
		}
		switch h.Typeflag {
		case tar.TypeSymlink:
			target, _ := os.Readlink("/" + h.Name)
			if fi.Mode()&os.ModeSymlink == 0 || target != h.Linkname {
				t.Fatalf("%s -> %s in the image, the host has mode %v target %q", h.Name, h.Linkname, fi.Mode(), target)
			}
		case tar.TypeDir:
			if !fi.IsDir() || !lent["/"+trimSlash(h.Name)] {
				t.Fatalf("directory %q in the image is not one the host lends (mounts %v)", h.Name, mounts)
			}
			if h.Size != 0 {
				t.Fatalf("directory %q carries content", h.Name)
			}
		default:
			t.Fatalf("the image carries %q of type %c: it holds links and mount points only", h.Name, h.Typeflag)
		}
	}
	if seen != len(mounts)+countLinks(t) {
		t.Fatalf("the image has %d entries, the host %d mounts and %d links", seen, len(mounts), countLinks(t))
	}
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func countLinks(t *testing.T) int {
	t.Helper()
	n := 0
	for _, name := range []string{"usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32"} {
		if fi, err := os.Lstat("/" + name); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			n++
		}
	}
	return n
}
