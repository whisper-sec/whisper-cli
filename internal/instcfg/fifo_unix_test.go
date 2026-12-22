// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package instcfg

import (
	"path/filepath"
	"syscall"
	"testing"
)

// A FIFO named as the installation document never blocks the client: it is refused as a
// named pipe before any read, and the public installation stays in effect. Windows has no
// FIFO in the filesystem, so this case exists only where unix does.
func TestDocumentMustNotBeANamedPipe(t *testing.T) {
	p := filepath.Join(t.TempDir(), "doc.fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("no FIFO on this filesystem: %v", err)
	}
	assertRefusedDocument(t, p, "named pipe")
}
