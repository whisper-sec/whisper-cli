// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"os"
	"path/filepath"
	"testing"
)

func everyAccountMayRead(t *testing.T, path string) {
	t.Helper()
	for p, want := range map[string]os.FileMode{path: 0o004, filepath.Dir(path): 0o005} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm()&want != want {
			t.Errorf("%s: %v %v, another account cannot read it", p, fi, err)
		}
	}
}
