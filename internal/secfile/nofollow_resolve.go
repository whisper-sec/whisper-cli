// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package secfile

import (
	"errors"
	"os"
	"path/filepath"
)

// resolveReal is the real path of path for the HOME judgements in sudo_reown.go, which run
// on every platform in tests. A path whose tail does not exist resolves its deepest existing
// ancestor and keeps the rest, as the unix walk does.
func resolveReal(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return abs, nil
	}
	p, err := resolveReal(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(p, filepath.Base(abs)), nil
}
