// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !windows

package cli

import "testing"

// pinPID is a no-op off Windows: a reaped unix child's pid is not held by any handle, and these
// kernels cycle through the whole pid space before reusing one.
func pinPID(t *testing.T, _ int) { t.Helper() }
