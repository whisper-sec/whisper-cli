//go:build !unix

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

// Windows, js/wasm and wasip1 have no umask to set; the permission test is a no-op there.
func syscallUmask(mask int) int { return 0 }
