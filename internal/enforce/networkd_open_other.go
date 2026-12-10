// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !unix

package enforce

// openNonblock is nothing here: no FIFO can sit at a file system path on these platforms.
const openNonblock = 0
