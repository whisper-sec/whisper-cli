// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package enforce

import "syscall"

// openNonblock keeps the portable reader's open from waiting on a FIFO (readLooked).
const openNonblock = syscall.O_NONBLOCK
