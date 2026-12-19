// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package enforce

import "syscall"

// openNoFollow keeps a pf record from being written through a link.
const openNoFollow = syscall.O_NOFOLLOW
