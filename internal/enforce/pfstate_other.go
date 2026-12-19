// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !unix

package enforce

// openNoFollow is a no-op where no enforced run loads pf.
const openNoFollow = 0
