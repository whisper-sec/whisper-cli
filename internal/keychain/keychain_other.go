// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !darwin

package keychain

// platformRunner is nil off macOS: there is no login keychain to use, so every call
// answers ErrUnsupported and the key stays in the key file.
func platformRunner() Runner { return nil }
