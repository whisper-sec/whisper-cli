// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !linux && !darwin && !windows

package whale

// processIdentity has no reader here, so the holder records nothing and an elevated stop
// refuses to signal (holderCheck), while an ordinary one signals as before.
func processIdentity(int) (procIdentity, error) { return procIdentity{}, errNoProcIdentity }
