//go:build windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package projcfg

import "github.com/whisper-sec/whisper-cli/internal/secfile"

// RootMayTrustDir reports whether an elevated or LocalSystem process may adopt a .whisper\config
// found in dir while it searches upward from the working directory. It is the unix rule in
// Windows terms: whoever can create entries in dir can create dir\.whisper\config, so the
// directory must be a real one (no symlink or junction), owned by SYSTEM, Administrators,
// TrustedInstaller or the account running whisper, and let nobody else add, remove or
// re-permission an entry. The volume root fails, because every authenticated user may create a
// directory there (C:\.whisper is anybody's to make), and so does %ProgramData%. The search stops
// at the first directory that fails. An explicit --config is never searched for.
func RootMayTrustDir(dir string) bool { return secfile.DirClosedToOthers(dir) }
