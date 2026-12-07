// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin || freebsd || netbsd || openbsd

package secfile

import "golang.org/x/sys/unix"

// walkDirFlags opens each directory the root walk passes through. darwin has no O_PATH, so the
// walk reads each directory; root reads any directory there.
const walkDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// onProcfs is false here: only Linux has /proc magic links.
func onProcfs(int) bool { return false }

// kernelTrusted is false here: procfs is Linux's.
func kernelTrusted(int, *unix.Stat_t) bool { return false }
