// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build unix

package whale

import (
	"os"
	"strconv"
	"syscall"
)

// recordOwner is the uid that owns the serve record, read from the descriptor it was read from.
func recordOwner(fi os.FileInfo) string {
	if fi == nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return strconv.FormatUint(uint64(st.Uid), 10)
}

// recordIsCallers reports whether the record file belongs to the account running the stop, which
// on unix the file's owner proves: nobody else can create a file root owns.
func recordIsCallers(fi os.FileInfo) bool {
	return fi != nil && recordOwner(fi) == strconv.Itoa(os.Geteuid())
}
