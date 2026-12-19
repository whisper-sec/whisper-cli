// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package procalive

import (
	"bytes"
	"os"
	"strconv"
	"strings"
)

// Started reads pid's starttime (field 22 of /proc/<pid>/stat) as a token (see started.go).
func Started(pid int) (string, bool) {
	if pid <= 0 {
		return "", false
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", false
	}
	// The command name in parentheses may itself hold spaces and parentheses, so the fields are
	// counted from the LAST closing one: state is field 3, starttime field 22.
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return "", false
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 20 {
		return "", false
	}
	return f[19], true
}
