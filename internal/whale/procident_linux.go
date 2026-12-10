// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package whale

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// processIdentity reads /proc: the executable from the exe link (a binary replaced by an
// upgrade keeps its old path, without the " (deleted)" the kernel adds), the start time in
// clock ticks since boot from stat field 22, and the owner from the /proc/<pid> directory.
func processIdentity(pid int) (procIdentity, error) {
	if pid <= 0 {
		return procIdentity{}, fmt.Errorf("no pid")
	}
	base := "/proc/" + strconv.Itoa(pid)
	exe, err := os.Readlink(base + "/exe")
	if err != nil {
		return procIdentity{}, err
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	stat, err := os.ReadFile(base + "/stat")
	if err != nil {
		return procIdentity{}, err
	}
	// The command name in parentheses may itself hold spaces and parentheses, so the fields
	// are counted from the LAST closing one: state is field 3, starttime field 22.
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return procIdentity{}, fmt.Errorf("unreadable %s/stat", base)
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 20 {
		return procIdentity{}, fmt.Errorf("short %s/stat", base)
	}
	fi, err := os.Stat(base)
	if err != nil {
		return procIdentity{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return procIdentity{}, fmt.Errorf("no owner for %s", base)
	}
	return procIdentity{Exe: exe, Start: f[19], Owner: strconv.FormatUint(uint64(st.Uid), 10)}, nil
}
