// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package whale

import (
	"fmt"
	"strconv"

	"golang.org/x/sys/windows"
)

// processIdentity opens the process for limited query: its image path, its creation time and
// the user its token runs as.
func processIdentity(pid int) (procIdentity, error) {
	if pid <= 0 {
		return procIdentity{}, fmt.Errorf("no pid")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return procIdentity{}, err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return procIdentity{}, err
	}
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return procIdentity{}, err
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return procIdentity{}, err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return procIdentity{}, err
	}
	return procIdentity{
		Exe:   windows.UTF16ToString(buf[:n]),
		Start: strconv.FormatInt(created.Nanoseconds(), 10),
		Owner: tu.User.Sid.String(),
	}, nil
}
