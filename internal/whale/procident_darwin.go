// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package whale

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

// processIdentity asks the kernel: kern.proc.pid for the start time and the real owner, and
// kern.procargs2 for the path the process was executed from (it follows the argument count, up
// to the first NUL).
func processIdentity(pid int) (procIdentity, error) {
	if pid <= 0 {
		return procIdentity{}, fmt.Errorf("no pid")
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return procIdentity{}, err
	}
	if int(kp.Proc.P_pid) != pid {
		return procIdentity{}, fmt.Errorf("no process %d", pid)
	}
	args, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return procIdentity{}, err
	}
	if len(args) < 5 {
		return procIdentity{}, fmt.Errorf("short kern.procargs2 for %d", pid)
	}
	_ = binary.LittleEndian.Uint32(args[:4]) // argc
	exe := args[4:]
	if n := bytes.IndexByte(exe, 0); n >= 0 {
		exe = exe[:n]
	}
	tv := kp.Proc.P_starttime
	return procIdentity{
		Exe:   string(exe),
		Start: strconv.FormatInt(int64(tv.Sec), 10) + "." + strconv.FormatInt(int64(tv.Usec), 10),
		Owner: strconv.FormatUint(uint64(kp.Eproc.Pcred.P_ruid), 10),
	}, nil
}
