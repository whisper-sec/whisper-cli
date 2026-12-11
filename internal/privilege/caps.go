// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package privilege

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// The capabilities that let a process read, write or re-own files its user could not: the ones
// that make following a user's symlink as dangerous as it is for root.
const (
	CapDACOverride   = 1
	CapDACReadSearch = 2
	CapFowner        = 3
)

// fileDACMask is the three capabilities above as a set.
const fileDACMask = uint64(1)<<CapDACOverride | uint64(1)<<CapDACReadSearch | uint64(1)<<CapFowner

// parseCapEff reads the CapEff line of a /proc/<pid>/status file: the effective capability set,
// as the kernel prints it, in hex. ok is false when the line is missing or does not parse.
func parseCapEff(status []byte) (caps uint64, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(status))
	for sc.Scan() {
		key, val, found := strings.Cut(sc.Text(), ":")
		if !found || key != "CapEff" {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(val), 16, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	return 0, false
}
