// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package privilege

import "testing"

// A non-root sensor whose unit grants ambient capabilities, as /proc/self/status prints it.
const statusWithAmbientCaps = `Name:	whisper
Umask:	0022
State:	S (sleeping)
Uid:	998	998	998	998
Gid:	998	998	998	998
CapInh:	00000000000000000000000000000000
CapPrm:	000001c0010036c4
CapEff:	000001c0010032c4
CapBnd:	000001c0010036c4
CapAmb:	000001c0010032c4
NoNewPrivs:	0
`

const statusPlainUser = `Name:	whisper
Uid:	1000	1000	1000	1000
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
`

func TestParseCapEff(t *testing.T) {
	caps, ok := parseCapEff([]byte(statusWithAmbientCaps))
	if !ok || caps != 0x000001c0010032c4 {
		t.Fatalf("got %#x %v", caps, ok)
	}
	if caps&(1<<CapDACReadSearch) == 0 || caps&fileDACMask == 0 {
		t.Fatal("CAP_DAC_READ_SEARCH must be seen in that set")
	}
	caps, ok = parseCapEff([]byte(statusPlainUser))
	if !ok || caps != 0 || caps&fileDACMask != 0 {
		t.Fatalf("plain user: got %#x %v", caps, ok)
	}
	for _, bad := range []string{"", "Name:\tx\n", "CapEff:\tzz\n", "CapEffx:\t1\n"} {
		if _, ok := parseCapEff([]byte(bad)); ok {
			t.Fatalf("%q must not parse", bad)
		}
	}
	// Only the DAC trio counts for file reach: CAP_NET_ADMIN alone does not.
	if (uint64(1)<<12)&fileDACMask != 0 {
		t.Fatal("CAP_NET_ADMIN is not a file DAC capability")
	}
}
