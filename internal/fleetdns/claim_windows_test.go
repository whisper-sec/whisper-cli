// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// everyAccountMayRead looks for the read right of the Users group in the file's own list.
func everyAccountMayRead(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if s := sd.String(); !strings.Contains(s, ";0x1200a9;;;BU)") && !strings.Contains(s, ";FR;;;BU)") {
		t.Errorf("%s: an ordinary account cannot read it: %s", path, s)
	}
}
