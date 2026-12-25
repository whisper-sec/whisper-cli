// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"strings"
	"testing"
)

func TestShownKeepsAPlainWordAndQuotesTheRest(t *testing.T) {
	for in, want := range map[string]string{
		"2026-12-25T01:00:00Z":          "2026-12-25T01:00:00Z",
		"k1":                            "k1",
		"":                              `""`,
		"two words":                     `"two words"`,
		"a\x1b[2K\r\n":                  `"a\x1b[2K\r\n"`,
		"a\u202eb\u200b\u009b":          `"a\u202eb\u200b\u009b"`,
		`a\x1b`:                         `"a\\x1b"`,
		`a"b`:                           `"a\"b"`,
		strings.Repeat("a ", 127) + "b": `"` + strings.Repeat("a ", 127) + `b"`,
	} {
		if got := Shown(in); got != want {
			t.Errorf("Shown(%q) = %s, want %s", in, got, want)
		}
	}
	if got := Quoted("k1"); got != `"k1"` {
		t.Errorf("Quoted always quotes: %s", got)
	}
}

func TestIsApprovalRequestID(t *testing.T) {
	const id = "wa_00112233445566778899"
	if !IsApprovalRequestID(id) {
		t.Fatal("a request id was not read as one")
	}
	for _, s := range []string{"", "wa_", id + "0", id[:22], id + "\n", " " + id, "WA_00112233445566778899", "wa_0011223344556677889g"} {
		if IsApprovalRequestID(s) {
			t.Errorf("%q is not a request id", s)
		}
	}
}
