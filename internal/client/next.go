// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"strings"
	"unicode"
)

// NextStep is what the control plane says is still to do after an act, in its own words: the text in
// the column "next" of one row, ready to print. It is empty when the row has no such text.
func NextStep(row map[string]any) string {
	next, _ := row["next"].(string)
	return strings.TrimSpace(TerminalSafe(next))
}

// TerminalSafe replaces every control and format character of s but newline and tab with a space, so
// text from a reply cannot steer the terminal it is printed on.
func TerminalSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}
