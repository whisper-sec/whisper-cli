// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import "testing"

func TestNextStepReadsOnlyText(t *testing.T) {
	for _, c := range []struct {
		name string
		row  map[string]any
		want string
	}{
		{"a sentence", map[string]any{"next": " Do this next. "}, "Do this next."},
		{"control characters", map[string]any{"next": "a\x1b[2Jb\u202ec"}, "a [2Jb c"},
		{"no column", map[string]any{"agent": "a1"}, ""},
		{"no row", nil, ""},
		{"null", map[string]any{"next": nil}, ""},
		{"blank", map[string]any{"next": " "}, ""},
		{"no text", map[string]any{"next": map[string]any{"a": 1}}, ""},
	} {
		if got := NextStep(c.row); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
