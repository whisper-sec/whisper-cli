// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package alerts

import "testing"

func TestPasteSubjectIsOnePlainWord(t *testing.T) {
	const addr = "2001:db8:9::de"
	for agent, want := range map[string]string{"agent-0a1b": "agent-0a1b", "": addr, "my agent": addr, "it's": addr, "a;b": addr, "-x": addr} {
		if got := pasteSubject(Row{Agent: agent, Address: addr}); got != want {
			t.Errorf("pasteSubject(%q) = %q, want %q", agent, got, want)
		}
	}
	if got := pasteSubject(Row{Agent: "my agent"}); got != "{agent}" {
		t.Errorf("with no plain handle it is the placeholder, got %q", got)
	}
}
