// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// kill_next_test.go: a revoke's answer may carry a sentence in the column `next`. The two revoke
// commands print it once and otherwise say what they always said.

const nextSentence = "Do this next, then that."

func TestKillRevokePrintsWhatIsLeftToDo(t *testing.T) {
	const status = "whisper: agent-a1 - revoked\n"
	for _, c := range []struct{ name, columns, row, want string }{
		{"a sentence", `,"browse_sessions","next"`, `,"pending","` + nextSentence + `"`, status + "whisper: " + nextSentence + "\n"},
		{"found by its name, not its place", `,"next","other"`, `,"` + nextSentence + `","x"`, status + "whisper: " + nextSentence + "\n"},
		{"no such column", `,"browse_sessions"`, `,"pending"`, status},
		{"null", `,"next"`, `,null`, status},
		{"empty", `,"next"`, `," "`, status},
		{"no text", `,"next"`, `,{"a":1}`, status},
		{"control characters", `,"next"`, `,"a\u001b[2Jb"`, status + "whisper: a [2Jb\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var sent []string
			srv := revokeServer(t, `{"ok":true,"status":200,"result":{"columns":["agent","status"`+c.columns+`],"rows":[["agent-a1","revoked"`+c.row+`]]}}`, &sent)
			defer srv.Close()
			deepencli_keyedGlobals(t, srv.URL)
			_, stderr := captureStd(t, func() {
				if err := deepencli_exec(t, newKillCmd(), "--yes", "--revoke", "agent-a1"); err != nil {
					t.Error(err)
				}
			})
			if stderr != c.want {
				t.Errorf("said %q, want %q", stderr, c.want)
			}
		})
	}
}

// nextReply is an answer for a key's agents, with next as the last column.
func nextReply(rows string) string {
	return strings.Replace(enrolledByReply(rows), `"unknown"]`, `"unknown","next"]`, 1)
}

func TestKillEnrolledByPrintsWhatIsLeftToDoOnce(t *testing.T) {
	const said = `"` + nextSentence + `"]`
	for _, c := range []struct {
		name, reply string
		times, code int
	}{
		{"every row says it", nextReply(`[true,0,"agent-a1","revoked","one",null,"kid_1",2,0,` + said + `,[true,0,"agent-a2","revoked","two",null,"kid_1",2,0,` + said), 1, 0},
		{"one gone, one failed", nextReply(`[false,1,"agent-a1","revoked","one",null,"kid_1",2,0,` + said + `,[false,1,"agent-a2","failed","two","BUSY: retry shortly","kid_1",2,0,null]`), 1, 1},
		{"null on every row", nextReply(`[true,0,"agent-a1","revoked","one",null,"kid_1",2,0,null],[true,0,"agent-a2","revoked","two",null,"kid_1",2,0,null]`), 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, stdout, stderr, err := killByKey(t, c.reply, "kid_1", "--count", "2", "--yes")
			if n := strings.Count(stderr, "whisper: "+nextSentence+"\n"); n != c.times || strings.Contains(stdout, nextSentence) {
				t.Errorf("said %d times, want %d under the table and not in it:\n%s\n%s", n, c.times, stdout, stderr)
			}
			if code, _ := exitCodeOf(err); code != c.code || (err == nil) != (c.code == 0) {
				t.Errorf("the sentence changes no exit code: %v, want %d", err, c.code)
			}
		})
	}
}

func TestWhatIsLeftToDoReachesJSONAndTheMCPTool(t *testing.T) {
	const reply = `{"ok":true,"status":200,"result":{"columns":["agent","status","next"],"rows":[["agent-a1","revoked","` + nextSentence + `"]]}}`
	var sent []string
	srv := revokeServer(t, reply, &sent)
	defer srv.Close()
	deepencli_keyedGlobals(t, srv.URL)
	g.jsonOut = true
	stdout, stderr := captureStd(t, func() {
		if err := deepencli_exec(t, newKillCmd(), "--yes", "--revoke", "agent-a1"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(stdout, nextSentence) || strings.Contains(stderr, nextSentence) {
		t.Errorf("--json carries it in the answer and nowhere else:\n%s\n%s", stdout, stderr)
	}

	tool := problemServer(t, 200, reply)
	defer tool.Close()
	pinKeyState(t, "whisper_live_test", tool.URL)
	text, isError := toolText(t, drive(t, callLine(1, "whisper_revoke", `{"agent":"agent-a1"}`))[0])
	var got struct {
		Records []map[string]any `json:"records"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil || isError || len(got.Records) != 1 || got.Records[0]["next"] != nextSentence {
		t.Errorf("whisper_revoke gave %q (%v)", text, err)
	}
}

func TestWithdrawSaysWhatIsLeftToDo(t *testing.T) {
	const status = "whisper: " + wdAddr + " withdrawn\nwhisper: to take it back: whisper identity restore " + wdAddr + "\n"
	for _, c := range []struct{ name, columns, row, next string }{
		{"a sentence", `,"next"`, `,"` + nextSentence + `"`, nextSentence},
		{"no such column", ``, ``, ""},
		{"null", `,"next"`, `,null`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &wdPlane{identities: wdOwnIdentity, revoke: func(string) (int, string) {
				return 200, `{"ok":true,"status":200,"result":{"columns":["agent","status"` + c.columns + `],"rows":[["a00aa","revoked"` + c.row + `]]}}`
			}}
			_, stdout, err := runWithdrawJSON(t, p, "--yes", wdAddr)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatal(err)
			}
			if next, there := doc["next"]; there != (c.next != "") || there && next != c.next {
				t.Errorf("--json carries next %v (there: %v), want %q", next, there, c.next)
			}

			srv := p.server(t)
			defer srv.Close()
			deepencli_keyedGlobals(t, srv.URL)
			g.jsonOut = false
			text, _ := captureStd(t, func() { err = deepencli_exec(t, newIdentityWithdrawCmd(), "--yes", wdAddr) })
			want := status
			if c.next != "" {
				want += "whisper: " + c.next + "\n"
			}
			if err != nil || text != want {
				t.Errorf("said %q (%v), want %q", text, err, want)
			}
		})
	}
}
