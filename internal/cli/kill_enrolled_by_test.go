// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"strings"
	"testing"
)

// kill_enrolled_by_test.go: `whisper kill --revoke --enrolled-by` lists the agents one key
// registered, revokes them only by the number it listed, and exits 0 only when none is left.

func enrolledByReply(rows string) string {
	return `{"ok":true,"status":200,"result":{"columns":["complete","left","agent","status","label","detail","enrolled_by","count","unknown"],"rows":[` + rows + `]}}`
}

// killByKey runs the command against a plane that gives reply, and returns what was sent and said.
func killByKey(t *testing.T, reply string, args ...string) (sent []string, stdout, stderr string, err error) {
	t.Helper()
	srv := revokeServer(t, reply, &sent)
	defer srv.Close()
	deepencli_keyedGlobals(t, srv.URL)
	stdout, stderr = captureStd(t, func() {
		err = deepencli_exec(t, newKillCmd(), append([]string{"--revoke", "--enrolled-by"}, args...)...)
	})
	return sent, stdout, stderr, err
}

func TestKillEnrolledByListsAndRevokesNothing(t *testing.T) {
	sent, stdout, stderr, err := killByKey(t, enrolledByReply(
		`[false,2,"agent-a1","would_revoke","one",null,"kid_1",2,3],[false,2,"agent-a2","would_revoke","two",null,"kid_1",2,3]`), " kid_1 ")
	if err != nil {
		t.Fatalf("a list is no failure: %v", err)
	}
	if len(sent) != 1 || !strings.Contains(sent[0], "enrolled_by:'kid_1'") || strings.Contains(sent[0], "count:") {
		t.Fatalf("without --count no count is sent: %v", sent)
	}
	if !strings.Contains(stdout, "agent-a1") || !strings.Contains(stdout, "agent-a2") {
		t.Errorf("both agents are listed:\n%s", stdout)
	}
	for _, want := range []string{"nothing was revoked", "--enrolled-by kid_1 --count 2", "3 more agent(s)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("want %q in:\n%s", want, stderr)
		}
	}
}

func TestKillEnrolledByExitsZeroOnlyWhenComplete(t *testing.T) {
	const gone = `"agent-a1","revoked","one",null,"kid_1",2,0]`
	for _, tc := range []struct {
		name, reply string
		code        int
		says        string
	}{
		{"all revoked", enrolledByReply(`[true,0,` + gone + `,[true,0,"agent-a2","revoked","two",null,"kid_1",2,0]`), 0, "complete: all 2"},
		{"one failed", enrolledByReply(`[false,1,` + gone + `,[false,1,"agent-a2","failed","two","STORE_UNAVAILABLE: retry","kid_1",2,0]`), 1, "NOT complete: 1 of 2"},
		{"one waits for a second key", enrolledByReply(`[false,1,` + gone + `,[false,1,"agent-a2","pending_approval","two","waits","kid_1",2,0]`), 1, "NOT complete: 1 of 2"},
		{"an answer that does not say", `{"ok":true,"status":200,"result":{"columns":["agent","status"],"rows":[["agent-a1","revoked"]]}}`, 1, "NOT complete"},
		{"an empty answer", enrolledByReply(""), 1, "NOT complete"},
	} {
		for _, format := range []string{"table", "json"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				var sent []string
				srv := revokeServer(t, tc.reply, &sent)
				defer srv.Close()
				deepencli_keyedGlobals(t, srv.URL)
				g.jsonOut = format == "json"
				var err error
				stdout, stderr := captureStd(t, func() {
					err = deepencli_exec(t, newKillCmd(), "--revoke", "--enrolled-by", "kid_1", "--count", "2", "--yes")
				})
				if len(sent) != 1 || !strings.Contains(sent[0], "count:2") {
					t.Fatalf("the number is sent back: %v", sent)
				}
				if format == "json" && !strings.Contains(stdout, `"columns"`) {
					t.Errorf("--json prints the answer:\n%s", stdout)
				}
				if tc.code == 0 {
					if err != nil {
						t.Fatalf("complete exits 0: %v", err)
					}
					if format == "table" && !strings.Contains(stderr, tc.says) {
						t.Errorf("want %q in:\n%s", tc.says, stderr)
					}
					return
				}
				if code, ok := exitCodeOf(err); !ok || code != tc.code || !strings.Contains(err.Error(), tc.says) {
					t.Fatalf("want exit %d and %q, got %v", tc.code, tc.says, err)
				}
			})
		}
	}
}

func TestKillEnrolledByRefusalsReachTheCaller(t *testing.T) {
	_, _, _, err := killByKey(t, `{"ok":false,"status":409,"result":null,"error":{"code":"ENROLLED_COUNT_CHANGED","message":"that key has 3 agents now, not 2","retryable":false,"count":3}}`,
		"kid_1", "--count", "2", "--yes")
	if err == nil || !strings.Contains(err.Error(), "3 agents now") {
		t.Fatalf("a list that changed is refused with the new number: %v", err)
	}
	_, _, _, err = killByKey(t, `{"ok":false,"status":503,"result":null,"error":{"code":"STORE_UNAVAILABLE","message":"none of that key's 3 agents could be revoked completely","retryable":true,"complete":false,"left":3}}`,
		"kid_1", "--count", "3", "--yes")
	if code, ok := exitCodeOf(err); err == nil || ok && code != 1 {
		t.Fatalf("agents that still stand are never read as already gone: %v", err)
	}
	_, _, _, err = killByKey(t, `{"ok":false,"status":404,"result":null,"error":{"code":"NOT_FOUND","message":"no agent of this account is recorded under that key id","retryable":false}}`, "kid_1")
	if code, ok := exitCodeOf(err); !ok || code != killExitNothingMatched {
		t.Fatalf("a key with no agents exits %d: %v", killExitNothingMatched, err)
	}
}

func TestKillEnrolledBySendsNothingOnABadCall(t *testing.T) {
	for _, args := range [][]string{
		{""},
		{"whisper_live_NOTAREALKEY"},
		{"whisper-NOTAREALKEY"},
		{"wmcp_NOTAREALKEY"},
		{"kid_1", "--count", "0", "--yes"},
		{"kid_1", "--count", "-2", "--yes"},
		{"kid_1", "agent-a1"},
	} {
		sent, stdout, stderr, err := killByKey(t, enrolledByReply(""), args...)
		if err == nil || len(sent) != 0 {
			t.Errorf("%q: want a refusal and nothing sent, got %v and %v", args, err, sent)
		}
		if err != nil && strings.Contains(stdout+stderr+err.Error(), "NOTAREALKEY") {
			t.Errorf("a key is never repeated: %v", err)
		}
	}
	for _, args := range [][]string{{"--enrolled-by", "kid_1"}, {"--revoke", "--count", "2", "agent-a1"}} {
		if err := deepencli_exec(t, newKillCmd(), args...); err == nil {
			t.Errorf("%q: want a usage error", args)
		}
	}
}
