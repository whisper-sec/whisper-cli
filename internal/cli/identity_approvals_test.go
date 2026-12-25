// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// identity_approvals_test.go: two-person approval. An act the plane holds for a second key is
// reported as waiting, never as done, by every verb that asks for one; approve and cancel send the
// request id alone; the plane's refusals reach the person in its own words.

const (
	waID      = "wa_00112233445566778899"
	waColumns = `"columns":["status","request","action","agent","requested_by","requested_at","expires_at","decided_by","message"]`
	waRow     = `["pending_approval","` + waID + `","withdraw","` + wdAddr + `","k1","2026-12-24T01:00:00Z","2026-12-25T01:00:00Z",null,"waiting"]`
)

func heldAnswer(string) (int, string) {
	return 202, `{"ok":true,"status":202,"result":{` + waColumns + `,"rows":[` + waRow + `]}}`
}

// approvalPlane answers the listing with the one waiting request, and anything else with decide.
func approvalPlane(decide func(body string) (int, string)) *wdPlane {
	return &wdPlane{revoke: func(body string) (int, string) {
		if strings.Contains(body, "pending") {
			return 200, `{"ok":true,"status":200,"result":{` + waColumns + `,"rows":[` + waRow + `]}}`
		}
		return decide(body)
	}}
}

func runApprovals(t *testing.T, p *wdPlane, cmd *cobra.Command, jsonOut bool, args ...string) (string, error) {
	t.Helper()
	srv := p.server(t)
	defer srv.Close()
	deepencli_keyedGlobals(t, srv.URL)
	g.jsonOut = jsonOut
	var err error
	stdout, _ := captureStd(t, func() { err = deepencli_exec(t, cmd, args...) })
	return stdout, err
}

func TestAHeldWithdrawIsReportedAsWaitingAndNeverAsWithdrawn(t *testing.T) {
	p := &wdPlane{identities: wdOwnIdentity, revoke: heldAnswer}
	doc, _, err := runWithdrawJSON(t, p, "--yes", wdAddr)
	if doc.Status != "pending_approval" || doc.Request != waID || doc.ExpiresAt != "2026-12-25T01:00:00Z" {
		t.Fatalf("held withdraw document: %+v", doc)
	}
	if code, ok := exitCodeOf(err); !ok || code != killExitNothingMatched {
		t.Fatalf("an act that was not made must not exit 0: %v", err)
	}
	if !strings.Contains(doc.Message, "nothing has changed yet") || !strings.Contains(doc.Message, "approvals approve "+waID) {
		t.Fatalf("the message must say nothing changed and what to run: %q", doc.Message)
	}
}

func TestAHeldRestoreIsReportedAsWaiting(t *testing.T) {
	stdout, err := runApprovals(t, &wdPlane{revoke: heldAnswer}, newIdentityRestoreCmd(), true, "--yes", wdAddr)
	var doc identityWithdrawal
	if jerr := json.Unmarshal([]byte(stdout), &doc); jerr != nil {
		t.Fatalf("not the document: %v\n%s", jerr, stdout)
	}
	if doc.Status != "pending_approval" || doc.Request != waID || err == nil {
		t.Fatalf("held restore: %+v %v", doc, err)
	}
}

// Every other verb reads the reply through envelopeError, so a held act is an error there and none of
// them can print done; the listing of waiting requests and an ordinary answer are not.
func TestEnvelopeErrorTellsAHeldActFromAnAnswer(t *testing.T) {
	held := decodeEnvelope(t, `{"ok":true,"status":202,"result":{`+waColumns+`,"rows":[`+waRow+`]}}`)
	pe, ok := client.AsProblem(envelopeError(held))
	if !ok || pe.Title != client.CodePendingApproval || !strings.Contains(friendly(pe), waID) {
		t.Fatalf("a held act must be a problem naming its request: %v", envelopeError(held))
	}
	for name, raw := range map[string]string{
		"a revoke that was made":       `{"ok":true,"status":200,"result":{"columns":["agent","status"],"rows":[["a00aa","revoked"]]}}`,
		"a cancelled request":          `{"ok":true,"status":200,"result":{` + waColumns + `,"rows":[` + strings.Replace(waRow, "pending_approval", "cancelled", 1) + `]}}`,
		"a node waiting for its owner": `{"ok":true,"status":200,"result":{"columns":["agent","status"],"rows":[["a00aa","pending_approval"]]}}`,
	} {
		if err := envelopeError(decodeEnvelope(t, raw)); err != nil {
			t.Fatalf("%s is not a held act: %v", name, err)
		}
	}
}

func decodeEnvelope(t *testing.T, raw string) *client.Envelope {
	t.Helper()
	p := &wdPlane{revoke: func(string) (int, string) { return 200, raw }}
	srv := p.server(t)
	defer srv.Close()
	deepencli_keyedGlobals(t, srv.URL)
	c, err := resolveClient(true, false)
	if err != nil {
		t.Fatal(err)
	}
	cx, cancel := ctx()
	defer cancel()
	env, err := c.Agents(cx, "revoke", map[string]any{"agent": "a00aa"})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestApprovalsListsWhatIsWaiting(t *testing.T) {
	stdout, err := runApprovals(t, approvalPlane(nil), newIdentityApprovalsCmd(), true)
	var doc struct{ Approvals []client.ApprovalRequest }
	if err != nil || json.Unmarshal([]byte(stdout), &doc) != nil || len(doc.Approvals) != 1 {
		t.Fatalf("approvals --json: %v\n%s", err, stdout)
	}
	if r := doc.Approvals[0]; r.Request != waID || r.Kind != "withdraw" || r.Agent != wdAddr {
		t.Fatalf("the waiting request: %+v", r)
	}
	none := &wdPlane{revoke: func(string) (int, string) {
		return 200, `{"ok":true,"status":200,"result":{` + waColumns + `,"rows":[]}}`
	}}
	if stdout, err = runApprovals(t, none, newIdentityApprovalsCmd(), true); err != nil || !strings.Contains(stdout, "[]") {
		t.Fatalf("an empty listing is an empty array: %v %q", err, stdout)
	}
	down := &wdPlane{revoke: func(string) (int, string) {
		return 503, `{"ok":false,"status":503,"error":{"code":"UNAVAILABLE","message":"store down"}}`
	}}
	if stdout, err = runApprovals(t, down, newIdentityApprovalsCmd(), true); err == nil {
		t.Fatalf("a listing that failed must not read as nothing waiting: %q", stdout)
	}
}

func TestApproveAndCancelSendTheRequestAlone(t *testing.T) {
	for verb, want := range map[string]string{"approve": "approved", "cancel": "cancelled"} {
		p := approvalPlane(revokedOK)
		args := []string{verb, strings.ToUpper(waID[:3]) + waID[3:]}
		if verb == "approve" {
			args = append(args, "--yes")
		}
		stdout, err := runApprovals(t, p, newIdentityApprovalsCmd(), true, args...)
		var doc approvalResult
		if err != nil || json.Unmarshal([]byte(stdout), &doc) != nil {
			t.Fatalf("%s: %v\n%s", verb, err, stdout)
		}
		if doc.Status != want || doc.Request != waID || doc.Kind != "withdraw" || doc.Agent != wdAddr {
			t.Fatalf("%s document: %+v", verb, doc)
		}
		bodies := p.revokeBodies()
		last := bodies[len(bodies)-1]
		if len(bodies) != 2 || !strings.Contains(last, verb) || !strings.Contains(last, waID) || strings.Contains(last, wdAddr) {
			t.Fatalf("%s must send the request id and nothing else: %q", verb, bodies)
		}
	}
}

// approvalListing answers the listing with this status and these rows, and makes any other act.
func approvalListing(status int, rows string) *wdPlane {
	return &wdPlane{revoke: func(body string) (int, string) {
		if !strings.Contains(body, "pending") {
			return revokedOK(body)
		}
		if status != 200 {
			return status, `{"ok":false,"status":503,"error":{"code":"UNAVAILABLE","message":"store down"}}`
		}
		return 200, `{"ok":true,"status":200,"result":{` + waColumns + `,"rows":[` + rows + `]}}`
	}}
}

// approvalRow is one row of the listing, its values written as the plane writes them.
func approvalRow(t *testing.T, id, kind, agent, by, at, until string) string {
	t.Helper()
	b, err := json.Marshal([]any{"pending_approval", id, kind, agent, by, at, until, nil, "waiting"})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// runApprovalsText runs the command as a person sees it. With terminal, stdin is a device that is at its
// end, so the question is asked and answered with nothing.
func runApprovalsText(t *testing.T, p *wdPlane, terminal bool, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	srv := p.server(t)
	defer srv.Close()
	deepencli_keyedGlobals(t, srv.URL)
	g.jsonOut = false
	if terminal {
		null, oerr := os.Open(os.DevNull)
		if oerr != nil {
			t.Fatal(oerr)
		}
		saved := os.Stdin
		os.Stdin = null
		defer func() { os.Stdin = saved; _ = null.Close() }()
		if !isInteractive() {
			t.Skip("this system's null device does not read as a terminal")
		}
	}
	stdout, stderr = captureStd(t, func() { err = deepencli_exec(t, newIdentityApprovalsCmd(), args...) })
	return stdout, stderr, err
}

// decided returns the acts sent to the plane, which is every revoke but the listing.
func decided(p *wdPlane) []string {
	var out []string
	for _, b := range p.revokeBodies() {
		if !strings.Contains(b, "pending") {
			out = append(out, b)
		}
	}
	return out
}

// mustPrintClean fails on any character a terminal would act on or that does not show.
func mustPrintClean(t *testing.T, what, s string) {
	t.Helper()
	for _, c := range s {
		if c != '\n' && !strconv.IsPrint(c) {
			t.Fatalf("%s prints %U as it came: %q", what, c, s)
		}
	}
}

// waControls holds what must never reach a terminal as it came: an escape sequence, a carriage return, a
// new line, a C1 control, a direction override, a zero-width space and a line separator.
const waControls = "a1\x1b[2K\r\nwhisper: ok\u009b1m\u202e\u200b\u2028"

func TestApprovalsShowEveryValueOnOneCleanLine(t *testing.T) {
	for field, row := range map[string]string{
		"address or agent": approvalRow(t, waID, "withdraw", waControls, "k1", "t1", "t2"),
		"label":            approvalRow(t, waID, "release", "my "+waControls, "k1", "t1", "t2"),
		"act":              approvalRow(t, waID, waControls, wdAddr, "k1", "t1", "t2"),
		"key":              approvalRow(t, waID, "withdraw", wdAddr, waControls, "t1", "t2"),
		"times":            approvalRow(t, waID, "withdraw", wdAddr, "k1", waControls, waControls),
	} {
		t.Run(field, func(t *testing.T) {
			list, _, err := runApprovalsText(t, approvalListing(200, row), false)
			if err != nil || strings.Count(list, "\n") != 2 || !strings.Contains(list, `\x1b[2K\r\n`) {
				t.Fatalf("the list must take two lines and spell the value out: %v %q", err, list)
			}
			mustPrintClean(t, "the list", list)
			done, stderr, err := runApprovalsText(t, approvalListing(200, row), false, "approve", waID, "--yes")
			if field == "act" { // an act this version does not know is refused with --yes
				if err == nil || strings.Contains(friendly(err), "\n") {
					t.Fatalf("the refusal must take one line: %v", err)
				}
				mustPrintClean(t, "the refusal", friendly(err))
			} else if err != nil || strings.Count(done, "\n") != 1 {
				t.Fatalf("the result must take one line: %v %q", err, done)
			}
			mustPrintClean(t, "the result", done+stderr)
			p := approvalListing(200, row)
			_, asked, err := runApprovalsText(t, p, true, "approve", waID)
			if err != nil || !strings.Contains(asked, `\x1b[2K\r\n`) || len(decided(p)) != 0 {
				t.Fatalf("the question must spell the value out: %v %q %q", err, asked, decided(p))
			}
			mustPrintClean(t, "the question", asked)
		})
	}
}

func TestAnActIsNamedWhole(t *testing.T) {
	long := strings.Repeat("a", 254)
	if a, b := approvalAct(client.ApprovalRequest{Kind: "withdraw", Agent: long + "1"}),
		approvalAct(client.ApprovalRequest{Kind: "withdraw", Agent: long + "2"}); a == b || !strings.Contains(a, long+"1") {
		t.Fatalf("two labels that differ at their end must read differently: %q", a)
	}
	if got := approvalAct(client.ApprovalRequest{Kind: "pause"}); got != `do "pause", an act this version does not know, and the list names no identity for it` {
		t.Fatalf("an unknown act without an identity: %q", got)
	}
	if got := approvalAct(client.ApprovalRequest{Kind: "pause", Agent: "a1"}); got != `do "pause" on "a1", an act this version does not know` {
		t.Fatalf("an unknown act on an identity: %q", got)
	}
}

// A request can name the agent by its address as well, in a column of its own; both are shown. A reply
// without the column (waColumns, an older service) or with none in it reads as before.
func TestARequestNamedBothWaysShowsBoth(t *testing.T) {
	withAddress := strings.TrimSuffix(waColumns, "]") + `,"address"]`
	row := strings.TrimSuffix(approvalRow(t, waID, "withdraw", "db-01", "k1", "t1", "t2"), "]")
	for name, tc := range map[string]struct{ columns, row, act, address string }{
		"with an address":    {withAddress, row + `,"` + wdAddr + `"]`, `withdraw "db-01" (address "` + wdAddr + `"): `, wdAddr},
		"with control codes": {withAddress, row + `,"a\u001b[2K"]`, `withdraw "db-01" (address "a\x1b[2K"): `, "a\x1b[2K"},
		"null":               {withAddress, row + `,null]`, `withdraw "db-01": `, ""},
		"empty":              {withAddress, row + `,""]`, `withdraw "db-01": `, ""},
		"no column":          {waColumns, row + `]`, `withdraw "db-01": `, ""},
	} {
		t.Run(name, func(t *testing.T) {
			plane := func() *wdPlane {
				return &wdPlane{revoke: func(body string) (int, string) {
					if strings.Contains(body, "pending") {
						return 200, `{"ok":true,"status":200,"result":{` + tc.columns + `,"rows":[` + tc.row + `]}}`
					}
					return revokedOK(body)
				}}
			}
			list, _, err := runApprovalsText(t, plane(), false)
			_, asked, qerr := runApprovalsText(t, plane(), true, "approve", waID)
			done, _, derr := runApprovalsText(t, plane(), false, "approve", waID, "--yes")
			if err != nil || qerr != nil || derr != nil {
				t.Fatal(err, qerr, derr)
			}
			for what, s := range map[string]string{"list": list, "question": asked, "result": done} {
				if !strings.Contains(s, tc.act) {
					t.Fatalf("the %s does not say %q: %q", what, tc.act, s)
				}
				mustPrintClean(t, what, s)
			}
			stdout, err := runApprovals(t, plane(), newIdentityApprovalsCmd(), true)
			var doc struct{ Approvals []client.ApprovalRequest }
			if err != nil || json.Unmarshal([]byte(stdout), &doc) != nil || len(doc.Approvals) != 1 ||
				doc.Approvals[0].Address != tc.address || strings.Contains(stdout, `"address"`) != (tc.address != "") {
				t.Fatalf("approvals --json: %v\n%s", err, stdout)
			}
		})
	}
}

func TestAHeldActWithControlCodesIsReportedClean(t *testing.T) {
	row := approvalRow(t, waID, "withdraw", waControls, waControls, "t1", waControls)
	env := decodeEnvelope(t, `{"ok":true,"status":202,"result":{`+waColumns+`,"rows":[`+row+`]}}`)
	line := friendly(envelopeError(env))
	if !strings.Contains(line, "nothing has changed yet") || !strings.Contains(line, "approvals approve "+waID) || strings.Contains(line, "\n") {
		t.Fatalf("held act: %q", line)
	}
	mustPrintClean(t, "the held act", line)
}

func TestTheQuestionSaysTheActAndWhoAsked(t *testing.T) {
	p := approvalPlane(revokedOK)
	_, asked, err := runApprovalsText(t, p, true, "approve", waID)
	if err != nil || len(decided(p)) != 0 {
		t.Fatalf("no answer approves nothing: %v %q", err, decided(p))
	}
	for _, want := range []string{waID, `withdraw "` + wdAddr + `"`, "key k1", "asked 2026-12-24T01:00:00Z", "expires 2026-12-25T01:00:00Z"} {
		if !strings.Contains(asked, want) {
			t.Fatalf("the question does not say %q: %q", want, asked)
		}
	}
	stdout, err := runApprovals(t, approvalPlane(revokedOK), newIdentityApprovalsCmd(), true, "approve", waID, "--yes")
	var doc approvalResult
	if err != nil || json.Unmarshal([]byte(stdout), &doc) != nil || doc.RequestedBy != "k1" || doc.RequestedAt != "2026-12-24T01:00:00Z" {
		t.Fatalf("the document says who asked: %v\n%s", err, stdout)
	}
}

// An approval is refused, with --yes and at the question alike, when what it would do cannot be read.
func TestApproveRefusesWhatItCannotRead(t *testing.T) {
	other := approvalRow(t, "wa_ffffffffffffffffffff", "withdraw", wdAddr, "k1", "t1", "t2")
	for name, tc := range map[string]struct {
		status     int
		rows, code string
	}{
		"the list does not answer":     {503, "", "UNAVAILABLE"},
		"the list is empty":            {200, "", approvalCodeNotListed},
		"another request is listed":    {200, other, approvalCodeNotListed},
		"a row of the list has no id":  {200, waRow + "," + approvalRow(t, "", "erase", "", "k1", "t1", "t2"), approvalCodeUnread},
		"the act is not named":         {200, approvalRow(t, waID, "", wdAddr, "k1", "t1", "t2"), approvalCodeUnread},
		"the identity is not named":    {200, approvalRow(t, waID, "release", "", "k1", "t1", "t2"), approvalCodeUnread},
		"two acts carry the request":   {200, waRow + "," + approvalRow(t, waID, "erase", "", "k2", "t1", "t2"), approvalCodeAmbiguous},
		"the same act is listed twice": {200, waRow + "," + waRow, approvalCodeAmbiguous},
	} {
		t.Run(name, func(t *testing.T) {
			for _, yes := range []bool{true, false} {
				args := []string{"approve", waID}
				if yes {
					args = append(args, "--yes")
				}
				p := approvalListing(tc.status, tc.rows)
				stdout, stderr, err := runApprovalsText(t, p, !yes, args...)
				if err == nil || len(decided(p)) != 0 {
					t.Fatalf("yes=%v: must refuse and send nothing: %v %q", yes, err, decided(p))
				}
				line := friendly(err)
				if !strings.Contains(line, "nothing was approved") || !strings.HasSuffix(line, "whisper identity approvals") {
					t.Fatalf("yes=%v: must say nothing was approved and how to see the list: %q", yes, line)
				}
				if strings.Contains(stdout+stderr, "approved:") || strings.Contains(stderr, "type the request") {
					t.Fatalf("yes=%v: must not ask or report done: %q %q", yes, stdout, stderr)
				}
			}
			stdout, err := runApprovals(t, approvalListing(tc.status, tc.rows), newIdentityApprovalsCmd(), true, "approve", waID, "--yes")
			var doc approvalResult
			if err == nil || json.Unmarshal([]byte(stdout), &doc) != nil || doc.Status != "failed" || doc.Code != tc.code {
				t.Fatalf("the document must carry %s: %v\n%s", tc.code, err, stdout)
			}
			p := approvalListing(tc.status, tc.rows)
			if _, _, err := runApprovalsText(t, p, false, "cancel", waID); err != nil || len(decided(p)) != 1 {
				t.Fatalf("a cancel changes nothing, so it still goes through: %v %q", err, decided(p))
			}
		})
	}
}

func TestAnActThisVersionDoesNotKnowTakesAPerson(t *testing.T) {
	row := approvalRow(t, waID, "pause", wdAddr, "k1", "t1", "t2")
	p := approvalListing(200, row)
	stdout, err := runApprovals(t, p, newIdentityApprovalsCmd(), true, "approve", waID, "--yes")
	var doc approvalResult
	if err == nil || len(decided(p)) != 0 || json.Unmarshal([]byte(stdout), &doc) != nil || doc.Code != approvalCodeUnknown {
		t.Fatalf("--yes must refuse and send nothing: %v %q\n%s", err, decided(p), stdout)
	}
	if line := friendly(err); !strings.Contains(line, "nothing was approved") || !strings.Contains(line, `"pause"`) {
		t.Fatalf("the refusal names the act: %q", line)
	}
	p = approvalListing(200, row)
	deepencli_pipeStdin(t, waID+"\n")
	if _, _, err = runApprovalsText(t, p, false, "approve", waID); err == nil || len(decided(p)) != 0 ||
		!strings.Contains(friendly(err), "nothing was approved") {
		t.Fatalf("without a terminal it is refused too: %v %q", err, decided(p))
	}
	_, asked, err := runApprovalsText(t, approvalListing(200, row), true, "approve", waID)
	if err != nil || !strings.Contains(asked, `do "pause" on "`+wdAddr+`", an act this version does not know`) ||
		!strings.Contains(asked, "type the request to approve it") {
		t.Fatalf("a person at the question may approve it, and reads that it is unknown: %v %q", err, asked)
	}
	p = approvalListing(200, row)
	if _, _, err = runApprovalsText(t, p, false, "cancel", waID); err != nil || len(decided(p)) != 1 {
		t.Fatalf("a cancel goes through: %v %q", err, decided(p))
	}
}

// A reply with two rows is still a held act: one waiting row is enough.
func TestAnyWaitingRowIsAHeldAct(t *testing.T) {
	second := approvalRow(t, "wa_ffffffffffffffffffff", "withdraw", "a2", "k1", "t1", "t2")
	made := strings.Replace(second, "pending_approval", "cancelled", 1)
	for name, rows := range map[string]string{"two waiting": waRow + "," + second, "one waiting, listed last": made + "," + waRow} {
		line := friendly(envelopeError(decodeEnvelope(t, `{"ok":true,"status":202,"result":{`+waColumns+`,"rows":[`+rows+`]}}`)))
		if !strings.Contains(line, "nothing has changed yet") || !strings.Contains(line, "approvals approve "+waID) ||
			!strings.Contains(line, "names 1 more") {
			t.Fatalf("%s: %q", name, line)
		}
	}
	if err := envelopeError(decodeEnvelope(t, `{"ok":true,"status":200,"result":{`+waColumns+`,"rows":[`+made+`,`+made+`]}}`)); err != nil {
		t.Fatalf("nothing waits in this reply: %v", err)
	}
}

func TestARequestIDOfAnotherFormIsRefusedAndNeverPrinted(t *testing.T) {
	for _, id := range []string{"wa_1", waID + "0", waID + ";id", "wa_0011223344556677889g", "$(id)", waID + "\x1b[2K", "a1"} {
		for _, verb := range []string{"approve", "cancel"} {
			p := approvalPlane(revokedOK)
			stdout, stderr, err := runApprovalsText(t, p, false, verb, id)
			if err == nil || len(p.revokeBodies()) != 0 {
				t.Fatalf("%s %q must be refused before anything is sent: %v %q", verb, id, err, p.revokeBodies())
			}
			var usage *usageError
			if !errors.As(err, &usage) || strings.Contains(stdout+stderr+err.Error(), id) || !strings.Contains(err.Error(), "20 hex digits") {
				t.Fatalf("%s %q must say the form and not repeat the id: %v", verb, id, err)
			}
		}
	}
}

func TestAnOddIDFromThePlaneIsNeverPutInACommand(t *testing.T) {
	const odd = "wa_1; rm x"
	row := approvalRow(t, odd, "withdraw", wdAddr, "k1", "t1", "t2")
	env := decodeEnvelope(t, `{"ok":true,"status":202,"result":{`+waColumns+`,"rows":[`+row+`]}}`)
	line := friendly(envelopeError(env))
	if !strings.Contains(line, "nothing has changed yet") || strings.Contains(line, "rm x") || strings.Contains(line, "approvals approve") {
		t.Fatalf("a held act with an odd id is still held, and spells out no command: %q", line)
	}
	list, _, err := runApprovalsText(t, approvalListing(200, row), false)
	if err != nil || !strings.HasPrefix(list, `"`+odd+`" (not a request id this version reads)`) {
		t.Fatalf("the list shows it quoted, with a note: %v %q", err, list)
	}
}

func TestApproveIsRefusedWithoutConfirmation(t *testing.T) {
	p := approvalPlane(revokedOK)
	deepencli_pipeStdin(t, "")
	_, err := runApprovals(t, p, newIdentityApprovalsCmd(), true, "approve", waID)
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("a non-interactive approve without --yes must be refused: %v", err)
	}
	for _, b := range p.revokeBodies() {
		if strings.Contains(b, "approve") {
			t.Fatalf("the refusal must approve nothing: %s", b)
		}
	}
}

func TestApprovingYourOwnRequestSaysWhyAndNeverSendsYouToLogin(t *testing.T) {
	p := approvalPlane(func(string) (int, string) {
		return 403, `{"ok":false,"status":403,"error":{"code":"APPROVAL_SELF","message":"request ` + waID +
			` was made with this same key, and two-person approval needs a second key of the account to approve it"}}`
	})
	stdout, err := runApprovals(t, p, newIdentityApprovalsCmd(), true, "approve", waID, "--yes")
	var doc approvalResult
	if json.Unmarshal([]byte(stdout), &doc) != nil || err == nil {
		t.Fatalf("self approval: %v\n%s", err, stdout)
	}
	if doc.Status != "failed" || doc.Code != "APPROVAL_SELF" {
		t.Fatalf("self approval document: %+v", doc)
	}
	if line := friendly(err); !strings.Contains(line, "second key") || strings.Contains(line, "login") || strings.Contains(line, "admin:dns") {
		t.Fatalf("the plane's own sentence must reach the person: %q", line)
	}
}
