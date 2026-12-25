// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// identity_withdraw_test.go: the kill switch. Withdraw and restore are op:revoke
// and op:revoke reverse on the reversible own-identity path; --plan says what stops and what stays
// and changes nothing; an agent made by register is refused unless --permanent; the plane's
// verdicts (nothing matched, already live, nothing to reverse) are verdicts, never faults.

const wdAddr = "2a04:2a01:9::aa"

// wdPlane is a fake control plane that records every op body it was sent and answers by op.
type wdPlane struct {
	mu         sync.Mutex
	bodies     []string
	identities string // the kind:identities rows
	agents     string // the kind:agents rows
	// listFails names the listing kinds that answer 503 (identities, agents).
	listFails map[string]bool
	revoke    func(body string) (int, string)
}

// listKind is the kind an op:list body asks for.
func listKind(body string) string {
	for _, k := range []string{"identities", "agents"} {
		if strings.Contains(body, "'"+k+"'") || strings.Contains(body, `"`+k+`"`) {
			return k
		}
	}
	return ""
}

func (p *wdPlane) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		p.mu.Lock()
		p.bodies = append(p.bodies, body)
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch sniffOp(body) {
		case "revoke":
			st, out := p.revoke(body)
			w.WriteHeader(st)
			_, _ = w.Write([]byte(out))
		default:
			kind := listKind(body)
			if p.listFails[kind] {
				w.WriteHeader(503)
				_, _ = w.Write([]byte(`{"ok":false,"status":503,"error":{"code":"UNAVAILABLE","message":"store down"}}`))
				return
			}
			rows := p.identities
			if kind == "agents" {
				rows = p.agents
			}
			_, _ = w.Write([]byte(`{"ok":true,"status":200,"result":{"columns":["kind","item"],"rows":[` + rows + `]}}`))
		}
	}))
}

func (p *wdPlane) revokeBodies() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, b := range p.bodies {
		if sniffOp(b) == "revoke" {
			out = append(out, b)
		}
	}
	return out
}

const wdOwnIdentity = `["identities",{"address":"` + wdAddr + `","fqdn":"a1.example.","state":"active"}]`

func revokedOK(string) (int, string) {
	return 200, `{"ok":true,"status":200,"result":{"columns":["agent","status","browse_sessions"],"rows":[["a00aa","revoked","none"]]}}`
}

func runWithdrawJSON(t *testing.T, p *wdPlane, args ...string) (identityWithdrawal, string, error) {
	t.Helper()
	srv := p.server(t)
	defer srv.Close()
	deepencli_keyedGlobals(t, srv.URL)
	g.jsonOut = true
	var err error
	stdout, _ := captureStd(t, func() { err = deepencli_exec(t, newIdentityWithdrawCmd(), args...) })
	var doc identityWithdrawal
	if strings.TrimSpace(stdout) != "" {
		if jerr := json.Unmarshal([]byte(stdout), &doc); jerr != nil {
			t.Fatalf("withdraw --json printed something that is not the document: %v\n%s", jerr, stdout)
		}
	}
	return doc, stdout, err
}

func TestWithdrawPlanChangesNothingAndSaysWhatStops(t *testing.T) {
	p := &wdPlane{identities: wdOwnIdentity, revoke: revokedOK}
	doc, _, err := runWithdrawJSON(t, p, "--plan", wdAddr)
	if err != nil {
		t.Fatalf("withdraw --plan: %v", err)
	}
	if got := p.revokeBodies(); len(got) != 0 {
		t.Fatalf("--plan must never send op:revoke, sent %d", len(got))
	}
	if doc.Status != "planned" || doc.Address != wdAddr || doc.Action != "withdraw" {
		t.Fatalf("plan document: %+v", doc)
	}
	if doc.Reversible == nil || !*doc.Reversible {
		t.Fatalf("an address among the account's own identities is reversible: %+v", doc.Reversible)
	}
	if len(doc.Stops) == 0 || len(doc.Stays) == 0 {
		t.Fatalf("the plan must say what stops and what stays: %+v", doc)
	}
	if !strings.Contains(strings.Join(doc.Stops, " "), "RDAP answers 404") {
		t.Fatalf("stops must name the RDAP 404 a checker sees: %q", doc.Stops)
	}
	if !strings.Contains(strings.Join(doc.Stays, " "), "Restore brings back") {
		t.Fatalf("a reversible withdraw must say Restore brings it back: %q", doc.Stays)
	}
}

func TestWithdrawSendsRevokeByAddressAndReportsWithdrawn(t *testing.T) {
	p := &wdPlane{identities: wdOwnIdentity, revoke: revokedOK}
	doc, _, err := runWithdrawJSON(t, p, "--yes", wdAddr)
	if err != nil {
		t.Fatalf("withdraw --yes: %v", err)
	}
	bodies := p.revokeBodies()
	if len(bodies) != 1 {
		t.Fatalf("one op:revoke expected, got %d", len(bodies))
	}
	if !strings.Contains(bodies[0], wdAddr) || strings.Contains(bodies[0], "reverse") {
		t.Fatalf("withdraw must revoke by the address and never ask for a reversal: %s", bodies[0])
	}
	if doc.Status != "withdrawn" || doc.Reversible == nil || !*doc.Reversible {
		t.Fatalf("withdraw document: %+v", doc)
	}
}

func TestWithdrawRefusesWithoutConfirmationWhenNotInteractive(t *testing.T) {
	p := &wdPlane{identities: wdOwnIdentity, revoke: revokedOK}
	deepencli_pipeStdin(t, "")
	_, _, err := runWithdrawJSON(t, p, wdAddr)
	if err == nil || !strings.Contains(err.Error(), "pass --yes") {
		t.Fatalf("a non-interactive withdraw without --yes must be refused: %v", err)
	}
	if got := p.revokeBodies(); len(got) != 0 {
		t.Fatalf("a refused withdraw must send nothing, sent %d", len(got))
	}
}

func TestWithdrawOfARegisteredAgentNeedsPermanent(t *testing.T) {
	p := &wdPlane{identities: ``, revoke: revokedOK} // not among the account's own identities
	doc, _, err := runWithdrawJSON(t, p, "--plan", wdAddr)
	if err != nil || doc.Reversible == nil || *doc.Reversible {
		t.Fatalf("a register-minted agent plans as not reversible: %+v %v", doc.Reversible, err)
	}
	if !strings.Contains(strings.Join(doc.Stays, " "), "permanent") {
		t.Fatalf("the plan must say the withdraw is permanent: %q", doc.Stays)
	}
	_, _, err = runWithdrawJSON(t, p, "--yes", wdAddr)
	if err == nil || !strings.Contains(err.Error(), "--permanent") {
		t.Fatalf("a permanent withdraw without --permanent must be refused: %v", err)
	}
	if got := p.revokeBodies(); len(got) != 0 {
		t.Fatalf("the refusal must send nothing, sent %d", len(got))
	}
	if _, _, err = runWithdrawJSON(t, p, "--yes", "--permanent", wdAddr); err != nil {
		t.Fatalf("--permanent --yes must go through: %v", err)
	}
	if got := p.revokeBodies(); len(got) != 1 {
		t.Fatalf("--permanent sends exactly one op:revoke, sent %d", len(got))
	}
}

func TestWithdrawWhenTheListingFailsNeedsPermanent(t *testing.T) {
	// A destructive act never runs on a guess: when the listing does not answer, reversibility is
	// unknown, a run that cannot be asked is refused with nothing sent, and --permanent (which
	// accepts the worst case) goes through, still saying it is unknown.
	p := &wdPlane{listFails: map[string]bool{"identities": true, "agents": true}, revoke: revokedOK}
	doc, stdout, err := runWithdrawJSON(t, p, "--yes", wdAddr)
	if err == nil || !strings.Contains(err.Error(), "--permanent") || !strings.Contains(err.Error(), "Nothing was withdrawn") {
		t.Fatalf("an unknown reversibility without --permanent must be refused, naming --permanent: %v", err)
	}
	if got := p.revokeBodies(); len(got) != 0 {
		t.Fatalf("the refusal must send nothing, sent %d", len(got))
	}
	if doc.Status != "failed" || doc.Code != withdrawCodeReversibilityUnknown || doc.Reversible != nil {
		t.Fatalf("the refusal is a failed document with its code and a null reversible: %+v", doc)
	}
	if !strings.Contains(doc.Message, "could not read") {
		t.Fatalf("the refusal must say reversibility could not be read: %q", doc.Message)
	}
	if !strings.Contains(stdout, `"reversible": null`) {
		t.Fatalf("reversible must be printed as null, not omitted:\n%s", stdout)
	}

	doc, stdout, err = runWithdrawJSON(t, p, "--yes", "--permanent", wdAddr)
	if err != nil {
		t.Fatalf("--permanent --yes with a failed listing must go through: %v", err)
	}
	if got := p.revokeBodies(); len(got) != 1 {
		t.Fatalf("--permanent sends exactly one op:revoke, sent %d", len(got))
	}
	if doc.Reversible != nil || doc.Status != "withdrawn" {
		t.Fatalf("unknown reversibility must print null and withdraw under --permanent: %+v", doc)
	}
	if !strings.Contains(stdout, `"reversible": null`) {
		t.Fatalf("reversible must be printed as null, not omitted:\n%s", stdout)
	}
}

func TestWithdrawWhenOnlyTheAgentsListingFailsIsUnknown(t *testing.T) {
	p := &wdPlane{identities: wdOwnIdentity, listFails: map[string]bool{"agents": true}, revoke: revokedOK}
	doc, _, err := runWithdrawJSON(t, p, "--plan", wdAddr)
	if err != nil || doc.Reversible != nil {
		t.Fatalf("an unanswered kind:agents leaves reversibility unknown: %+v %v", doc.Reversible, err)
	}
	if _, _, err = runWithdrawJSON(t, p, "--yes", wdAddr); err == nil {
		t.Fatalf("and the withdraw is refused without --permanent")
	}
	if got := p.revokeBodies(); len(got) != 0 {
		t.Fatalf("the refusal must send nothing, sent %d", len(got))
	}
}

// An older register agent has its /128 filed among the registrant's own identities, so
// kind:identities names it; the plane still revokes it on the permanent branch, because
// the service maps the /128 to the roster agent first. The prediction must agree.
func TestWithdrawOfALegacyRegisterAgentFiledAsOwnIdentityIsPermanent(t *testing.T) {
	roster := `["agents",{"agent":"agent-a` + strings.Repeat("0f", 8) + `","address":"` + wdAddr +
		`","addresses":["` + wdAddr + `"],"label":"legacy"}]`
	p := &wdPlane{identities: wdOwnIdentity, agents: roster, revoke: revokedOK}
	doc, _, err := runWithdrawJSON(t, p, "--plan", wdAddr)
	if err != nil || doc.Reversible == nil || *doc.Reversible {
		t.Fatalf("a roster agent's /128 plans as not reversible even when kind:identities names it: %+v %v", doc.Reversible, err)
	}
	doc, _, err = runWithdrawJSON(t, p, "--yes", wdAddr)
	if err == nil || doc.Code != withdrawCodePermanentUnconfirmed {
		t.Fatalf("its withdraw without --permanent is refused with the code: %+v %v", doc, err)
	}
	if got := p.revokeBodies(); len(got) != 0 {
		t.Fatalf("the refusal must send nothing, sent %d", len(got))
	}
}

func TestWithdrawOwnIdentityBesideRosterAgentsStaysReversible(t *testing.T) {
	// kind:agents lists the account's own identities too (short id, no addresses list) and other
	// roster agents on other /128s: neither makes this own identity permanent.
	agents := `["agents",{"agent":"a00000000000000aa","address":"` + wdAddr + `","fqdn":"a1.example."}],` +
		`["agents",{"agent":"agent-a` + strings.Repeat("1e", 8) + `","address":"2a04:2a01:9::bb","addresses":["2a04:2a01:9::bb"]}]`
	p := &wdPlane{identities: wdOwnIdentity, agents: agents, revoke: revokedOK}
	doc, _, err := runWithdrawJSON(t, p, "--yes", wdAddr)
	if err != nil || doc.Status != "withdrawn" || doc.Reversible == nil || !*doc.Reversible {
		t.Fatalf("an own identity no roster agent holds is reversible and withdraws: %+v %v", doc, err)
	}
}

func TestIsRegisterAgentRow(t *testing.T) {
	cases := []struct {
		item map[string]any
		want bool
	}{
		{map[string]any{"agent": "a00000000000000aa"}, false},
		// an agent key's listing spells its own rows agent-a: the id alone decides nothing
		{map[string]any{"agent": "agent-a00000000000000aa"}, false},
		{map[string]any{"agent": "agent-a00000000000000aa", "addresses": []any{wdAddr}}, true},
		{map[string]any{"agent": "a00000000000000aa", "addresses": []any{wdAddr}}, true},
		{map[string]any{}, false},
	}
	for _, c := range cases {
		if got := isRegisterAgentRow(c.item); got != c.want {
			t.Errorf("isRegisterAgentRow(%v) = %v, want %v", c.item, got, c.want)
		}
	}
}

func TestWithdrawRefusalsBeforeTheActPrintTheDocument(t *testing.T) {
	// The app reads stdout only, so a refusal made here, before anything is sent, is a failed
	// document with a code under --json, never only a line on stderr.
	t.Run("register agent without --permanent", func(t *testing.T) {
		p := &wdPlane{identities: ``, revoke: revokedOK}
		doc, _, err := runWithdrawJSON(t, p, "--yes", wdAddr)
		if err == nil || doc.Status != "failed" || doc.Code != withdrawCodePermanentUnconfirmed || doc.Address != wdAddr {
			t.Fatalf("document: %+v %v", doc, err)
		}
		if !strings.Contains(doc.Message, "--permanent") || strings.HasPrefix(doc.Message, "whisper:") {
			t.Fatalf("message: %q", doc.Message)
		}
	})
	t.Run("non-interactive without --yes", func(t *testing.T) {
		p := &wdPlane{identities: wdOwnIdentity, revoke: revokedOK}
		deepencli_pipeStdin(t, "")
		doc, _, err := runWithdrawJSON(t, p, wdAddr)
		if err == nil || doc.Status != "failed" || doc.Code != withdrawCodeConfirmationRequired {
			t.Fatalf("document: %+v %v", doc, err)
		}
	})
	t.Run("no identity selected", func(t *testing.T) {
		p := &wdPlane{revoke: revokedOK}
		doc, _, err := runWithdrawJSON(t, p, "--yes", "--agent-file", t.TempDir()+"/none")
		if err == nil || doc.Status != "failed" || doc.Code != withdrawCodeNoIdentity {
			t.Fatalf("document: %+v %v", doc, err)
		}
	})
	t.Run("selector names nothing", func(t *testing.T) {
		p := &wdPlane{revoke: revokedOK}
		doc, _, err := runWithdrawJSON(t, p, "--yes", "no-such-agent")
		if err == nil || doc.Status != "failed" || doc.Code == "" || doc.Agent != "no-such-agent" {
			t.Fatalf("document: %+v %v", doc, err)
		}
		if got := p.revokeBodies(); len(got) != 0 {
			t.Fatalf("nothing is sent, sent %d", len(got))
		}
	})
}

func TestWithdrawThatMatchedNothingExitsThree(t *testing.T) {
	p := &wdPlane{identities: wdOwnIdentity, revoke: func(string) (int, string) {
		return 404, `{"ok":false,"status":404,"error":{"code":"NOT_FOUND","message":"nothing was revoked"}}`
	}}
	doc, _, err := runWithdrawJSON(t, p, "--yes", wdAddr)
	code, ok := exitCodeOf(err)
	if !ok || code != killExitNothingMatched {
		t.Fatalf("nothing matched must exit %d, got %v (%v)", killExitNothingMatched, code, err)
	}
	if doc.Status != "nothing_to_withdraw" {
		t.Fatalf("status: %+v", doc)
	}
}

func TestWithdrawForbiddenNamesTheScope(t *testing.T) {
	p := &wdPlane{identities: wdOwnIdentity, revoke: func(string) (int, string) {
		return 403, `{"ok":false,"status":403,"error":{"code":"FORBIDDEN_SCOPE","message":"missing scope"}}`
	}}
	doc, _, err := runWithdrawJSON(t, p, "--yes", wdAddr)
	if err == nil || !strings.Contains(err.Error(), "admin:dns") {
		t.Fatalf("a 403 must name the admin:dns scope: %v", err)
	}
	// The app reads stdout only, so the refusal is in the document too.
	if doc.Status != "failed" || doc.Code != "FORBIDDEN_SCOPE" || !strings.Contains(doc.Message, "admin:dns") {
		t.Fatalf("the failed document must carry the code and the scope: %+v", doc)
	}
}

func runRestoreJSON(t *testing.T, p *wdPlane, args ...string) (identityWithdrawal, error) {
	t.Helper()
	srv := p.server(t)
	defer srv.Close()
	deepencli_keyedGlobals(t, srv.URL)
	g.jsonOut = true
	var err error
	stdout, _ := captureStd(t, func() { err = deepencli_exec(t, newIdentityRestoreCmd(), args...) })
	var doc identityWithdrawal
	if strings.TrimSpace(stdout) != "" {
		if jerr := json.Unmarshal([]byte(stdout), &doc); jerr != nil {
			t.Fatalf("restore --json: %v\n%s", jerr, stdout)
		}
	}
	return doc, err
}

func TestRestoreSendsReverseAndReadsTheRestoredRow(t *testing.T) {
	p := &wdPlane{revoke: func(string) (int, string) {
		return 200, `{"ok":true,"status":200,"result":{"columns":["agent","status","address","fqdn"],"rows":[["a00aa","reversed","` + wdAddr + `","a1.example."]]}}`
	}}
	doc, err := runRestoreJSON(t, p, "--yes", wdAddr)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	bodies := p.revokeBodies()
	if len(bodies) != 1 || !strings.Contains(bodies[0], "reverse") || !strings.Contains(bodies[0], wdAddr) {
		t.Fatalf("restore must send op:revoke reverse for the address: %q", bodies)
	}
	if len(p.bodies) != 1 {
		t.Fatalf("restore must not look the identity up first (it is gone from the listing): %d calls", len(p.bodies))
	}
	if doc.Status != "restored" || doc.Address != wdAddr || doc.FQDN != "a1.example" {
		t.Fatalf("restore document: %+v", doc)
	}
}

func TestRestoreByIdPassesTheAgentSelector(t *testing.T) {
	p := &wdPlane{revoke: func(string) (int, string) {
		return 200, `{"ok":true,"status":200,"result":{"columns":["agent","status","address","fqdn"],"rows":[["a00aa","reversed","` + wdAddr + `","a1.example."]]}}`
	}}
	if _, err := runRestoreJSON(t, p, "--yes", "a00aa"); err != nil {
		t.Fatalf("restore by id: %v", err)
	}
	b := p.revokeBodies()
	if len(b) != 1 || !strings.Contains(b[0], "a00aa") || !strings.Contains(b[0], "agent") {
		t.Fatalf("restore by id must send the agent selector: %q", b)
	}
}

func TestRestoreAlreadyLiveIsAVerdictNotAFault(t *testing.T) {
	for _, code := range []string{"ALREADY_REVERSED", "ALREADY_LIVE"} {
		t.Run(code, func(t *testing.T) {
			p := &wdPlane{revoke: func(string) (int, string) {
				return 409, `{"ok":false,"status":409,"error":{"code":"` + code + `","message":"already back"}}`
			}}
			doc, err := runRestoreJSON(t, p, "--yes", wdAddr)
			if err != nil {
				t.Fatalf("%s must exit 0, the identity answers: %v", code, err)
			}
			if doc.Status != "already_live" {
				t.Fatalf("status: %+v", doc)
			}
		})
	}
}

func TestRestoreWithNothingOnRecordExitsThree(t *testing.T) {
	p := &wdPlane{revoke: func(string) (int, string) {
		return 404, `{"ok":false,"status":404,"error":{"code":"NOTHING_TO_REVERSE","message":"nothing to reverse"}}`
	}}
	doc, err := runRestoreJSON(t, p, "--yes", wdAddr)
	if code, ok := exitCodeOf(err); !ok || code != killExitNothingMatched {
		t.Fatalf("nothing to reverse must exit %d: %v", killExitNothingMatched, err)
	}
	if doc.Status != "nothing_to_restore" {
		t.Fatalf("status: %+v", doc)
	}
}

func TestRestoreNotReversibleIsAFailure(t *testing.T) {
	p := &wdPlane{revoke: func(string) (int, string) {
		return 409, `{"ok":false,"status":409,"error":{"code":"NOT_REVERSIBLE","message":"a permanent agent revocation"}}`
	}}
	_, err := runRestoreJSON(t, p, "--yes", wdAddr)
	if err == nil || !strings.Contains(err.Error(), "permanent") {
		t.Fatalf("NOT_REVERSIBLE must fail with the plane's words: %v", err)
	}
	if code, ok := exitCodeOf(err); ok && code == 0 {
		t.Fatalf("NOT_REVERSIBLE must not exit 0")
	}
}

func TestRestoreRefusesWithoutConfirmationWhenNotInteractive(t *testing.T) {
	p := &wdPlane{revoke: revokedOK}
	deepencli_pipeStdin(t, "")
	doc, err := runRestoreJSON(t, p, wdAddr)
	if err == nil || !strings.Contains(err.Error(), "pass --yes") {
		t.Fatalf("a non-interactive restore without --yes must be refused: %v", err)
	}
	if doc.Status != "failed" || doc.Code != withdrawCodeConfirmationRequired {
		t.Fatalf("the refusal is a failed document with its code: %+v", doc)
	}
	if len(p.bodies) != 0 {
		t.Fatalf("a refused restore sends nothing")
	}
}

func TestIdentityHelpListsTheKillSwitch(t *testing.T) {
	long := newIdentityCmd().Long
	for _, want := range []string{"whisper identity withdraw [agent]", "whisper identity restore [agent]", "whisper identity approvals"} {
		if !strings.Contains(long, want) {
			t.Errorf("identity help must list %q", want)
		}
	}
	names := map[string]bool{}
	for _, c := range newIdentityCmd().Commands() {
		names[c.Name()] = true
	}
	if !names["withdraw"] || !names["restore"] || !names["approvals"] {
		t.Fatalf("identity must carry withdraw, restore and approvals: %v", names)
	}
}
