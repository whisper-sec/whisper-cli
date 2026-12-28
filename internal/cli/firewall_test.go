// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// firewall_test.go proves `whisper firewall` from the root of the command tree to the bytes the
// control plane received: a publish is one whole-list write and then a separate read, it is
// published only when the read-back says what was sent, and a missing scope is named with how
// to obtain it and nothing else is called.

type fwFixture struct {
	readCols string // the read-back columns, as JSON
	readRows string // the read-back rows, as JSON without the brackets
	failOn   string // "write", "read" or "" - which call answers failCode
	failCode string
	failMsg  string
	failStat int

	mu     sync.Mutex
	writes []string
	reads  []string
	other  []string
}

func (f *fwFixture) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var sent struct {
			Query string `json:"query"`
		}
		_ = json.Unmarshal(raw, &sent)
		q := sent.Query
		kind := "other"
		if strings.Contains(q, "op:'firewall'") {
			kind = "read"
			if strings.Contains(q, "rules:") {
				kind = "write"
			}
		}
		f.mu.Lock()
		switch kind {
		case "write":
			f.writes = append(f.writes, q)
		case "read":
			f.reads = append(f.reads, q)
		default:
			f.other = append(f.other, q)
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if kind == f.failOn {
			msg, _ := json.Marshal(f.failMsg)
			_, _ = w.Write(carried("firewall", `"ok":false,"status":`+itoa(f.failStat)+`,"result":null,"error":{"code":"`+
				f.failCode+`","message":`+string(msg)+`,"retryable":false}`))
			return
		}
		cols := f.readCols
		if cols == "" {
			cols = `["action","match","value","agent"]`
		}
		_, _ = w.Write(carried("firewall", `"ok":true,"status":200,"result":{"columns":`+cols+`,"rows":[`+f.readRows+`]},"error":null`))
	}))
}

const fwAddr = "2a04:2a01:9::a1"

func runFirewall(t *testing.T, srv *httptest.Server, argv ...string) (string, string, error) {
	t.Helper()
	return runWhaleACL(t, srv, append([]string{"firewall"}, argv...)...)
}

// fwWithDefault is the rules array as a list that names its default.
func fwWithDefault(rules string) string { return `{"default":"allow","rules":` + rules + `}` }

func writeDraft(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const fwPublishedRows = `["default","deny","","` + fwAddr + `",null],` +
	`["allow","host","api.example.com","` + fwAddr + `",443],` +
	`["deny","cidr","10.0.0.0/8","` + fwAddr + `",null],` +
	`["allow","port","53","` + fwAddr + `",null]`

const fwPublishedCols = `["action","match","value","agent","port"]`

const fwDraft = `{"default":"deny","rules":[` +
	`{"action":"allow","value":"API.example.com.:443"},` +
	`{"action":"block","match":"cidr","value":"10.1.2.3/8"},` +
	`{"action":"allow","match":"port","value":"53"}]}`

func TestFirewallIsReachableFromTheRoot(t *testing.T) {
	// Walks the root command itself rather than a shared test helper, so this published test
	// compiles on the published set alone.
	for _, c := range NewRootCommand().Commands() {
		if c.Name() == "firewall" {
			return
		}
	}
	t.Fatal("`whisper firewall` is not registered")
}

func TestFirewallReadRendersTheListAsTheDocument(t *testing.T) {
	f := &fwFixture{readCols: fwPublishedCols, readRows: fwPublishedRows}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--json")
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	var doc fwReadDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not the document: %v\n%s", err, out)
	}
	if doc.Schema != 1 || doc.Address != fwAddr || doc.Layer != "owner" || doc.Default != "deny" || doc.Limit != 1000 {
		t.Fatalf("head wrong: %+v", doc)
	}
	if len(doc.Rules) != 3 || doc.Rules[0].Port == nil || *doc.Rules[0].Port != 443 || doc.Rules[2].Port != nil {
		t.Fatalf("rules wrong: %+v", doc.Rules)
	}
	if len(f.writes) != 0 || len(f.reads) != 1 || strings.Contains(f.reads[0], "rules") {
		t.Fatalf("a read must be one op:firewall with no rule-set: writes=%v reads=%v", f.writes, f.reads)
	}
	if !strings.Contains(f.reads[0], "address:'"+fwAddr+"'") {
		t.Fatalf("the read did not name the address: %s", f.reads[0])
	}
}

func TestFirewallHumanReadSaysFirstMatchAndTheFooter(t *testing.T) {
	f := &fwFixture{readCols: fwPublishedCols, readRows: fwPublishedRows}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"First match wins", "Anything not listed: denied", "3 of 1000 rules", "api.example.com"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestFirewallPublishWritesOnceThenReadsBackAndMatches(t *testing.T) {
	f := &fwFixture{readCols: fwPublishedCols, readRows: fwPublishedRows}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, fwDraft), "--json")
	if err != nil {
		t.Fatalf("publish failed: %v\n%s", err, out)
	}
	if len(f.writes) != 1 || len(f.reads) != 1 || len(f.other) != 0 {
		t.Fatalf("want one write then one read, nothing else: writes=%d reads=%d other=%v", len(f.writes), len(f.reads), f.other)
	}
	w := f.writes[0]
	for _, want := range []string{"default:'deny'", "value:'API.example.com.'", "port:443", "action:'deny'", "value:'10.0.0.0/8'", "match:'port'"} {
		if !strings.Contains(w, want) {
			t.Fatalf("write lacks %q: %s", want, w)
		}
	}
	var doc fwPublishDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not the document: %v\n%s", err, out)
	}
	if !doc.Published || !doc.ReadbackMatches || doc.Readback == nil || doc.Error != nil {
		t.Fatalf("publish not reported as matching: %+v", doc)
	}
	if doc.Effect.Available || doc.Effect.Says != firewallEffectUnavailable {
		t.Fatalf("the effect line must say it cannot be shown yet: %+v", doc.Effect)
	}
}

func TestFirewallPublishAlwaysSendsTheDefaultTheListNames(t *testing.T) {
	const rules = `"rules":[{"action":"allow","match":"port","value":"53"}]}`
	for list, want := range map[string]string{
		`{"default":"allow",` + rules:       "allow",
		`{"default":"deny",` + rules:        "deny",
		`{"defaultAction":"block",` + rules: "deny",
	} {
		f := &fwFixture{readRows: `["default","` + want + `","","` + fwAddr + `"],["allow","port","53","` + fwAddr + `"]`}
		srv := f.server(t)
		out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, list), "--json")
		srv.Close()
		var doc fwPublishDoc
		jerr := json.Unmarshal([]byte(out), &doc)
		if err != nil || jerr != nil || len(f.writes) != 1 || !strings.Contains(f.writes[0], "default:'"+want+"'") ||
			!doc.Published || doc.Sent.Default != want {
			t.Errorf("%s: want default %q sent and published: %v, %v, writes=%v\n%s", list, want, err, jerr, f.writes, out)
		}
	}
}

func TestFirewallAReadBackThatNamesNoDefaultConfirmsNone(t *testing.T) {
	f := &fwFixture{readRows: `["deny","port","25","` + fwAddr + `"]`}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish",
		writeDraft(t, fwWithDefault(`[{"action":"deny","match":"port","value":"25"}]`)), "--json")
	var doc fwPublishDoc
	if jerr := json.Unmarshal([]byte(out), &doc); jerr != nil {
		t.Fatalf("not the document: %v\n%s", jerr, out)
	}
	if err == nil || doc.Published || doc.Readback == nil || doc.Readback.Default != "" {
		t.Fatalf("a default nobody named must not read as published: %v %+v", err, doc)
	}
}

func TestFirewallAListThatNamesAnAddressIsPublishedThereOnly(t *testing.T) {
	f := &fwFixture{readRows: `["default","deny","","` + fwAddr + `"]`}
	srv := f.server(t)
	defer srv.Close()
	_, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, `{"address":"2001:db8::a2","default":"deny","rules":[]}`))
	if err == nil || !strings.Contains(err.Error(), "the file is the list of 2001:db8::a2, and this call is for "+fwAddr) || len(f.writes) != 0 {
		t.Errorf("another address: want it refused with both named: %v, writes=%v", err, f.writes)
	}
	// The same address in another spelling is the same address.
	if _, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, `{"address":" `+strings.ToUpper(fwAddr)+` ","default":"deny","rules":[]}`)); err != nil || len(f.writes) != 1 {
		t.Errorf("the same address: want it published: %v, writes=%d", err, len(f.writes))
	}
}

func TestFirewallPublishWithADifferentReadBackIsNotPublished(t *testing.T) {
	f := &fwFixture{readCols: fwPublishedCols, readRows: `["default","allow","","` + fwAddr + `",null]`}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, fwDraft), "--json")
	if err == nil {
		t.Fatal("a read-back that differs was reported as success")
	}
	var doc fwPublishDoc
	if jerr := json.Unmarshal([]byte(out), &doc); jerr != nil {
		t.Fatalf("not the document: %v\n%s", jerr, out)
	}
	if doc.Published || doc.ReadbackMatches || doc.Error == nil || doc.Error.Code != "READBACK_MISMATCH" {
		t.Fatalf("a mismatched read-back must never read as published: %+v", doc)
	}
	if !doc.Accepted || doc.Readback == nil {
		t.Fatalf("the write was accepted and the read-back is shown: %+v", doc)
	}
}

func TestFirewallPublishWhoseReadBackFailsIsNotPublished(t *testing.T) {
	f := &fwFixture{failOn: "read", failStat: 503, failCode: "STORE_UNAVAILABLE", failMsg: "retry shortly"}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, fwDraft), "--json")
	if err == nil {
		t.Fatal("a publish whose read-back failed was reported as success")
	}
	var doc fwPublishDoc
	if jerr := json.Unmarshal([]byte(out), &doc); jerr != nil {
		t.Fatalf("not the document: %v\n%s", jerr, out)
	}
	if doc.Published || doc.ReadbackMatches || doc.Readback != nil || doc.Error == nil {
		t.Fatalf("no read-back, so not published: %+v", doc)
	}
	if !doc.Accepted || len(f.writes) != 1 || len(f.reads) != 1 {
		t.Fatalf("one accepted write, one failed read: %+v writes=%d reads=%d", doc, len(f.writes), len(f.reads))
	}
	var generic map[string]any
	_ = json.Unmarshal([]byte(out), &generic)
	if generic["published"] != false {
		t.Fatalf("published must be present and false in the document: %s", out)
	}
}

func TestFirewallMissingScopeNamesItAndHowAndCallsNothingElse(t *testing.T) {
	f := &fwFixture{failOn: "write", failStat: 403, failCode: "FORBIDDEN_SCOPE",
		failMsg: "Missing required scope: dns:firewall:write"}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, fwDraft), "--json")
	if err == nil {
		t.Fatal("a scope refusal was reported as success")
	}
	var doc fwPublishDoc
	if jerr := json.Unmarshal([]byte(out), &doc); jerr != nil {
		t.Fatalf("not the document: %v\n%s", jerr, out)
	}
	e := doc.Error
	if e == nil || e.Code != "FORBIDDEN_SCOPE" || e.Scope != "dns:firewall:write" || e.Status != 403 {
		t.Fatalf("scope not named: %+v", e)
	}
	if !strings.Contains(e.Message, "dns:firewall:write") || !strings.Contains(e.How, "console") ||
		!strings.Contains(e.How, "never adds a scope") {
		t.Fatalf("message or how missing: %+v", e)
	}
	if doc.Published || len(f.reads) != 0 || len(f.other) != 0 {
		t.Fatalf("nothing else may be called after a scope refusal: reads=%v other=%v", f.reads, f.other)
	}
	if friendly(err) == "your key was not accepted - run: whisper login" || !strings.Contains(friendly(err), "dns:firewall:write") {
		t.Fatalf("the terminal line must name the scope: %q", friendly(err))
	}
}

func TestFirewallScopeRefusalCarriesTheServersOwnReason(t *testing.T) {
	f := &fwFixture{failOn: "read", failStat: 403, failCode: "FORBIDDEN_SCOPE",
		failMsg: "Missing required scope: dns:firewall:write - an account administrator can grant agent identity in the console"}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--json")
	if err == nil {
		t.Fatal("refusal reported as success")
	}
	var doc struct {
		Error fwErrDoc `json:"error"`
	}
	if jerr := json.Unmarshal([]byte(out), &doc); jerr != nil {
		t.Fatalf("not the document: %v\n%s", jerr, out)
	}
	if !strings.HasPrefix(doc.Error.How, "An account administrator can grant agent identity in the console.") {
		t.Fatalf("the server's reason should be the how: %q", doc.Error.How)
	}
}

func TestFirewallBadDraftIsRefusedBeforeTheNetwork(t *testing.T) {
	f := &fwFixture{}
	srv := f.server(t)
	defer srv.Close()
	cases := map[string]string{
		"action":  fwWithDefault(`[{"action":"maybe","match":"host","value":"a.com"}]`),
		"match":   fwWithDefault(`[{"action":"allow","match":"asn","value":"13335"}]`),
		"port":    fwWithDefault(`[{"action":"allow","match":"port","value":"70000"}]`),
		"ip":      fwWithDefault(`[{"action":"allow","match":"ip","value":"10.0.0.0/8"}]`),
		"cidr":    fwWithDefault(`[{"action":"allow","match":"cidr","value":"10.0.0.0/33"}]`),
		"url":     fwWithDefault(`[{"action":"allow","match":"host","value":"https://a.com"}]`),
		"default": `{"default":"maybe","rules":[]}`,
		"glued":   fwWithDefault(`[{"action":"allow","value":"a.com:443","port":80}]`),
		"json":    `rules: none`,
		// A file is a list and nothing else, and its rules are named.
		"empty file":               `  `,
		"empty array":              `[]`,
		"empty rules, no default":  `{"rules":[]}`,
		"default alone":            `{"default":"deny"}`,
		"null rules":               `{"default":"allow","rules":null}`,
		"no list":                  `{"address":"` + fwAddr + `"}`,
		"kill":                     `{"address":"` + fwAddr + `","budget":{"kill":true}}`,
		"kill beside rules":        `{"default":"deny","rules":[],"kill":true}`,
		"budget in capitals":       `{"default":"deny","rules":[],"Budget":{"kill":true}}`,
		"contain":                  `{"default":"deny","rules":[],"contain":{"layer":"all","action":"deny"}}`,
		"a mistyped key":           `{"default":"allow","rule":[{"action":"deny","value":"a.com"}]}`,
		"deny beside default":      `{"default":"allow","deny":["a.com"]}`,
		"a key beside rules":       `{"default":"allow","rules":[],"allow":["a.com"]}`,
		"a mistyped key in a rule": fwWithDefault(`[{"action":"allow","value":"a.com","ports":443}]`),
		"a whole call":             `{"op":"firewall","args":{"rules":[]}}`,
		"wrapped in args":          `{"args":{"budget":{"kill":true}}}`,
		"what a publish prints":    `{"schema":1,"accepted":true,"sent":{"default":"allow","rules":[]}}`,
		"more after the list":      `{"default":"allow","rules":[]} {"budget":{"kill":true}}`,
		"a rules array":            `[{"action":"deny","value":"a.com"}]`,
		"rules without a default":  `{"rules":[{"action":"deny","value":"a.com"}]}`,
		"a blank default":          `{"default":" ","rules":[{"action":"deny","value":"a.com"}]}`,
		"a null default":           `{"default":null,"rules":[{"action":"deny","value":"a.com"}]}`,
		"another address":          `{"address":"2001:db8::a2","default":"deny","rules":[]}`,
		"not an address":           `{"address":"scout","default":"deny","rules":[]}`,
	}
	for name, body := range cases {
		_, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, body))
		if err == nil || !isUsageError(err) {
			t.Errorf("%s: want a usage error, got %v", name, err)
		}
	}
	var big strings.Builder
	big.WriteString("[")
	for i := 0; i < 1001; i++ {
		if i > 0 {
			big.WriteString(",")
		}
		big.WriteString(`{"action":"deny","match":"port","value":"1"}`)
	}
	big.WriteString("]")
	if _, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, fwWithDefault(big.String()))); err == nil {
		t.Error("1001 rules were accepted")
	}
	if len(f.writes)+len(f.reads)+len(f.other) != 0 {
		t.Fatalf("a refused draft reached the network: %d calls", len(f.writes)+len(f.reads)+len(f.other))
	}
}

func TestFirewallNamesTheKeyItRefusesAndTheCallThatDoesIt(t *testing.T) {
	const call = `whisper query "CALL whisper.agents({op:'firewall', args:{address:'{address}', `
	for body, want := range map[string]string{
		`{"budget":{"kill":true}}`: call + `budget:{kill:true}}})"`,
		`{"KILL":true}`:            call + `budget:{kill:true}}})"`,
		fwWithDefault(`[{"action":"deny","match":"asn","value":"AS64500"}]`):  `match "asn" is not one this command sends`,
		fwWithDefault(`[{"action":"deny","match":"org","value":"Example"}]`):  `takes it by the direct call: ` + fwDirectRules,
		fwWithDefault(`[{"action":"deny","match":"asn","onUnknown":"deny"}]`): `the direct call: ` + fwDirectRules,
		`{"contain":"deny"}`:                   call + `contain:{layer:'all', action:'deny'}}})"`,
		`{"default":"allow","deny":["a.com"]}`: `the file holds "deny"`,
		`{"default":"deny","rule":[]}`:         `the file holds "rule"`,
		`{"default":"deny"}`:                   `write "rules":[] beside it`,
		`[]`:                                   `Then write "default":"deny" or "default":"allow" beside the rules: {"default":"deny","rules":[...]}`,
		`{"rules":[]}`:                         `Read the present one with: whisper firewall {agent}`,
		fwWithDefault(`[{"action":"deny","port":1,"to":2}]`): `a rule holds action, match, value and port`,
	} {
		_, err := parseFirewallDraft([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "nothing was published") {
			t.Errorf("%s: want a refusal that says %q, got %v", body, want, err)
		}
	}
}

func TestFirewallWhatAReadPrintsIsPublishedAsItIs(t *testing.T) {
	// Every field that may stand beside the rules.
	d, err := parseFirewallDraft([]byte(`{"schema":1,"address":"` + fwAddr + `","agent":"agent-a1","layer":"agent",` +
		`"owner_layer":"present","limit":256,"default":"deny","defaultAction":"deny",` +
		`"rules":[{"action":"allow","match":"host","value":"a.com","port":443}]}`))
	if err != nil || d.Default != "deny" || len(d.Rules) != 1 || fwRuleKey(d.Rules[0]) != "allow|host|a.com|443" {
		t.Errorf("every field: got %+v, %v", d, err)
	}
	for name, f := range map[string]*fwFixture{
		"the owner's layer": {readCols: fwPublishedCols, readRows: fwPublishedRows},
		"an agent's layer": {readCols: `["action","match","value","agent","owner_layer"]`,
			readRows: `["default","allow","","` + fwAddr + `","present"],["deny","port","25","` + fwAddr + `","present"]`},
		"no rules": {readRows: `["default","allow","","` + fwAddr + `"]`},
	} {
		srv := f.server(t)
		read, _, err := runFirewall(t, srv, fwAddr, "--json")
		if err != nil {
			t.Fatalf("%s: read: %v", name, err)
		}
		out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, read), "--json")
		srv.Close()
		var doc fwPublishDoc
		if jerr := json.Unmarshal([]byte(out), &doc); err != nil || jerr != nil || !doc.Published || len(f.writes) != 1 {
			t.Errorf("%s: want it published: %v, %v, writes=%d\n%s", name, err, jerr, len(f.writes), out)
		}
	}
}

func TestFirewallDraftIsReadLiberally(t *testing.T) {
	d, err := parseFirewallDraft([]byte(fwWithDefault(`[
		{"action":"allow","value":"[2001:db8::1]:443"},
		{"action":"deny","value":"::ffff:10.0.0.0/104"},
		{"action":"allow","value":"22"},
		{"action":"allow","value":"192.0.2.7"},
		{"action":"allow","match":"host","value":"x.example","port":"*"}]`)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"allow|ip|2001:db8::1|443", "deny|cidr|10.0.0.0/8|", "allow|port|22|", "allow|ip|192.0.2.7|", "allow|host|x.example|"}
	if d.Default != "allow" || len(d.Rules) != len(want) {
		t.Fatalf("got %+v", d)
	}
	for i, w := range want {
		if fwRuleKey(d.Rules[i]) != w {
			t.Errorf("rule %d: got %s want %s", i+1, fwRuleKey(d.Rules[i]), w)
		}
	}
}

func TestFirewallSameCompareIsByMeaningAndOrder(t *testing.T) {
	p := 443
	a := fwList{Default: "deny", Rules: []fwRule{{Action: "allow", Match: "host", Value: "API.Example.com.", Port: &p},
		{Action: "deny", Match: "cidr", Value: "10.9.9.9/8"}}}
	b := fwList{Default: "deny", Rules: []fwRule{{Action: "allow", Match: "host", Value: "api.example.com", Port: &p},
		{Action: "deny", Match: "cidr", Value: "10.0.0.0/8"}}}
	if !sameFirewall(a, b) {
		t.Fatal("equal lists compared unequal")
	}
	swapped := fwList{Default: "deny", Rules: []fwRule{b.Rules[1], b.Rules[0]}}
	if sameFirewall(a, swapped) {
		t.Fatal("order is meaning in a first-match list")
	}
	if sameFirewall(a, fwList{Default: "allow", Rules: b.Rules}) {
		t.Fatal("the default is part of the list")
	}
}

func TestFirewallAgentKeyReadIsTheAgentLayer(t *testing.T) {
	f := &fwFixture{readCols: `["action","match","value","agent","owner_layer"]`,
		readRows: `["default","allow","","` + fwAddr + `","present"],["deny","port","25","` + fwAddr + `","present"]`}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var doc fwReadDoc
	_ = json.Unmarshal([]byte(out), &doc)
	if doc.Layer != "agent" || len(doc.Rules) != 1 {
		t.Fatalf("got %+v", doc)
	}
}

// sameFirewall reports whether two lists say the same thing, every rule confirmed.
func sameFirewall(a, b fwList) bool {
	ok, unconfirmed := compareFirewall(a, b)
	return ok && len(unconfirmed) == 0
}

// --- server parity: each case is what the service does with a rule-set write -----------------

func fwOne(t *testing.T, body string) fwRule {
	t.Helper()
	d, err := parseFirewallDraft([]byte(fwWithDefault("[" + body + "]")))
	if err != nil {
		t.Fatalf("%s: refused: %v", body, err)
	}
	return d.Rules[0]
}

func TestFirewallParityCidrWithAGluedPort(t *testing.T) {
	r := fwOne(t, `{"action":"allow","match":"cidr","value":"10.0.0.0/8:443"}`)
	if fwRuleKey(r) != "allow|cidr|10.0.0.0/8|443" {
		t.Fatalf("got %s", fwRuleKey(r))
	}
	if r := fwOne(t, `{"action":"allow","value":"10.1.0.0/16:22"}`); fwRuleKey(r) != "allow|cidr|10.1.0.0/16|22" {
		t.Fatalf("no match given: got %s", fwRuleKey(r))
	}
	if r := fwOne(t, `{"action":"allow","match":"ip","value":"203.0.113.5:443"}`); fwRuleKey(r) != "allow|ip|203.0.113.5|443" {
		t.Fatalf("ip: got %s", fwRuleKey(r))
	}
}

func TestFirewallParityZeroPaddedIPv4AndMasks(t *testing.T) {
	cases := map[string]string{
		`{"action":"deny","match":"cidr","value":"203.000.113.000/24"}`: "deny|cidr|203.0.113.0/24|",
		`{"action":"deny","match":"ip","value":"203.000.113.005"}`:      "deny|ip|203.0.113.5|",
		`{"action":"deny","value":"010.000.000.001"}`:                   "deny|ip|10.0.0.1|",
		`{"action":"deny","match":"cidr","value":"10.0.0.0/255.0.0.0"}`: "deny|cidr|10.0.0.0/8|",
	}
	for body, want := range cases {
		if got := fwRuleKey(fwOne(t, body)); got != want {
			t.Errorf("%s: got %s want %s", body, got, want)
		}
	}
	// Spellings only the control plane's parser reads are sent as written, never refused here.
	for _, v := range []string{"10.1", "0x0a.0.0.1", "fe80::1%eth0", "10.0.0.0/255.0.255.0"} {
		m := "ip"
		if strings.Contains(v, "/") {
			m = "cidr"
		}
		r := fwOne(t, `{"action":"deny","match":"`+m+`","value":"`+v+`"}`)
		if !r.raw || r.Value != v {
			t.Errorf("%s: want it passed through as written, got %+v", v, r)
		}
	}
	// A passed-through value is never confirmed by this client: sent X, stored Y, not a match.
	d, _ := parseFirewallDraft([]byte(fwWithDefault(`[{"action":"deny","match":"ip","value":"0x0a.0.0.1"}]`)))
	rb := fwList{Default: "allow", Rules: []fwRule{{Action: "deny", Match: "ip", Value: "10.0.0.1"}}}
	if ok, un := compareFirewall(d, rb); !ok || len(un) != 1 || un[0].Sent != "0x0a.0.0.1" || un[0].Stored != "10.0.0.1" {
		t.Fatalf("want one unconfirmed rule, sent and stored: ok=%v %+v", ok, un)
	}
	if sameFirewall(d, rb) {
		t.Fatal("an unconfirmed rule is not the same list")
	}
	rb.Rules[0].Action = "allow"
	if ok, _ := compareFirewall(d, rb); ok {
		t.Fatal("a passed-through value never excuses a different action")
	}
}

// publishRaw publishes one passed-through rule against a read-back that stored `stored`.
func publishRaw(t *testing.T, match, sent, stored string) (fwPublishDoc, error) {
	t.Helper()
	f := &fwFixture{readRows: `["default","allow","","` + fwAddr + `"],["deny","` + match + `","` + stored + `","` + fwAddr + `"]`}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish",
		writeDraft(t, fwWithDefault(`[{"action":"deny","match":"`+match+`","value":"`+sent+`"}]`)), "--json")
	var doc fwPublishDoc
	if jerr := json.Unmarshal([]byte(out), &doc); jerr != nil {
		t.Fatalf("not the document: %v\n%s", jerr, out)
	}
	if len(f.writes) != 1 || !strings.Contains(f.writes[0], "value:'"+sent+"'") {
		t.Fatalf("%s must be sent as written: %v", sent, f.writes)
	}
	return doc, err
}

func TestFirewallPassedThroughSpellingsAreUnconfirmedNotMismatched(t *testing.T) {
	// What the control plane's parser stores for each (a cidr of one address prints
	// with no slash). A correct publish of these is never READBACK_MISMATCH, and never published
	// either: this client cannot confirm the stored value is what was sent.
	cases := []struct{ match, sent, stored string }{
		{"ip", "10.1", "10.0.0.1"},
		{"ip", "0x0a000001", "10.0.0.1"},
		{"cidr", "10.0.0.0/255.0.255.0", "10.0.0.0"},
		// Synthetic: fe80::0001%eth0 is a value the service never stores.
		// It stands in for any stored spelling of the same address that differs by more than case.
		{"ip", "fe80::1%eth0", "fe80::0001%eth0"},
	}
	for _, c := range cases {
		doc, err := publishRaw(t, c.match, c.sent, c.stored)
		if err == nil || doc.Published || !doc.Accepted || doc.ReadbackMatches {
			t.Errorf("%s: want accepted, not matching, not published: err=%v %+v", c.sent, err, doc)
			continue
		}
		if doc.Error == nil || doc.Error.Code != "READBACK_UNCONFIRMED" {
			t.Errorf("%s: want READBACK_UNCONFIRMED, not a mismatch: %+v", c.sent, doc.Error)
			continue
		}
		if doc.Error == nil || doc.Error.Code != "READBACK_UNCONFIRMED" ||
			!strings.Contains(doc.Error.Message, "sent "+c.sent+", stored "+c.stored) {
			t.Errorf("%s: want READBACK_UNCONFIRMED naming sent and stored: %+v", c.sent, doc.Error)
		}
		if len(doc.Unconfirmed) != 1 || doc.Unconfirmed[0].Sent != c.sent || doc.Unconfirmed[0].Stored != c.stored {
			t.Errorf("%s: unconfirmed wrong: %+v", c.sent, doc.Unconfirmed)
		}
	}
}

func TestFirewallPassedThroughValueStoredAsSomethingElseIsNeverPublished(t *testing.T) {
	// 10.1 is 10.0.0.1; a read-back of 192.0.2.9 is not it, and must never read as published.
	doc, err := publishRaw(t, "ip", "10.1", "192.0.2.9")
	if err == nil || doc.Published {
		t.Fatalf("a different stored address was reported as published: %+v", doc)
	}
	if doc.ReadbackMatches || doc.Error == nil || doc.Error.Code != "READBACK_UNCONFIRMED" ||
		!strings.Contains(doc.Error.Message, "sent 10.1, stored 192.0.2.9") {
		t.Fatalf("unconfirmed, readback_matches false, naming sent and stored: %+v %+v", doc, doc.Error)
	}
	// A stored value of the wrong kind is a plain mismatch.
	doc, err = publishRaw(t, "ip", "10.1", "not-an-address")
	if err == nil || doc.Published || doc.ReadbackMatches || doc.Error == nil || doc.Error.Code != "READBACK_MISMATCH" {
		t.Fatalf("want READBACK_MISMATCH: %+v", doc)
	}
}

func TestFirewallRawCidrStoredAsAHostnameIsAMismatch(t *testing.T) {
	doc, err := publishRaw(t, "cidr", "10.0.0.0/255.0.255.0", "example.com")
	if err == nil || doc.Published || doc.ReadbackMatches || len(doc.Unconfirmed) != 0 ||
		doc.Error == nil || doc.Error.Code != "READBACK_MISMATCH" {
		t.Fatalf("a hostname is no cidr: want READBACK_MISMATCH, got %+v %+v", doc, doc.Error)
	}
}

func TestFirewallRawValueStoredVerbatimIsPublished(t *testing.T) {
	// The service stored exactly what was sent, so what it made of it is what was sent.
	doc, err := publishRaw(t, "ip", "fe80::1%eth0", "fe80::1%eth0")
	if err != nil || !doc.Published || !doc.ReadbackMatches || len(doc.Unconfirmed) != 0 {
		t.Fatalf("a verbatim read-back is confirmed: err=%v %+v", err, doc)
	}
}

func TestFirewallRawValueStoredVerbatimApartFromCaseIsPublished(t *testing.T) {
	// Sent in upper case, stored in lower: the same characters apart from case, so confirmed.
	doc, err := publishRaw(t, "ip", "FE80::1%eth0", "fe80::1%eth0")
	if err != nil || !doc.Published || !doc.ReadbackMatches || len(doc.Unconfirmed) != 0 {
		t.Fatalf("a read-back that differs only in case is confirmed: err=%v %+v", err, doc)
	}
}

func TestFirewallAURLGetsTheHostMessageWithNoMatchGiven(t *testing.T) {
	_, err := parseFirewallDraft([]byte(fwWithDefault(`[{"action":"allow","value":"https://api.example.com/v1"}]`)))
	if err == nil || !strings.Contains(err.Error(), "give just the name") {
		t.Fatalf("want the host message, got %v", err)
	}
}

func TestFirewallParityHostColonZeroIsAnyPort(t *testing.T) {
	r := fwOne(t, `{"action":"allow","match":"host","value":"api.example.com:0"}`)
	if r.Port != nil || r.Value != "api.example.com" {
		t.Fatalf("host:0 is the host on any port: %+v", r)
	}
	// The control plane stores it with no port, so the read-back of that publish matches.
	f := &fwFixture{readRows: `["default","allow","","` + fwAddr + `"],["allow","host","api.example.com","` + fwAddr + `"]`}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish",
		writeDraft(t, fwWithDefault(`[{"action":"allow","match":"host","value":"api.example.com:0"}]`)), "--json")
	if err != nil {
		t.Fatalf("a correct publish reported %v\n%s", err, out)
	}
	if strings.Contains(f.writes[0], "port:") {
		t.Fatalf("host:0 must be sent with no port: %s", f.writes[0])
	}
	if _, err := parseFirewallDraft([]byte(fwWithDefault(`[{"action":"allow","value":"a.com:0","port":443}]`))); err == nil {
		t.Fatal("a glued any-port against port 443 is two answers; the control plane refuses it")
	}
}

func TestFirewallParityHostWithAPortOverTheRangeIsRefused(t *testing.T) {
	for _, v := range []string{"api.example.com:70000", "api.example.com:65536", "api.example.com:1234567"} {
		_, err := parseFirewallDraft([]byte(fwWithDefault(`[{"action":"allow","match":"host","value":"` + v + `"}]`)))
		if err == nil || !isUsageError(err) {
			t.Errorf("%s: the control plane answers 400, so refuse it here; got %v", v, err)
		}
	}
	if r := fwOne(t, `{"action":"allow","match":"host","value":"api.example.com:65535"}`); r.Port == nil || *r.Port != 65535 {
		t.Fatalf("65535 is a port: %+v", r)
	}
}

func TestFirewallParityLengthIsCheckedAfterThePortInUTF16(t *testing.T) {
	host := strings.Repeat("a", 253)
	r := fwOne(t, `{"action":"allow","match":"host","value":"`+host+`:443"}`)
	if r.Value != host || r.Port == nil || *r.Port != 443 {
		t.Fatalf("a 253-character host with :443 is a 253-character destination: %+v", r)
	}
	if _, err := parseFirewallDraft([]byte(fwWithDefault(`[{"action":"allow","match":"host","value":"` + strings.Repeat("a", 256) + `:443"}]`))); err == nil {
		t.Fatal("a 256-character destination is over the cap")
	}
	// The service counts UTF-16 units: 127 astral characters are 254 units (taken), 128 are 256 (refused),
	// though both are far over 255 bytes of UTF-8.
	astral := "\U0001F600"
	ok := strings.Repeat(astral, 127)
	if _, err := parseFirewallDraft([]byte(fwWithDefault(`[{"action":"allow","match":"host","value":"` + ok + `"}]`))); err != nil {
		t.Fatalf("254 UTF-16 units is under the cap: %v", err)
	}
	if _, err := parseFirewallDraft([]byte(fwWithDefault(`[{"action":"allow","match":"host","value":"` + ok + astral + `"}]`))); err == nil {
		t.Fatal("256 UTF-16 units is over the cap")
	}
}

func fwManyRules(n int) string {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"action":"deny","match":"port","value":"` + itoa(i+1) + `"}`)
	}
	b.WriteString("]")
	return fwWithDefault(b.String())
}

func TestFirewallAgentKeyIsCountedAgainstTheAgentCap(t *testing.T) {
	agentCols := `["action","match","value","agent","owner_layer"]`
	agentRows := `["default","allow","","` + fwAddr + `","present"]`
	f := &fwFixture{readCols: agentCols, readRows: agentRows}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, fwManyRules(257)), "--json")
	if err == nil || !isUsageError(err) {
		t.Fatalf("257 rules from an agent's key: want a usage error, got %v", err)
	}
	if !strings.Contains(err.Error(), "256") || !strings.Contains(err.Error(), "257") {
		t.Fatalf("the refusal should count the list against 256: %v", err)
	}
	var doc fwPublishDoc
	_ = json.Unmarshal([]byte(out), &doc)
	if doc.Published || doc.Accepted || doc.Layer != "agent" || len(f.writes) != 0 {
		t.Fatalf("nothing may be written: %+v writes=%d", doc, len(f.writes))
	}
	// 256 is within the cap: written with no pre-read.
	f2 := &fwFixture{readCols: agentCols, readRows: agentRows}
	srv2 := f2.server(t)
	defer srv2.Close()
	_, _, _ = runFirewall(t, srv2, fwAddr, "--publish", writeDraft(t, fwManyRules(256)), "--json")
	if len(f2.writes) != 1 || len(f2.reads) != 1 {
		t.Fatalf("256 rules: one write then one read: writes=%d reads=%d", len(f2.writes), len(f2.reads))
	}
	// An owner's key with 257 rules is under the 1000 cap: the pre-read says owner, and it writes.
	f3 := &fwFixture{}
	srv3 := f3.server(t)
	defer srv3.Close()
	_, _, _ = runFirewall(t, srv3, fwAddr, "--publish", writeDraft(t, fwManyRules(257)), "--json")
	if len(f3.writes) != 1 {
		t.Fatalf("an owner's 257 rules must be written: writes=%d", len(f3.writes))
	}
}

func TestFirewallAgentKeyReadShowsTheLimitAndTheOwnerLayer(t *testing.T) {
	f := &fwFixture{readCols: `["action","match","value","agent","owner_layer"]`,
		readRows: `["default","allow","","` + fwAddr + `","present"],["deny","port","25","` + fwAddr + `","present"]`}
	srv := f.server(t)
	defer srv.Close()
	out, _, err := runFirewall(t, srv, fwAddr, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var doc fwReadDoc
	_ = json.Unmarshal([]byte(out), &doc)
	if doc.Limit != 256 || doc.OwnerLayer != "present" {
		t.Fatalf("an agent's read: limit 256 and the owner layer: %+v", doc)
	}
	human, _, err := runFirewall(t, srv, fwAddr)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(human, "Anything not listed: allowed") || !strings.Contains(human, "1 of 256 rules") ||
		!strings.Contains(human, "owner has also set a layer") {
		t.Fatalf("an owner layer that may deny must never hide behind 'allowed':\n%s", human)
	}
}
