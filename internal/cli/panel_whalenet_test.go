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

// panel_whalenet_test.go proves `whisper panel whalenet` and `ask` from the root
// of the real command tree to the bytes a control plane received, and from those bytes to the
// document the app decodes. The property the app's reading of it rests on is that every row
// in the document is the op:list item the plane sent, unchanged.

type whalenetFixture struct {
	policy  string            // op:policy key/value rows
	nodes   string            // op:list{kind:'whale'} rows
	peers   string            // op:list{view:'peers'} rows
	ssh     string            // op:list{view:'ssh'} rows
	acltest string            // op:list{view:'acltest'} rows
	fail    map[string]string // leg -> the whole error envelope fragment that leg answers with

	mu    sync.Mutex
	calls []recordedCall
}

func (f *whalenetFixture) leg(body string) string {
	switch {
	case strings.Contains(body, "op:'policy'"):
		return "policy"
	case strings.Contains(body, "view:'peers'"):
		return "peers"
	case strings.Contains(body, "view:'ssh'"):
		return "ssh"
	case strings.Contains(body, "view:'acltest'"):
		return "acltest"
	case strings.Contains(body, "op:'list'"):
		return "nodes"
	}
	return "unknown"
}

func (f *whalenetFixture) bodies(leg string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if c.op == leg {
			out = append(out, c.body)
		}
	}
	return out
}

func (f *whalenetFixture) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		leg := f.leg(body)
		f.mu.Lock()
		f.calls = append(f.calls, recordedCall{op: leg, body: body})
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		op := "list"
		if leg == "policy" {
			op = "policy"
		}
		if frag, ok := f.fail[leg]; ok {
			_, _ = w.Write(carried(op, frag))
			return
		}
		rows := map[string]string{"policy": f.policy, "nodes": f.nodes, "peers": f.peers,
			"ssh": f.ssh, "acltest": f.acltest}[leg]
		cols := `["kind","item"]`
		if leg == "policy" {
			cols = `["key","value"]`
		}
		_, _ = w.Write(carried(op, `"ok":true,"status":200,"result":{"columns":`+cols+
			`,"rows":[`+rows+`]},"error":null`))
	}))
}

// withWhalenetSelf pins this host's own node for one test, so nothing reads the real home.
func withWhalenetSelf(t *testing.T, addr string) {
	t.Helper()
	saved := panelWhalenetSelf
	panelWhalenetSelf = func() string { return addr }
	t.Cleanup(func() { panelWhalenetSelf = saved })
}

const (
	wnNodeA = `{"agent":"agent-a1","address":"2a04:2a01:9::a1","tags":["tag:studio"],"reusable":false,` +
		`"ephemeral":false,"approved":true,"east_west":"admitted","approved_by":"","approved_at":0,` +
		`"connects":3,"created_at":1765900000000}`
	wnNodeB = `{"agent":"agent-b2","address":"2a04:2a01:9::b2","tags":["tag:db"],"reusable":true,` +
		`"ephemeral":false,"approved":false,"east_west":"pending_approval","approved_by":"","approved_at":0,` +
		`"connects":0,"created_at":1765900500000}`
	wnPeersHeader = `{"self":true,"address":"2a04:2a01:9::a1","state":"ok","peer_count":1,` +
		`"note":"direct where a private segment is shared"}`
	wnPeer = `{"address":"2a04:2a01:9::b2","agent":"agent-b2","name":"db-02","path":"direct",` +
		`"public_key":"k","endpoint":"[2001:db8::2]:51820","why":"same private segment"}`
	wnSSHHeader = `{"state":"ok","governed":true,"node":"2a04:2a01:9::a1","fqdn":"a1.t1.agents.whisper.online",` +
		`"acl_hash":"sha256:32f4","artifact_hash":"sha256:cfdc","entries":1,"note":"1 source(s) may log in",` +
		`"registered_by_agent":false,"chain_depth":0,"fleets":["t1.agents.whisper.online"]}`
	wnSSHRow = `{"src":"2a04:2a01:9::b2","names":["b2.t1.agents.whisper.online"],"users":["deploy"],"rules":["ssh[0]"]}`
)

func fullWhalenetFixture() *whalenetFixture {
	return &whalenetFixture{
		policy: aclPublishedRows,
		nodes:  `["whale",` + wnNodeA + `],["whale",` + wnNodeB + `]`,
		peers:  `["whale-peers",` + wnPeersHeader + `],["whale-peers",` + wnPeer + `]`,
		ssh:    `["whale-ssh",` + wnSSHHeader + `],["whale-ssh",` + wnSSHRow + `]`,
	}
}

func decodeWhalenetDoc(t *testing.T, out string) map[string]any {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(out))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("not one JSON document: %v\n%s", err, out)
	}
	return doc
}

// asItem decodes a fixture item the way the document should carry it, for a whole-value compare.
func asItem(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func sameJSON(t *testing.T, got any, want any) bool {
	t.Helper()
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	return string(a) == string(b)
}

func TestPanelWhalenetRowsAreTheOpListItemsUnchanged(t *testing.T) {
	withWhalenetSelf(t, "2a04:2a01:9::a1")
	f := fullWhalenetFixture()
	srv := f.server(t)
	defer srv.Close()

	out, _, err := runWhaleACL(t, srv, "panel", "whalenet")
	if err != nil {
		t.Fatalf("panel whalenet must not fail: %v", err)
	}
	doc := decodeWhalenetDoc(t, out)
	if doc["schema"] != json.Number("1") {
		t.Fatalf("schema: %v", doc["schema"])
	}
	if doc["node"] != "2a04:2a01:9::a1" || doc["node_source"] != "this-mac" {
		t.Fatalf("the per-node views must default to this Mac's node: %v %v", doc["node"], doc["node_source"])
	}
	nodes := doc["nodes"].(map[string]any)
	if nodes["read"] != true {
		t.Fatalf("nodes not read: %v", nodes)
	}
	if !sameJSON(t, nodes["rows"], []any{asItem(t, wnNodeA), asItem(t, wnNodeB)}) {
		t.Fatalf("node rows are not the op:list items:\n%v", nodes["rows"])
	}
	peers := doc["peers"].(map[string]any)
	if peers["state"] != "ok" || !sameJSON(t, peers["header"], asItem(t, wnPeersHeader)) {
		t.Fatalf("the peers header must be split off whole: %v", peers)
	}
	if !sameJSON(t, peers["rows"], []any{asItem(t, wnPeer)}) {
		t.Fatalf("peer rows are not the op:list items: %v", peers["rows"])
	}
	ssh := doc["ssh"].(map[string]any)
	if ssh["state"] != "ok" || ssh["note"] != "1 source(s) may log in" {
		t.Fatalf("ssh header: %v", ssh)
	}
	if !sameJSON(t, ssh["rows"], []any{asItem(t, wnSSHRow)}) {
		t.Fatalf("ssh rows are not the op:list items: %v", ssh["rows"])
	}
	pol := doc["policy"].(map[string]any)
	if pol["hash"] != "sha256:32f4f68a5010" || pol["default"] != "allow" || pol["published"] != true {
		t.Fatalf("policy: %v", pol)
	}
	if errs := doc["errors"].([]any); len(errs) != 0 {
		t.Fatalf("no leg failed, yet errors were reported: %v", errs)
	}
	// The per-node reads named the node, so an owner key reads that node and not a guess.
	for _, leg := range []string{"peers", "ssh"} {
		b := f.bodies(leg)
		if len(b) != 1 || !strings.Contains(b[0], "node:'2a04:2a01:9::a1'") {
			t.Fatalf("%s read did not name this Mac's node: %v", leg, b)
		}
	}
	// Reading writes nothing.
	for _, b := range f.bodies("policy") {
		if strings.Contains(b, "whale:") {
			t.Fatalf("a read sent a policy write: %s", b)
		}
	}
}

func TestPanelWhalenetNodeFlagNamesTheNodeRead(t *testing.T) {
	withWhalenetSelf(t, "2a04:2a01:9::a1")
	f := fullWhalenetFixture()
	srv := f.server(t)
	defer srv.Close()

	out, _, err := runWhaleACL(t, srv, "panel", "whalenet", "--node", "db-02")
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeWhalenetDoc(t, out)
	if doc["node"] != "db-02" || doc["node_source"] != "flag" {
		t.Fatalf("--node must win over this Mac: %v %v", doc["node"], doc["node_source"])
	}
	if b := f.bodies("ssh"); len(b) != 1 || !strings.Contains(b[0], "node:'db-02'") {
		t.Fatalf("ssh read did not name the flag's node: %v", b)
	}
}

func TestPanelWhalenetWithNoNodeSaysSoAndAsksNothingPerNode(t *testing.T) {
	withWhalenetSelf(t, "")
	f := fullWhalenetFixture()
	srv := f.server(t)
	defer srv.Close()

	out, _, err := runWhaleACL(t, srv, "panel", "whalenet")
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeWhalenetDoc(t, out)
	for _, leg := range []string{"peers", "ssh"} {
		v := doc[leg].(map[string]any)
		if v["state"] != "no_node" || v["read"] != false || v["note"] == "" {
			t.Fatalf("%s with no node must be the no_node state with its reason: %v", leg, v)
		}
		if len(f.bodies(leg)) != 0 {
			t.Fatalf("%s was asked for with no node to name", leg)
		}
	}
	if errs := doc["errors"].([]any); len(errs) != 0 {
		t.Fatalf("having no node is a state, not an error: %v", errs)
	}
	if doc["nodes"].(map[string]any)["read"] != true {
		t.Fatal("the fleet's nodes are read whether or not this Mac is one")
	}
}

func TestPanelWhalenetAFailedLegIsAnErrorNeverAnEmptyView(t *testing.T) {
	withWhalenetSelf(t, "2a04:2a01:9::a1")
	f := fullWhalenetFixture()
	f.fail = map[string]string{
		"nodes": `"ok":false,"status":403,"result":null,"error":{"code":"FORBIDDEN_SCOPE","status":403,` +
			`"detail":"Missing required scope: dns:zone:read"}`,
	}
	srv := f.server(t)
	defer srv.Close()

	out, _, err := runWhaleACL(t, srv, "panel", "whalenet")
	if err != nil {
		t.Fatalf("a failed leg must not fail the document: %v", err)
	}
	doc := decodeWhalenetDoc(t, out)
	nodes := doc["nodes"].(map[string]any)
	if nodes["read"] != false {
		t.Fatalf("a refused read must not read as a read: %v", nodes)
	}
	errs := doc["errors"].([]any)
	if len(errs) != 1 {
		t.Fatalf("want exactly the nodes error: %v", errs)
	}
	e := errs[0].(map[string]any)
	if e["leg"] != "nodes" || e["status"] != json.Number("403") ||
		!strings.Contains(e["detail"].(string), "Missing required scope: dns:zone:read") {
		t.Fatalf("the plane's own status and sentence must reach the app: %v", e)
	}
	if doc["peers"].(map[string]any)["read"] != true {
		t.Fatal("one failed leg must not take the others with it")
	}
}

func TestPanelWhalenetAReplyWithNoListingIsNotAnEmptyFleet(t *testing.T) {
	withWhalenetSelf(t, "")
	f := fullWhalenetFixture()
	f.fail = map[string]string{"nodes": `"ok":true,"status":200,"result":{},"error":null`}
	srv := f.server(t)
	defer srv.Close()

	out, _, _ := runWhaleACL(t, srv, "panel", "whalenet")
	doc := decodeWhalenetDoc(t, out)
	if doc["nodes"].(map[string]any)["read"] != false {
		t.Fatal("a reply with no listing rendered as a read")
	}
	errs := doc["errors"].([]any)
	if len(errs) != 1 || errs[0].(map[string]any)["leg"] != "nodes" {
		t.Fatalf("want the nodes error: %v", errs)
	}
}

// A policy reply that claims success but carries no listing is a read that failed. Summarised, it
// would say "no policy is published", which is a security claim nobody made.
func TestPanelWhalenetAPolicyReplyWithNoListingIsNotNoPolicy(t *testing.T) {
	withWhalenetSelf(t, "")
	f := fullWhalenetFixture()
	f.fail = map[string]string{"policy": `"ok":true,"status":200,"result":{},"error":null`}
	srv := f.server(t)
	defer srv.Close()

	out, _, err := runWhaleACL(t, srv, "panel", "whalenet")
	if err != nil {
		t.Fatalf("a failed leg must not fail the document: %v", err)
	}
	doc := decodeWhalenetDoc(t, out)
	if p, ok := doc["policy"]; ok && p != nil {
		t.Fatalf("a policy read with no listing rendered as a policy: %v", p)
	}
	errs := doc["errors"].([]any)
	if len(errs) != 1 {
		t.Fatalf("want exactly the policy error: %v", errs)
	}
	e := errs[0].(map[string]any)
	if e["leg"] != "policy" || e["status"] != json.Number("502") {
		t.Fatalf("want the policy leg as could-not-read: %v", e)
	}
	if doc["nodes"].(map[string]any)["read"] != true {
		t.Fatal("one failed leg must not take the others with it")
	}
}

func TestPanelWhalenetAskAnswersADenyAsAnAnswer(t *testing.T) {
	f := fullWhalenetFixture()
	f.acltest = `["whale-acltest",{"src":"studio-01","dst":"db-02:5432","state":"ok",` +
		`"note":"evaluated against artifact sha256:cfdc"}],` +
		`["whale-acltest",{"src":"2a04:2a01:9::a1","src_name":"studio-01","dst":"2a04:2a01:9::b2","proto":"tcp",` +
		`"port":5432,"verdict":"deny","why":"default deny: no grant matched"}]`
	srv := f.server(t)
	defer srv.Close()

	out, _, err := runWhaleACL(t, srv, "panel", "whalenet", "ask", "studio-01", "db-02:5432", "--user", "deploy")
	if err != nil {
		t.Fatalf("a deny is an answer here and must exit 0: %v", err)
	}
	doc := decodeWhalenetDoc(t, out)
	if doc["read"] != true || doc["state"] != "ok" {
		t.Fatalf("ask header: %v", doc)
	}
	asked := doc["asked"].(map[string]any)
	if asked["src"] != "studio-01" || asked["dst"] != "db-02:5432" || asked["user"] != "deploy" {
		t.Fatalf("asked: %v", asked)
	}
	v := doc["verdicts"].([]any)
	if len(v) != 1 || v[0].(map[string]any)["verdict"] != "deny" || v[0].(map[string]any)["port"] != json.Number("5432") {
		t.Fatalf("verdicts must be the plane's rows, port an integer: %v", v)
	}
	b := f.bodies("acltest")
	if len(b) != 1 || !strings.Contains(b[0], "src:'studio-01'") || !strings.Contains(b[0], "dst:'db-02:5432'") ||
		!strings.Contains(b[0], "user:'deploy'") {
		t.Fatalf("the question did not reach the plane as asked: %v", b)
	}
}

func TestPanelWhalenetAskCarriesTheRefusalSentence(t *testing.T) {
	f := fullWhalenetFixture()
	f.fail = map[string]string{"acltest": `"ok":false,"status":400,"result":null,"error":{"code":"BAD_ARGS",` +
		`"status":400,"detail":"undefined group \"group:nope\""}`}
	srv := f.server(t)
	defer srv.Close()

	out, _, err := runWhaleACL(t, srv, "panel", "whalenet", "ask", "group:nope", "tag:db:22")
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeWhalenetDoc(t, out)
	e, ok := doc["error"].(map[string]any)
	if !ok || e["status"] != json.Number("400") || !strings.Contains(e["detail"].(string), "group:nope") {
		t.Fatalf("a refused question must carry the plane's sentence: %v", doc)
	}
	if doc["read"] != false || len(doc["verdicts"].([]any)) != 0 {
		t.Fatalf("a refused question has no verdicts: %v", doc)
	}
}

func TestPanelWhalenetAskNeedsBothEnds(t *testing.T) {
	f := fullWhalenetFixture()
	srv := f.server(t)
	defer srv.Close()
	if _, _, err := runWhaleACL(t, srv, "panel", "whalenet", "ask", "studio-01"); err == nil {
		t.Fatal("one argument must be a usage error")
	}
	if _, _, err := runWhaleACL(t, srv, "panel", "whalenet", "ask", " ", "db-02:22"); err == nil {
		t.Fatal("a blank source must be a usage error")
	}
	if len(f.bodies("acltest")) != 0 {
		t.Fatal("a malformed question reached the plane")
	}
}
