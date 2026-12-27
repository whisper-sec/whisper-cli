// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// caller_args_test.go holds that a write to an agent's policy or firewall carries what the
// caller gave and nothing else. Each write is compared whole, so an argument this client
// adds by itself fails here whatever its name is.

// sentQuery is the statement of one recorded call.
func sentQuery(t *testing.T, body string) string {
	t.Helper()
	var sent struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal([]byte(body), &sent); err != nil {
		t.Fatalf("not the {query} shape: %v", err)
	}
	return sent.Query
}

// policyQueries are the op:policy statements among the recorded calls, in order.
func policyQueries(t *testing.T, seen []recordedCall) []string {
	t.Helper()
	var out []string
	for _, c := range seen {
		if c.op == "policy" {
			out = append(out, sentQuery(t, c.body))
		}
	}
	return out
}

func TestAPolicyWriteCarriesOnlyWhatTheCallerGave(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
		want map[string]any
	}{
		{"block", []string{"--block", "bad.example"}, map[string]any{"block": []any{"bad.example"}}},
		{"every setter", []string{"--block", "bad.example", "--allow", "good.example", "--default", "deny",
			"--mode", "hybrid", "--retention", "30"},
			map[string]any{"block": []any{"bad.example"}, "allow": []any{"good.example"}, "default": "deny",
				"mode": "hybrid", "retention": 30}},
		{"an agent's own policy", []string{"--of-agent", "2001:db8::a1", "--default", "deny"},
			map[string]any{"of_agent": "2001:db8::a1", "default": "deny"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen, err := runPolicy(t, tc.argv...)
			if err != nil {
				t.Fatalf("policy %v: %v", tc.argv, err)
			}
			want := []string{client.BuildAgentsQuery("policy", tc.want)}
			if got := policyQueries(t, seen); !reflect.DeepEqual(got, want) {
				t.Fatalf("sent %q, want %q", got, want)
			}
		})
	}
}

func TestAPolicyWriteForOneAgentCarriesOnlyWhatTheCallerGave(t *testing.T) {
	var seen []recordedCall
	srv := recordingServer(t, nil, &seen)
	defer srv.Close()
	if _, _, err := runWhaleACL(t, srv, "policy", "--agent", "2001:db8::a1", "--block", "bad.example"); err != nil {
		t.Fatalf("policy --agent: %v", err)
	}
	want := []string{client.BuildAgentsQuery("policy",
		map[string]any{"address": "2001:db8::a1", "block": []any{"bad.example"}})}
	if got := policyQueries(t, seen); !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %q, want %q", got, want)
	}
}

func TestAFirewallWriteCarriesOnlyWhatTheCallerGave(t *testing.T) {
	f := &fwFixture{readCols: fwPublishedCols, readRows: fwPublishedRows}
	srv := f.server(t)
	defer srv.Close()
	if out, _, err := runFirewall(t, srv, fwAddr, "--publish", writeDraft(t, fwDraft)); err != nil {
		t.Fatalf("publish: %v\n%s", err, out)
	}
	want := []string{client.BuildAgentsQuery("firewall", map[string]any{"address": fwAddr, "default": "deny",
		"rules": []any{
			map[string]any{"action": "allow", "match": "host", "value": "API.example.com.", "port": 443},
			map[string]any{"action": "deny", "match": "cidr", "value": "10.0.0.0/8"},
			map[string]any{"action": "allow", "match": "port", "value": "53"},
		}})}
	if !reflect.DeepEqual(f.writes, want) {
		t.Fatalf("sent %q, want %q", f.writes, want)
	}
}

func TestAnApprovalCarriesOnlyWhatTheCallerGave(t *testing.T) {
	withFleet(t, joinPeers, nil)
	f := &joinFixture{receipt: receiptA1Admitted, policy: `["whale_approval","manual"]`}
	srv := f.server(t)
	defer srv.Close()
	if _, _, err := runJoin(t, srv, "whale", "approve", "agent-a1", "--reason", "known node"); err != nil {
		t.Fatalf("approve: %v", err)
	}
	want := client.BuildAgentsQuery("firewall", map[string]any{"agent": "agent-a1",
		"whale": map[string]any{"v": 1, "op": "approve", "reason": "known node"}})
	if got := f.query(t, "firewall"); got != want || f.count("firewall") != 1 {
		t.Fatalf("sent %d, the first %q, want one %q", f.count("firewall"), got, want)
	}
	if _, _, err := runJoin(t, srv, "whale", "approval", "manual"); err != nil {
		t.Fatalf("approval manual: %v", err)
	}
	want = client.BuildAgentsQuery("policy", map[string]any{"whale": map[string]any{"v": 1, "approval": "manual"}})
	if got := f.query(t, "policy"); got != want || f.count("policy") != 1 {
		t.Fatalf("sent %d, the first %q, want one %q", f.count("policy"), got, want)
	}
}

// The policy tool sends the three arguments it documents. One it does not document is dropped,
// never passed through.
func TestMCP_PolicySendsOnlyItsDocumentedArguments(t *testing.T) {
	var seen []recordedCall
	srv := recordingServer(t, nil, &seen)
	defer srv.Close()
	pinKeyState(t, "whisper_live_test", srv.URL)

	drive(t,
		callLine(1, "whisper_policy", `{"block":["bad.example"],"allow":["good.example"],"default":"deny"}`),
		callLine(2, "whisper_policy", `{"block":["bad.example"],"undocumented":true}`),
	)
	want := []string{
		client.BuildAgentsQuery("policy", map[string]any{"block": []any{"bad.example"}, "allow": []any{"good.example"}, "default": "deny"}),
		client.BuildAgentsQuery("policy", map[string]any{"block": []any{"bad.example"}}),
	}
	if got := policyQueries(t, seen); !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %q, want %q", got, want)
	}
}

// What the MCP tools offer: the policy tool has its three arguments, and every on/off argument
// of the whole catalogue is one of the three known here, so a new one is added on purpose.
func TestMCP_ToolSchemasOfferNoFurtherSwitch(t *testing.T) {
	pinKeyState(t, "whisper_live_test", "")
	r := drive(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	res, _ := r[0]["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	var switches []string
	policySeen := false
	for _, ti := range tools {
		tool, _ := ti.(map[string]any)
		name, _ := tool["name"].(string)
		schema, _ := tool["inputSchema"].(map[string]any)
		switches = append(switches, schemaSwitches(name, schema)...)
		if name != "whisper_policy" {
			continue
		}
		policySeen = true
		props, _ := schema["properties"].(map[string]any)
		var got []string
		for k := range props {
			got = append(got, k)
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, []string{"allow", "block", "default"}) {
			t.Errorf("whisper_policy offers %v", got)
		}
		if schema["additionalProperties"] != false {
			t.Error("whisper_policy must refuse an argument it does not name")
		}
	}
	if !policySeen {
		t.Fatal("whisper_policy is not in the listing")
	}
	sort.Strings(switches)
	want := []string{"text2cypher.execute", "text2cypher.fast", "whisper_register.with_key"}
	if !reflect.DeepEqual(switches, want) {
		t.Fatalf("on/off arguments offered: %v, want %v", switches, want)
	}
}

// schemaSwitches lists the boolean properties of a schema by path, nested objects and list items included.
func schemaSwitches(path string, schema map[string]any) []string {
	var out []string
	if schema["type"] == "boolean" {
		out = append(out, path)
	}
	props, _ := schema["properties"].(map[string]any)
	for name, p := range props {
		if m, ok := p.(map[string]any); ok {
			out = append(out, schemaSwitches(path+"."+name, m)...)
		}
	}
	if items, ok := schema["items"].(map[string]any); ok {
		out = append(out, schemaSwitches(path+"[]", items)...)
	}
	return out
}
