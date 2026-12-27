// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The control plane reads at most 64 KiB of arguments out of a query's text, and a signed document is longer. Such a
// call carries them as a parameter; a short one stays as it was.
func TestLongArgumentsTravelAsAParameter(t *testing.T) {
	srv, reqs := deepenclient_server(t, 200, `{"columns":["op","ok","status","result","error","retry_after","elapsed_ms"],"rows":[["firewall",true,200,{"columns":[],"rows":[]},null,null,1]]}`)
	c := New(Config{ControlURL: srv.URL, Cred: Credential{Value: "k", Source: SourceFlag}})
	long := strings.Repeat("A\"'\\", 224<<10/4)
	for _, doc := range []string{"short", long} {
		if _, err := c.Agents(context.Background(), "firewall", map[string]any{"rulepack": map[string]any{"action": "publish", "document": doc}}); err != nil {
			t.Fatal(err)
		}
	}
	if len(*reqs) != 2 {
		t.Fatalf("%d requests", len(*reqs))
	}
	if b := (*reqs)[0].body; strings.Contains(b, "parameters") || !strings.Contains(b, "document") {
		t.Fatalf("the short call changed: %s", b)
	}
	var sent struct {
		Query      string `json:"query"`
		Parameters struct {
			P struct {
				Op   string `json:"op"`
				Args struct {
					Rulepack struct{ Action, Document string }
				} `json:"args"`
			} `json:"p"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal([]byte((*reqs)[1].body), &sent); err != nil {
		t.Fatal(err)
	}
	p := sent.Parameters.P
	if sent.Query != "CALL whisper.agents($p)" || p.Op != "firewall" || p.Args.Rulepack.Action != "publish" || p.Args.Rulepack.Document != long {
		t.Fatalf("sent %q, op %q, %d bytes of document", sent.Query, p.Op, len(p.Args.Rulepack.Document))
	}
}
