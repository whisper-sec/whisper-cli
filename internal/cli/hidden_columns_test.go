// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

func TestAReplyOfAnUnexpectedShapeIsPrintedWithoutItsCredentials(t *testing.T) {
	var out bytes.Buffer
	renderRawResult(&out, &client.Result{
		Columns:   []string{"agent", "wireguard_config", "preshared_key"},
		Rows:      [][]any{{"a1", "SECRET-1", "SECRET-2"}},
		Sensitive: []string{"wireguard_config"},
	})
	if s := out.String(); strings.Contains(s, "SECRET") || !strings.Contains(s, "a1") || !strings.Contains(s, client.Hidden) {
		t.Fatalf("printed: %s", s)
	}
}

func TestTheQueryTableHidesCredentialsAndJSONKeepsThem(t *testing.T) {
	const body = `{"columns":["op","result"],"rows":[{"op":"connect","result":{"columns":["address","http_proxy"],` +
		`"rows":[["2001:db8::1","SECRET-1"]],"sensitive":["http_proxy"]}}]}`
	res, err := client.DecodeGraphResult([]byte(body), 200)
	if err != nil {
		t.Fatal(err)
	}
	was := g.jsonOut
	t.Cleanup(func() { g.jsonOut = was })

	g.jsonOut = false
	stdout, stderr := captureStd(t, func() { renderGraphResult(res) })
	if strings.Contains(stdout+stderr, "SECRET") || !strings.Contains(stdout, "2001:db8::1") {
		t.Fatalf("table: %s%s", stdout, stderr)
	}
	if !strings.Contains(stderr, "1 credential(s) hidden") || !strings.Contains(stderr, "--json") {
		t.Fatalf("the table does not say what it hid: %s", stderr)
	}
	g.jsonOut = true
	if stdout, _ = captureStd(t, func() { renderGraphResult(res) }); !strings.Contains(stdout, "SECRET-1") {
		t.Fatalf("--json is the answer as it came: %s", stdout)
	}
}

// A graph column is named by the query, so its name is the only sign of what the value is.
func TestTheQueryTableHidesAColumnNamedAsACredential(t *testing.T) {
	was := g.jsonOut
	t.Cleanup(func() { g.jsonOut = was })
	g.jsonOut = false
	for _, c := range []struct {
		name, body string
		hidden     int
	}{
		{"api_key", `{"columns":["agent","api_key"],"rows":[{"agent":"a1","api_key":"SECRET-1"}]}`, 1},
		{"apiKey, positional rows", `{"columns":["agent","apiKey"],"rows":[["a1","SECRET-1"]]}`, 1},
		{"no column list", `{"rows":[{"agent":"a1","preshared_key":"SECRET-1"}]}`, 1},
		{"a reply spread over its own columns", `{"columns":["columns","rows"],"rows":[{"columns":["agent","api_key"],"rows":[["a1","SECRET-1"]]}]}`, 1},
		{"a value beside such a reply", `{"columns":["columns","rows","api_key"],"rows":[{"columns":["agent"],"rows":[["a1"]],"api_key":"SECRET-1"}]}`, 1},
		{"an empty value", `{"columns":["agent","api_key"],"rows":[{"agent":"a1","api_key":""}]}`, 0},
		{"an ordinary word", `{"columns":["agent","token"],"rows":[{"agent":"a1","token":"noun"}]}`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := client.DecodeGraphResult([]byte(c.body), 200)
			if err != nil {
				t.Fatal(err)
			}
			stdout, stderr := captureStd(t, func() { renderGraphResult(res) })
			if strings.Contains(stdout+stderr, "SECRET") || !strings.Contains(stdout, "a1") {
				t.Fatalf("table: %s%s", stdout, stderr)
			}
			if said := strings.Contains(stderr, "1 credential(s) hidden"); said != (c.hidden == 1) {
				t.Fatalf("stderr: %s", stderr)
			}
			if c.name == "an ordinary word" && !strings.Contains(stdout, "noun") {
				t.Fatalf("an ordinary column is hidden: %s", stdout)
			}
		})
	}
}
