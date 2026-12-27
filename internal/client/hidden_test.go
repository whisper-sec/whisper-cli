// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMaskedHidesWhatTheReplyNamesAndWhatIsAlwaysASecret(t *testing.T) {
	r := &Result{
		Columns:   []string{"agent", "http_proxy", "preshared_key", "server_public_key", "psk"},
		Rows:      [][]any{{"a1", "SECRET-1", "SECRET-2", "public", ""}, {"a2", nil, "SECRET-3"}},
		Sensitive: []string{"http_proxy"},
	}
	m, n := r.Masked()
	out, _ := json.Marshal(m)
	if strings.Contains(string(out), "SECRET") {
		t.Fatalf("a credential is still there: %s", out)
	}
	if n != 3 {
		t.Fatalf("hidden = %d, want 3 (an empty or null cell hides nothing)", n)
	}
	for _, want := range []string{"a1", "a2", "public", Hidden} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("%q is gone: %s", want, out)
		}
	}
	if r.Rows[0][1] != "SECRET-1" {
		t.Fatal("the reply itself was changed")
	}
}

func TestMaskValueFindsAReplyInsideACell(t *testing.T) {
	const cell = `{"ok":true,"result":{"columns":["agent","connection_string","client_private_key","inner"],
	  "rows":[["a1","SECRET-1","SECRET-2",{"api_key":"SECRET-3","name":"n1"}]],"sensitive":["connection_string"]},"token":""}`
	var v any
	if err := json.Unmarshal([]byte(cell), &v); err != nil {
		t.Fatal(err)
	}
	m, n := MaskValue(v)
	out, _ := json.Marshal(m)
	if strings.Contains(string(out), "SECRET") || n != 3 {
		t.Fatalf("hidden = %d: %s", n, out)
	}
	if !strings.Contains(string(out), `"n1"`) || !strings.Contains(string(out), `"a1"`) {
		t.Fatalf("more than the credentials is gone: %s", out)
	}
}

func TestMaskValueReadsATableWhoseRowsAreObjects(t *testing.T) {
	const cell = `{"columns":["agent","doh_url","token"],"sensitive":["doh_url"],
	  "rows":[{"agent":"a1","doh_url":"SECRET-1","token":"SECRET-2"},{"agent":"a2","doh_url":null,"token":""}]}`
	var v any
	if err := json.Unmarshal([]byte(cell), &v); err != nil {
		t.Fatal(err)
	}
	m, n := MaskValue(v)
	out, _ := json.Marshal(m)
	if strings.Contains(string(out), "SECRET") || n != 2 {
		t.Fatalf("hidden = %d: %s", n, out)
	}
	if !strings.Contains(string(out), `"a1"`) || !strings.Contains(string(out), `"a2"`) {
		t.Fatalf("more than the credentials is gone: %s", out)
	}
}

func TestASecretNameIsHiddenInEverySpelling(t *testing.T) {
	r := &Result{Sensitive: []string{"doh_url"}}
	for _, c := range []string{"apiKey", "API_KEY", "api-key", "refreshToken", "passphrase", "presharedKey", "dohUrl"} {
		if !r.IsHidden(c) {
			t.Errorf("%s is shown", c)
		}
	}
	for _, c := range []string{"server_public_key", "credential_hint", "key", "tokens_used"} {
		if r.IsHidden(c) {
			t.Errorf("%s is hidden", c)
		}
	}
	m, n := MaskValue(map[string]any{"access_token": "S", "clientSecret": "S", "session_token": "S",
		"wireguard_config": "S", "password": "S", "name": "n1"})
	if n != 5 || m.(map[string]any)["name"] != "n1" {
		t.Fatalf("hidden = %d: %v", n, m)
	}
}

func TestMaskValueLeavesOtherAnswersAlone(t *testing.T) {
	for _, s := range []string{`{"columns":["n"],"rows":[["x"]]}`, `{"columns":"odd","rows":3}`, `[1,"a",null]`,
		`{"key":"policy.mode","value":"block","token":"word"}`, `"text"`} {
		var v any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatal(err)
		}
		before, _ := json.Marshal(v)
		m, n := MaskValue(v)
		after, _ := json.Marshal(m)
		if n != 0 || string(before) != string(after) {
			t.Fatalf("%s became %s (%d hidden)", before, after, n)
		}
	}
}

func TestTheReplysSensitiveListIsDecoded(t *testing.T) {
	env, err := DecodeEnvelope([]byte(`{"ok":true,"status":200,"result":{"columns":["doh_url"],"rows":[["x"]],"sensitive":["doh_url"]}}`), 200)
	if err != nil || env.Result == nil || !env.Result.IsHidden("doh_url") {
		t.Fatalf("sensitive was lost: %+v, %v", env, err)
	}
}
