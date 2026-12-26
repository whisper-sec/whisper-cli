// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

type channelCall struct {
	op   string
	args map[string]any
}

// onRuleChannel answers each call by its view or action.
func onRuleChannel(t *testing.T, answers map[string]*client.Envelope) *[]channelCall {
	t.Helper()
	saved := ruleChannelCall
	t.Cleanup(func() { ruleChannelCall = saved })
	var calls []channelCall
	ruleChannelCall = func(_ context.Context, op string, args map[string]any) (*client.Envelope, error) {
		calls = append(calls, channelCall{op, args})
		key, _ := args["view"].(string)
		if m, ok := args["rulepack"].(map[string]any); ok {
			key, _ = m["action"].(string)
		}
		env, ok := answers[key]
		if !ok {
			return nil, errors.New("RULES_DOWNGRADE: hosts never go back")
		}
		return env, nil
	}
	return &calls
}

func channelRows(items ...map[string]any) *client.Envelope {
	env := &client.Envelope{Ok: true, Status: 200, Result: &client.Result{Columns: []string{"kind", "item"}}}
	for _, it := range items {
		env.Result.Rows = append(env.Result.Rows, []any{"rulepack", it})
	}
	return env
}

func runRulePack(args ...string) (string, error) {
	cmd := newRulePackCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	err := cmd.Execute()
	return out.String(), err
}

func TestRulePackPublishSendsTheFileAsItIs(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pack.json")
	if err := os.WriteFile(file, []byte("{\"manifest\": \"x\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	head := map[string]any{"version": float64(1800000000), "epoch": float64(1), "key_id": "0011223344556677", "status": "published"}
	calls := onRuleChannel(t, map[string]*client.Envelope{"publish": channelRows(head)})
	out, err := runRulePack("publish", file)
	if err != nil || !strings.Contains(out, "published v1800000000 (epoch 1), signed by key 0011223344556677") {
		t.Fatalf("%v\n%s", err, out)
	}
	want := channelCall{"firewall", map[string]any{"rulepack": map[string]any{"action": "publish", "document": "{\"manifest\": \"x\"}\n"}}}
	if len(*calls) != 1 || !reflect.DeepEqual((*calls)[0], want) {
		t.Fatalf("sent %v", *calls)
	}
	onRuleChannel(t, nil)
	if _, err := runRulePack("publish", file); err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "never go back") {
		t.Fatalf("a refused publish: %v", err)
	}
}

func TestRulePackHostsFailsWhileOneIsBehind(t *testing.T) {
	head := channelRows(map[string]any{"version": float64(9), "epoch": float64(1), "key_id": "k"})
	ok := map[string]any{"address": "2001:db8::1", "agent": "a1", "state": "current", "due": true, "version": float64(9), "seen_ms": float64(1_800_000_000_000)}
	silent := map[string]any{"address": "2001:db8::2", "agent": "a2", "state": "never_reported", "due": false}
	behind := map[string]any{"address": "2001:db8::3", "agent": "a3", "state": "behind", "due": true, "version": float64(8)}
	onRuleChannel(t, map[string]*client.Envelope{"head": head, "hosts": channelRows(ok, silent, behind)})
	out, err := runRulePack("hosts")
	var code *exitCodeError
	if !errors.As(err, &code) || code.code != alertsExitGate || !strings.Contains(out, "never_reported") || !strings.Contains(out, "2027-01-15T08:00:00Z") ||
		!strings.Contains(err.Error(), "1 of 2 host(s)") {
		t.Fatalf("%v\n%s", err, out)
	}
	onRuleChannel(t, map[string]*client.Envelope{"head": head, "hosts": channelRows(ok, silent)})
	if out, err := runRulePack("hosts"); err != nil || !strings.Contains(out, "1 agent(s) never asked") {
		t.Fatalf("an agent without a sensor is not waited for: %v\n%s", err, out)
	}
	onRuleChannel(t, map[string]*client.Envelope{"head": head, "hosts": channelRows(silent)})
	if out, err := runRulePack("hosts"); !errors.As(err, &code) {
		t.Fatalf("no host has asked yet, so nothing has arrived: %v\n%s", err, out)
	}
	onRuleChannel(t, map[string]*client.Envelope{"head": channelRows(), "hosts": channelRows(silent)})
	if out, err := runRulePack("hosts"); err != nil || !strings.Contains(out, "no rule pack is published") {
		t.Fatalf("nothing published: %v\n%s", err, out)
	}
}
