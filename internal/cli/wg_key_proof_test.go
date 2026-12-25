// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

func wgProofKeys(t *testing.T) *connectKeys {
	t.Helper()
	kp, err := wgtun.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return &connectKeys{wg: &kp}
}

func refusal4366(title, detail string) *client.Envelope {
	return &client.Envelope{Ok: false, Status: 400, Err: &client.ProblemError{Status: 400, Title: title, Detail: detail}}
}

// answers4366 makes the service answer each connect in turn and records whether each carried a proof.
func answers4366(t *testing.T, answers ...*client.Envelope) *[]bool {
	t.Helper()
	saved := connectOnce
	t.Cleanup(func() { connectOnce = saved })
	var proved []bool
	connectOnce = func(_ context.Context, _ *client.Client, args map[string]any) (*client.Envelope, error) {
		_, p := args["public_key_proof"]
		_, w := args["public_key_proof_window"]
		if p != w {
			t.Errorf("a proof goes with its window or not at all: %v", args)
		}
		proved = append(proved, p)
		if len(proved) > len(answers) {
			t.Fatalf("connect %d was not expected", len(proved))
		}
		return answers[len(proved)-1], nil
	}
	return &proved
}

func sameBools(got []bool, want ...bool) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestWgKeyProof_GoesWithTheHostsOwnKeyOnly(t *testing.T) {
	keys, now := wgProofKeys(t), time.Unix(1_781_700_123, 0)
	args := map[string]any{"public_key": keys.wg.PublicKeyBase64}
	proveWgKey(args, keys, "whisper_live_EXAMPLE", now)
	if args["public_key_proof"] == nil || args["public_key_proof_window"] != now.Unix()/300 {
		t.Fatalf("no proof for the host's own key: %v", args)
	}
	for name, c := range map[string]struct {
		args map[string]any
		keys *connectKeys
		key  string
	}{
		"no key pair":     {map[string]any{"public_key": "x", "public_key_proof": "old"}, &connectKeys{}, "k"},
		"no keys":         {map[string]any{"public_key_proof": "old"}, nil, "k"},
		"no public key":   {map[string]any{"public_key_proof": "old"}, keys, "k"},
		"another key":     {map[string]any{"public_key": wgProofKeys(t).wg.PublicKeyBase64}, keys, "k"},
		"no API key":      {map[string]any{"public_key": keys.wg.PublicKeyBase64}, keys, " "},
		"service too old": {map[string]any{"public_key": keys.wg.PublicKeyBase64}, &connectKeys{wg: keys.wg, wgProofUnread: true}, "k"},
	} {
		proveWgKey(c.args, c.keys, c.key, now)
		if c.args["public_key_proof"] != nil || c.args["public_key_proof_window"] != nil {
			t.Errorf("%s: a proof was sent: %v", name, c.args)
		}
	}
}

func TestWgKeyProof_AServiceOlderThanTheProofStillConnects(t *testing.T) {
	ok := &client.Envelope{Ok: true, Status: 200}
	proved := answers4366(t, refusal4366("BAD_ARGS", "op:connect does not read public_key_proof, public_key_proof_window"), ok, ok)
	keys := wgProofKeys(t)
	c := client.New(client.Config{Cred: client.Credential{Value: "whisper_live_EXAMPLE"}})
	args := map[string]any{"public_key": keys.wg.PublicKeyBase64}
	for i := 0; i < 2; i++ { // the connect, then a renewal that does not offer it again
		if _, err := connectWithSelfHeal(context.Background(), c, args, keys, tierWireGuard); err != nil {
			t.Fatalf("connect %d: %v", i, err)
		}
	}
	if !sameBools(*proved, true, false, false) {
		t.Fatalf("connects carrying a proof: %v", *proved)
	}
}

func TestWgKeyProof_AClockTooFarOffConnectsWithoutOne(t *testing.T) {
	proved := answers4366(t, refusal4366("WG_KEY_PROOF_INVALID", "public_key_proof_window is out of date"),
		&client.Envelope{Ok: true, Status: 200})
	keys := wgProofKeys(t)
	c := client.New(client.Config{Cred: client.Credential{Value: "whisper_live_EXAMPLE"}})
	args := map[string]any{"public_key": keys.wg.PublicKeyBase64}
	if _, err := connectWithSelfHeal(context.Background(), c, args, keys, tierWireGuard); err != nil {
		t.Fatal(err)
	}
	if !sameBools(*proved, true, false) || keys.wgProofUnread {
		t.Fatalf("carried a proof: %v, unread: %v", *proved, keys.wgProofUnread)
	}
}

func TestWgKeyProof_AnotherRefusalIsNotAnsweredByDroppingIt(t *testing.T) {
	proved := answers4366(t, refusal4366("BAD_ARGS", "label is too long"))
	keys := wgProofKeys(t)
	c := client.New(client.Config{Cred: client.Credential{Value: "whisper_live_EXAMPLE"}})
	args := map[string]any{"public_key": keys.wg.PublicKeyBase64}
	if _, err := connectWithSelfHeal(context.Background(), c, args, keys, tierWireGuard); err == nil {
		t.Fatal("the refusal stands")
	}
	if !sameBools(*proved, true) {
		t.Fatalf("one connect only: %v", *proved)
	}
}
