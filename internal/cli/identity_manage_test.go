// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/kel"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// fakeAccount is the control plane as the manage verbs see it: a list of live identities, and
// the writes rename and release make to it. Every call is recorded with its arguments.
type fakeAccount struct {
	t     *testing.T
	live  []map[string]any
	calls []string
	args  []map[string]any
	// refuse answers the named op with this error and changes nothing
	refuse map[string]error
	// lie keeps the list unchanged after a write (a read-back that does not agree)
	lie bool
	// listFailsAfterRelease: the account answers op:list until a release is accepted, then not
	listFailsAfterRelease bool
	released              bool
	// identity handles op:identity sub-ops other than release (the key-event fake)
	identity func(context.Context, *client.Client, string, map[string]any) (*client.Envelope, error)
}

func (f *fakeAccount) call(cx context.Context, c *client.Client, op string, args map[string]any) (*client.Envelope, error) {
	f.calls = append(f.calls, op)
	f.args = append(f.args, args)
	if err := f.refuse[op]; err != nil {
		return nil, err
	}
	switch op {
	case "list":
		if f.listFailsAfterRelease && f.released {
			return nil, &client.ProblemError{Status: 503, Title: "UNAVAILABLE", Detail: "down"}
		}
		cols := []string{"agent", "address", "fqdn", "label", "state"}
		var rows [][]any
		for _, m := range f.live {
			rows = append(rows, []any{m["agent"], m["address"], m["fqdn"], m["label"], "active"})
		}
		return &client.Envelope{Ok: true, Status: 200, Result: &client.Result{Columns: cols, Rows: rows}}, nil
	case "rename":
		addr, _ := args["address"].(string)
		label, _ := args["label"].(string)
		status := "renamed"
		for _, m := range f.live {
			if m["address"] == addr {
				if m["label"] == label {
					status = "unchanged"
				} else if !f.lie {
					m["label"] = label
				}
			}
		}
		return manageRow([]string{"agent", "address", "label", "status"}, []any{"a1", addr, label, status}), nil
	case "identity":
		if rel, _ := args["release"].(bool); rel {
			f.released = true
			addr, _ := args["address"].(string)
			if !f.lie {
				kept := f.live[:0]
				for _, m := range f.live {
					if m["address"] != addr {
						kept = append(kept, m)
					}
				}
				f.live = kept
			}
			return manageRow([]string{"address", "state"}, []any{addr, "released"}), nil
		}
		if f.identity != nil {
			return f.identity(cx, c, op, args)
		}
		// a hosted identity: no key events
		addr, _ := args["address"].(string)
		page := &kel.Page{Address: addr, FQDN: "mac.t1.agents.example", KeyChain: "hosted", AfterSeq: -1}
		return manageRow([]string{"address", "key_chain", "status", "next_after_seq", "bundle"},
			[]any{addr, "hosted", "history", nil, kel.PageJSON(page)}), nil
	}
	f.t.Fatalf("unexpected op %s", op)
	return nil, nil
}

func manageRow(cols []string, vals []any) *client.Envelope {
	return &client.Envelope{Ok: true, Status: 200, Result: &client.Result{Columns: cols, Rows: [][]any{vals}}}
}

func (f *fakeAccount) count(op string) int {
	n := 0
	for _, c := range f.calls {
		if c == op {
			n++
		}
	}
	return n
}

const (
	macAddr   = "2a04:2a01:9::abcd"
	otherAddr = "2a04:2a01:9::beef"
)

// manageWorld is a hermetic home with a fake key and a fake account holding this Mac's identity.
func manageWorld(t *testing.T) *fakeAccount {
	t.Helper()
	testenv.HermeticHome(t)
	t.Setenv("WHISPER_API_KEY", "whisper_test_not_a_key")
	f := &fakeAccount{t: t, refuse: map[string]error{}, live: []map[string]any{
		{"agent": "agent-a1", "address": macAddr, "fqdn": "mac-1.t1.agents.example", "label": "mac-1"},
		{"agent": "agent-a2", "address": otherAddr, "fqdn": "ci.t1.agents.example", "label": "ci"},
	}}
	saved := agentsCall
	agentsCall = f.call
	t.Cleanup(func() { agentsCall = saved })
	stubSessions(t)
	if err := client.SaveAgent("", macAddr); err != nil {
		t.Fatal(err)
	}
	return f
}

func stubEnroll(t *testing.T, fn func(name string, force bool) (enrollResult, error)) *[]bool {
	t.Helper()
	var forces []bool
	saved := manageEnroll
	manageEnroll = func(name string, force bool) (enrollResult, error) {
		forces = append(forces, force)
		return fn(name, force)
	}
	t.Cleanup(func() { manageEnroll = saved })
	return &forces
}

func TestRenameChangesTheLabelAndTheAccountShowsIt(t *testing.T) {
	f := manageWorld(t)
	r, err := runRename("", "studio-01")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "done" || !r.Agrees || r.Name != "studio-01" || r.PreviousName != "mac-1" || r.Address != macAddr {
		t.Fatalf("result %+v", r)
	}
	if r.ReadBack == nil || r.ReadBack.Label != "studio-01" {
		t.Fatalf("read-back %+v", r.ReadBack)
	}
	got := f.args[f.indexOf("rename")]
	if got["address"] != macAddr || got["label"] != "studio-01" || len(got) != 2 {
		t.Fatalf("op:rename was sent %v; it takes the address and the label, nothing else", got)
	}
	if finishManageQuiet(t, r) != nil {
		t.Fatal("a rename the account shows exits 0")
	}
}

func (f *fakeAccount) indexOf(op string) int {
	for i, c := range f.calls {
		if c == op {
			return i
		}
	}
	f.t.Fatalf("no %s call in %v", op, f.calls)
	return -1
}

func TestARenameTheAccountDoesNotShowIsNotSuccess(t *testing.T) {
	f := manageWorld(t)
	f.lie = true
	r, err := runRename("", "studio-01")
	if err != nil {
		t.Fatal(err)
	}
	if r.Agrees || r.Status != "unconfirmed" || r.ReadBack.Label != "mac-1" {
		t.Fatalf("a read-back with the old label must not agree: %+v", r)
	}
	if finishManageQuiet(t, r) == nil {
		t.Fatal("a rename the account does not show exits non-zero")
	}
}

func TestRenamingToTheCurrentNameIsUnchanged(t *testing.T) {
	manageWorld(t)
	r, _ := runRename("", "mac-1")
	if r.Status != "unchanged" || !r.Agrees {
		t.Fatalf("result %+v", r)
	}
}

func TestARefusedRenameCarriesTheServiceCodeAndChangesNothing(t *testing.T) {
	f := manageWorld(t)
	f.refuse["rename"] = &client.ProblemError{Status: 403, Title: "FORBIDDEN_SCOPE", Detail: "this key cannot rename"}
	r, err := runRename("", "studio-01")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "refused" || r.Code != "FORBIDDEN_SCOPE" || !strings.Contains(r.Message, "cannot rename") {
		t.Fatalf("result %+v", r)
	}
	if f.live[0]["label"] != "mac-1" {
		t.Fatal("a refused rename changed the label")
	}
	if finishManageQuiet(t, r) == nil {
		t.Fatal("a refusal exits non-zero")
	}
}

func TestRenameOfAnotherIdentityByNameOrAgentID(t *testing.T) {
	f := manageWorld(t)
	for _, sel := range []string{"ci", "agent-a2", "a2", "2A04:2A01:9:0::BEEF"} {
		r, err := runRename(sel, "ci-"+strings.ToLower(strings.ReplaceAll(sel, ":", "")))
		if err != nil || r.Address != otherAddr || !r.Agrees {
			t.Fatalf("selector %q: %+v %v", sel, r, err)
		}
	}
	_ = f
}

func TestRenameOfAnIdentityTheAccountDoesNotHoldIsNotFound(t *testing.T) {
	manageWorld(t)
	if _, err := runRename("2a04:2a01:9::dead", "x"); err == nil || !strings.Contains(err.Error(), "no live identity") {
		t.Fatalf("err %v", err)
	}
	if _, err := runRename("", " "); err == nil || !isUsageError(err) {
		t.Fatalf("a blank name is a usage error, got %v", err)
	}
}

func TestAHostWithNoIdentitySaysHowToMakeOne(t *testing.T) {
	manageWorld(t)
	_ = client.SaveAgent("", "")
	_, err := runRename("", "x")
	if err == nil || !strings.Contains(err.Error(), "whisper identity mint") {
		t.Fatalf("err %v", err)
	}
}

func TestReleaseActsOnlyWithYes(t *testing.T) {
	f := manageWorld(t)
	_, err := runRelease("", false)
	if err == nil || !isUsageError(err) || len(f.calls) != 0 {
		t.Fatalf("without --yes nothing is called: err %v calls %v", err, f.calls)
	}
}

func TestReleaseWithdrawsTheAddressAndClearsThePinThatNamedIt(t *testing.T) {
	f := manageWorld(t)
	r, err := runRelease("", true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "done" || !r.Agrees || r.ReadBack.Present || !r.PinCleared {
		t.Fatalf("result %+v", r)
	}
	got := f.args[f.indexOf("identity")]
	if got["release"] != true || got["address"] != macAddr {
		t.Fatalf("op:identity was sent %v", got)
	}
	if pin := client.ReadAgentFile(""); pin != "" {
		t.Fatalf("the saved agent still names the released identity: %q", pin)
	}
}

func TestReleaseOfAnotherIdentityLeavesThisHostsPin(t *testing.T) {
	manageWorld(t)
	r, _ := runRelease("ci", true)
	if !r.Agrees || r.PinCleared || client.ReadAgentFile("") != macAddr {
		t.Fatalf("the pin names another identity and stays: %+v", r)
	}
}

func TestAReleaseTheAccountStillShowsIsNotSuccessAndKeepsThePin(t *testing.T) {
	f := manageWorld(t)
	f.lie = true
	r, _ := runRelease("", true)
	if r.Agrees || r.Status != "unconfirmed" || !r.ReadBack.Present || r.PinCleared || client.ReadAgentFile("") != macAddr {
		t.Fatalf("result %+v", r)
	}
}

func TestAnAccountThatCannotBeReadIsNotReadAsReleased(t *testing.T) {
	f := manageWorld(t)
	f.listFailsAfterRelease = true
	r, err := runRelease("", true)
	if err != nil {
		t.Fatal(err)
	}
	if f.count("identity") != 1 || !f.released {
		t.Fatalf("setup: the release was sent and accepted: %v", f.calls)
	}
	if r.ReadBack == nil || r.ReadBack.Checked || r.ReadBack.Present || len(r.ReadBack.Errors) == 0 {
		t.Fatalf("an unread account is not checked: %+v", r.ReadBack)
	}
	if r.Agrees || r.Status != "unconfirmed" || r.PinCleared {
		t.Fatalf("a failed read never agrees and never clears the pin: %+v", r)
	}
	if client.ReadAgentFile("") != macAddr {
		t.Fatal("the saved agent was cleared on an unread account")
	}
	if finishManageQuiet(t, r) == nil {
		t.Fatal("an unconfirmed release exits non-zero")
	}
}

// stubSessions stands in this host's live sessions, by address.
func stubSessions(t *testing.T, addrs ...string) {
	t.Helper()
	prev := manageSessions
	t.Cleanup(func() { manageSessions = prev })
	manageSessions = func() []statusSession {
		var out []statusSession
		for _, a := range addrs {
			out = append(out, statusSession{Address: a})
		}
		return out
	}
}

func assertAmbiguous(t *testing.T, what string, r manageResult, err error, want ...string) {
	t.Helper()
	if err != nil {
		r = refusedResult(r.Action, err) // as finishManage renders it
	}
	if r.Status != "refused" || r.Code != "AMBIGUOUS_IDENTITY" {
		t.Fatalf("%s acted on one of several identities: %+v", what, r)
	}
	for _, w := range want {
		if !strings.Contains(r.Message, w) {
			t.Fatalf("%s: the refusal %q does not list %q", what, r.Message, w)
		}
	}
}

func noWrites(t *testing.T, f *fakeAccount) {
	t.Helper()
	for i, c := range f.calls {
		if c == "rename" || (c == "identity" && f.args[i]["release"] == true) {
			t.Fatalf("a write was sent: %v %v", c, f.args[i])
		}
	}
}

func TestTwoLiveSessionsAreNeverResolvedToTheFirst(t *testing.T) {
	f := manageWorld(t)
	_ = client.SaveAgent("", "")
	stubSessions(t, macAddr, otherAddr)
	enrolled := stubEnroll(t, func(string, bool) (enrollResult, error) { return enrollResult{}, nil })

	r, err := runRelease("", true)
	assertAmbiguous(t, "release", r, err, "whisper identity release --agent "+macAddr, "--agent "+otherAddr, "live session")
	r, err = runNewIdentity("", "studio-02", true)
	assertAmbiguous(t, "new", r, err, "whisper identity new --agent "+macAddr, "--agent "+otherAddr)
	r = runRotateCmd("")
	assertAmbiguous(t, "rotate --read-back", r, nil, "whisper identity rotate "+macAddr, "whisper identity rotate "+otherAddr)
	if _, err := rotateTarget(context.Background(), nil, ""); err == nil {
		t.Fatal("plain rotate picked one of two sessions")
	} else {
		assertAmbiguous(t, "rotate", manageResult{Action: "rotate"}, err, "whisper identity rotate "+otherAddr)
	}
	noWrites(t, f)
	if len(*enrolled) != 0 {
		t.Fatal("new bound a fresh identity while this host answered as two")
	}
	// naming one settles it
	if r, _ := runRelease(otherAddr, true); r.Status != "done" || r.Address != otherAddr {
		t.Fatalf("an explicit --agent acts: %+v", r)
	}
}

func TestASessionAndASavedAgentThatDisagreeAreRefused(t *testing.T) {
	f := manageWorld(t) // the saved agent is macAddr
	stubSessions(t, otherAddr)
	r, err := runRelease("", true)
	assertAmbiguous(t, "release", r, err, "--agent "+otherAddr+" (live session)", "--agent "+macAddr+" (saved agent)")
	r = runRotateCmd("")
	assertAmbiguous(t, "rotate --read-back", r, nil, "saved agent")
	_, err = rotateTarget(context.Background(), nil, "")
	assertAmbiguous(t, "rotate", manageResult{Action: "rotate"}, err, "live session")
	r, err = runNewIdentity("", "studio-02", true)
	assertAmbiguous(t, "new", r, err, "saved agent")
	noWrites(t, f)
}

func TestASessionAndASavedAgentThatNameOneIdentityAgree(t *testing.T) {
	manageWorld(t)
	_ = client.SaveAgent("", "mac-1") // the label, where the session has the address
	stubSessions(t, "2a04:2a01:0009:0::ABCD")
	r, err := runRelease("", true)
	if err != nil || r.Status != "done" || r.Address != macAddr || !r.Agrees {
		t.Fatalf("one identity under two spellings is one: %+v %v", r, err)
	}
}

func TestANewIdentityUnderANameAnotherIdentityHoldsIsRefused(t *testing.T) {
	f := manageWorld(t)
	enrolled := stubEnroll(t, func(string, bool) (enrollResult, error) {
		t.Fatal("new bound an identity under a name the account already holds")
		return enrollResult{}, nil
	})
	r, err := runNewIdentity("", "CI", true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "refused" || r.Code != "NAME_TAKEN" || !strings.Contains(r.Message, otherAddr) ||
		!strings.Contains(r.Message, "whisper identity mint") || !strings.Contains(r.Message, "different name") {
		t.Fatalf("result %+v", r)
	}
	if len(*enrolled) != 0 {
		t.Fatal("enroll ran")
	}
	noWrites(t, f)
}

func TestANewIdentityUnderTheOldNameOfARenamedIdentityIsRefused(t *testing.T) {
	f := manageWorld(t)
	f.live[1]["label"] = "build" // ci was renamed; its fqdn is still ci.t1.agents.example
	stubEnroll(t, func(string, bool) (enrollResult, error) {
		t.Fatal("new would rebind this host to the renamed identity")
		return enrollResult{}, nil
	})
	for _, name := range []string{"ci", "CI", "agent-a2"} {
		r, err := runNewIdentity("", name, true)
		if err != nil || r.Status != "refused" || r.Code != "NAME_TAKEN" || !strings.Contains(r.Message, otherAddr) {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
	}
	noWrites(t, f)
}

func TestAnAcceptedWriteTheAccountDoesNotShowIsUnconfirmed(t *testing.T) {
	f := manageWorld(t)
	f.lie = true
	rn, _ := runRename("", "studio-01")
	rl, _ := runRelease("ci", true)
	stubEnroll(t, func(string, bool) (enrollResult, error) {
		return enrollResult{addr: "2a04:2a01:9::77", name: "mac-2"}, nil
	})
	mt, _ := runMint("mac-2")
	nw, _ := runNewIdentity("", "studio-02", true)
	for _, r := range []manageResult{rn, rl, mt, nw} {
		if r.Status != "unconfirmed" || r.Agrees {
			t.Fatalf("%s: an accepted write the read-back does not show is unconfirmed, never done: %+v", r.Action, r)
		}
		if line := manageLine(r); !strings.Contains(line, r.Action+" sent, not confirmed") {
			t.Fatalf("%s: line %q", r.Action, line)
		}
		out := captureStdout(t, func() {
			g.jsonOut = true
			defer func() { g.jsonOut = false }()
			if finishManage(r, nil) == nil {
				t.Errorf("%s: an unconfirmed write exits non-zero", r.Action)
			}
		})
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil || doc["status"] != "unconfirmed" {
			t.Fatalf("%s: doc %q", r.Action, out)
		}
	}
}

func TestMintKeepsAnIdentityTheAccountStillHolds(t *testing.T) {
	f := manageWorld(t)
	forces := stubEnroll(t, func(string, bool) (enrollResult, error) {
		return enrollResult{addr: macAddr, name: "mac-1", agent: "agent-a1", already: true}, nil
	})
	r, err := runMint("")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "unchanged" || !r.Agrees || len(*forces) != 1 || (*forces)[0] {
		t.Fatalf("result %+v forces %v", r, *forces)
	}
	_ = f
}

func TestMintReplacesARecordedIdentityTheAccountNoLongerHolds(t *testing.T) {
	f := manageWorld(t)
	f.live = f.live[1:] // this Mac's identity was released elsewhere
	forces := stubEnroll(t, func(_ string, force bool) (enrollResult, error) {
		if !force {
			return enrollResult{addr: macAddr, name: "mac-1", already: true}, nil
		}
		f.live = append(f.live, map[string]any{"agent": "agent-a3", "address": "2a04:2a01:9::3", "label": "mac-1"})
		return enrollResult{addr: "2a04:2a01:9::3", name: "mac-1", agent: "agent-a3"}, nil
	})
	r, err := runMint("")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "done" || !r.Agrees || r.Address != "2a04:2a01:9::3" || r.PreviousAddress != macAddr {
		t.Fatalf("result %+v", r)
	}
	if len(*forces) != 2 || !(*forces)[1] {
		t.Fatalf("the second bind is forced: %v", *forces)
	}
}

func TestMintThatTheAccountDoesNotShowIsNotSuccess(t *testing.T) {
	manageWorld(t)
	stubEnroll(t, func(string, bool) (enrollResult, error) {
		return enrollResult{addr: "2a04:2a01:9::77", name: "mac-2"}, nil
	})
	r, _ := runMint("mac-2")
	if r.Status != "unconfirmed" || r.Agrees {
		t.Fatalf("result %+v", r)
	}
}

func TestNewIdentityNeedsANameAndYes(t *testing.T) {
	manageWorld(t)
	called := stubEnroll(t, func(string, bool) (enrollResult, error) { return enrollResult{}, nil })
	if _, err := runNewIdentity("", "", true); err == nil || !isUsageError(err) {
		t.Fatalf("no name: %v", err)
	}
	if _, err := runNewIdentity("", "mac-2", false); err == nil || !isUsageError(err) {
		t.Fatalf("no --yes: %v", err)
	}
	if len(*called) != 0 {
		t.Fatal("nothing is minted without a name and --yes")
	}
}

func TestNewIdentityUnderTheSameNameIsRefused(t *testing.T) {
	manageWorld(t)
	called := stubEnroll(t, func(string, bool) (enrollResult, error) { return enrollResult{}, nil })
	r, _ := runNewIdentity("", strings.ToUpper("mac-1"), true)
	if r.Status != "refused" || r.Code != "SAME_NAME" || len(*called) != 0 {
		t.Fatalf("result %+v", r)
	}
}

func TestNewIdentityIsForcedAndKeepsTheOldOneNamed(t *testing.T) {
	f := manageWorld(t)
	forces := stubEnroll(t, func(name string, force bool) (enrollResult, error) {
		f.live = append(f.live, map[string]any{"agent": "agent-a4", "address": "2a04:2a01:9::4", "label": name})
		return enrollResult{addr: "2a04:2a01:9::4", name: name, agent: "agent-a4"}, nil
	})
	r, err := runNewIdentity("", "studio-02", true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "done" || !r.Agrees || r.PreviousAddress != macAddr || r.PreviousName != "mac-1" || r.Name != "studio-02" {
		t.Fatalf("result %+v", r)
	}
	if len(*forces) != 1 || !(*forces)[0] {
		t.Fatalf("a new identity is a forced bind: %v", *forces)
	}
	if f.count("identity") != 1 { // the read-back's history read, never a release
		for i, c := range f.calls {
			if c == "identity" && f.args[i]["release"] == true {
				t.Fatal("a new identity never releases the old one")
			}
		}
	}
}

func TestANewIdentityTheKeyCannotHoldIsUnchangedAndSaysWhy(t *testing.T) {
	manageWorld(t)
	stubEnroll(t, func(string, bool) (enrollResult, error) {
		return enrollResult{addr: macAddr, name: "mac-1", mode: "identity"}, nil
	})
	r, _ := runNewIdentity("", "studio-02", true)
	if r.Status != "unchanged" || !strings.Contains(r.Message, "release it first") {
		t.Fatalf("result %+v", r)
	}
}

func TestMatchLiveNeverGuessesBetweenTwoLabels(t *testing.T) {
	live := []liveAgent{{agent: "a1", addr: macAddr, label: "box"}, {agent: "a2", addr: otherAddr, label: "BOX"}}
	if _, ok := matchLive(live, "box"); ok {
		t.Fatal("a label that names two identities names none")
	}
	if m, ok := matchLive(live, "2a04:2a01:0009:0000:0000:0000:0000:beef"); !ok || m.agent != "a2" {
		t.Fatal("an address matches in any spelling")
	}
	if _, ok := matchLive(live, "2a04:2a01:9::1"); ok {
		t.Fatal("an address never falls through to a label")
	}
}

// --- rotate --------------------------------------------------------------------------------------

func TestRotateReadBackShowsTheRotationLeafAndTheNewKey(t *testing.T) {
	f := manageWorld(t)
	k, _, next := heldIdentity(t, macAddr, false)
	f.identity = k.call
	agentsCall = f.call // heldIdentity installed the key-event fake alone; the account fronts it
	var verified []string
	saved := manageVerifyHistory
	manageVerifyHistory = func(_ context.Context, pages []*kel.Page, forTarget, _ string) *historyVerdict {
		verified = append(verified, forTarget)
		h := lastEventOf(pages)
		return &historyVerdict{Verified: true, Address: forTarget, Key: h.NewKey, FullyProven: true}
	}
	t.Cleanup(func() { manageVerifyHistory = saved })

	r := runRotateCmd("")
	if r.Status != "done" || !r.Agrees || r.Rotation == nil || r.Rotation.ToKey != next.Digest() {
		t.Fatalf("result %+v", r)
	}
	h := r.ReadBack.Head
	if h == nil || h.Kind != string(kel.ROT) || h.KeyDigest != next.Digest() || r.ReadBack.KeyChain != "committed" {
		t.Fatalf("the read-back head is the rotation: %+v", h)
	}
	if r.Rotation.FromKey == "" || r.Rotation.FromKey == r.Rotation.ToKey {
		t.Fatalf("the rotation names the key it left: %+v", r.Rotation)
	}
	if len(verified) != 1 || verified[0] != macAddr || r.ReadBack.History == nil || !r.ReadBack.History.Verified {
		t.Fatalf("the history is checked on this host, for this address: %v %+v", verified, r.ReadBack.History)
	}
	// the chain before the rotation is kept: the birth and the rotation are both in the history
	if len(k.links) != 2 || k.links[0].Event.Kind != kel.ICP || k.links[1].Event.Kind != kel.ROT {
		t.Fatalf("chain %v", k.links)
	}
}

func TestARotationWhoseHistoryDoesNotVerifyIsUnconfirmed(t *testing.T) {
	f := manageWorld(t)
	k, _, next := heldIdentity(t, macAddr, false)
	f.identity = k.call
	agentsCall = f.call
	saved := manageVerifyHistory
	manageVerifyHistory = func(_ context.Context, _ []*kel.Page, forTarget, _ string) *historyVerdict {
		return &historyVerdict{Verified: false, Address: forTarget, Reason: "the DNSSEC chain did not validate"}
	}
	t.Cleanup(func() { manageVerifyHistory = saved })
	r := runRotateCmd("")
	if r.ReadBack == nil || r.ReadBack.Head == nil || r.ReadBack.Head.KeyDigest != next.Digest() {
		t.Fatalf("setup: the account's history ends in the rotation: %+v", r.ReadBack)
	}
	if r.Agrees || r.Status != "unconfirmed" || !strings.Contains(r.Message, "unverified on this host") ||
		!strings.Contains(r.Message, "DNSSEC chain did not validate") {
		t.Fatalf("an unverified history is not a confirmed rotation: %+v", r)
	}
}

func lastEventOf(pages []*kel.Page) *kel.Event {
	e, _ := lastProvenEvent(pages)
	return e
}

func TestRotatingAHostedIdentityIsRefusedWithTheWayOut(t *testing.T) {
	manageWorld(t)
	custodyStore(t)
	r := runRotateCmd("")
	if r.Status != "refused" || r.Agrees {
		t.Fatalf("result %+v", r)
	}
	if !strings.Contains(r.Message, "rotate on the host") && r.Code != "KEY_CHAIN_HOSTED" {
		t.Fatalf("message %q code %q", r.Message, r.Code)
	}
}

// --- the document ---------------------------------------------------------------------------------

func TestTheDocumentIsEmittedOnRefusalToo(t *testing.T) {
	manageWorld(t)
	out := captureStdout(t, func() {
		g.jsonOut = true
		defer func() { g.jsonOut = false }()
		_ = finishManage(runRelease("", false))
	})
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not one JSON document: %q", out)
	}
	if doc["schema"] != float64(1) || doc["action"] != "release" || doc["status"] != "refused" || doc["code"] != "USAGE" {
		t.Fatalf("doc %v", doc)
	}
}

func finishManageQuiet(t *testing.T, r manageResult) error {
	t.Helper()
	var err error
	captureStdout(t, func() {
		g.jsonOut = true
		defer func() { g.jsonOut = false }()
		err = finishManage(r, nil)
	})
	return err
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	rp, wp, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = wp
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(rp)
		done <- string(b)
	}()
	fn()
	os.Stdout = saved
	_ = wp.Close()
	return <-done
}

var _ = netip.Addr{}
