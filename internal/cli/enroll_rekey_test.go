// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// A host that re-uses an agent asks op:rekey for the agent's own key.

func failRekey(t *testing.T, err error) *int {
	t.Helper()
	calls := 0
	saved := enrollRekeyFn
	enrollRekeyFn = func(*client.Client, string) (string, error) {
		calls++
		return "", err
	}
	t.Cleanup(func() { enrollRekeyFn = saved })
	return &calls
}

func rekeyHostKey(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(client.DefaultKeyFile())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// The host name rung re-uses the agent already registered under it. That agent's key was
// shown once, long ago, so the host asks for a fresh one and keeps only that.
func TestEnrollRekey_ReusedAgentByHostNameStoresTheReissuedKey(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	seen := enrollRecording(t, []agentChoice{{name: "lab-01", addr: "2001:db8:9::1ab", id: "agent-a1"}})
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	if registered(*seen) {
		t.Fatalf("the agent under this name must be re-used, not minted again; ops %v", opsSeen(*seen))
	}
	body, ok := bodyForOp(*seen, "rekey")
	if !ok || !strings.Contains(body, "2001:db8:9::1ab") {
		t.Fatalf("op:rekey must be asked for the re-used /128; ops %v body %q", opsSeen(*seen), body)
	}
	if rekeyHostKey(t) != "whisper_live_rekeyed" || !res.hostKey.rekeyed || !res.hostKey.stored {
		t.Fatalf("the host must hold the reissued agent key and nothing else, got %q %+v", rekeyHostKey(t), res.hostKey)
	}
	if heldAgentKey(client.DefaultKeyFile()) != res.agent {
		t.Fatal("the reissued key must be recorded as the agent's own")
	}
}

// An older server (or any refusal) leaves the host keyless: the account key goes,
// the host does not report, and one line says what happened and what to do.
func TestEnrollRekey_RekeyFailureFallsBackToKeylessWithOneLine(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	enrollRecording(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	// the old release: no agent key kept, the account key in the key file
	_ = os.Remove(agentKeyFilePath(filepath.Dir(client.DefaultKeyFile())))
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	calls := failRekey(t, errors.New(`400 BAD_REQUEST: unknown_op "rekey"`))

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatalf("a failed reissue must never fail the bind: %v", err)
	}
	if *calls != 1 {
		t.Fatalf("op:rekey must be asked once, got %d", *calls)
	}
	if exists(client.DefaultKeyFile()) || !res.hostKey.removed || res.hostKey.stored {
		t.Fatalf("the account key must still be removed and nothing stored, got %+v", res.hostKey)
	}
	var buf bytes.Buffer
	writeHostKeyNote(&buf, res.agent, res.hostKey)
	out := buf.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, "could not reissue") ||
		!strings.Contains(out, "does not offer op:rekey") || !strings.Contains(out, "does not report") {
		t.Fatalf("want one clear line, got %q", out)
	}
}

// A reissue ends the key of every other host that runs this agent, so both lines say it.
func TestAReissueSaysWhatItDoesToAnotherHost(t *testing.T) {
	for _, shared := range []bool{true, false} {
		var buf bytes.Buffer
		writeHostKeyNote(&buf, "ag_1", hostKeyOutcome{path: "/k", stored: true, rekeyed: true, shared: shared})
		if out := buf.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "another host with this agent loses its connection") {
			t.Fatalf("shared=%v: %q", shared, out)
		}
	}
}

// The forced re-bind path with a failed reissue still binds, keyless.
func TestEnrollRekey_ReusedAgentRekeyFailureStillBinds(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	enrollRecording(t, []agentChoice{{name: "lab-01", addr: "2001:db8:9::1ab", id: "agent-a1"}})
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	failRekey(t, errors.New("403 FORBIDDEN: another account's agent"))

	res, err := runEnroll("", true)
	if err != nil {
		t.Fatalf("a failed reissue must never fail the bind: %v", err)
	}
	if res.addr != "2001:db8:9::1ab" || res.hostKey.stored || !res.hostKey.removed || res.hostKey.rekeyFailed == "" {
		t.Fatalf("want bound, keyless, with the reason kept, got %+v", res.hostKey)
	}
	if exists(client.DefaultKeyFile()) {
		t.Fatal("the account key must not stay on the host")
	}
}

// A host that already holds its agent's own key asks one thing on a re-run: whether that key still works.
func TestEnrollRekey_HostHoldingItsAgentKeyAsksForNothing(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	seen := enrollRecording(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	*seen = nil
	asked := withAgentKeyAnswer(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 0 || len(*asked) != 1 {
		t.Fatalf("a host holding its agent key asks only whether it works; ops %v, asked %v", opsSeen(*seen), *asked)
	}
	if rekeyHostKey(t) != "whisper_live_oncekey" {
		t.Fatalf("the agent key must be untouched, got %q", rekeyHostKey(t))
	}
}

// A person's own profile re-using an agent keeps its login key and asks for no agent key.
func TestEnrollRekey_PersonalProfileNeverAsksForAnAgentKey(t *testing.T) {
	testenv.HermeticHome(t)
	withHostname(t, "laptop")
	seen := enrollRecording(t, []agentChoice{{name: "laptop", addr: "2001:db8:9::1a", id: "agent-a2"}})
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := bodyForOp(*seen, "rekey"); ok {
		t.Fatalf("a person's own profile must not ask op:rekey; ops %v", opsSeen(*seen))
	}
	if rekeyHostKey(t) != "whisper_live_test" {
		t.Fatalf("a person's login key must be left alone, got %q", rekeyHostKey(t))
	}
}

// A host already left keyless gets its key on the next enroll too: the bind key it
// resolves (here the flag; in the field the invoking user's under sudo) asks for it.
func TestEnrollRekey_KeylessBoundHostGetsItsKeyOnReEnroll(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	seen := enrollRecording(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(client.DefaultKeyFile())
	_ = os.Remove(agentKeyFilePath(filepath.Dir(client.DefaultKeyFile())))
	*seen = nil

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bodyForOp(*seen, "rekey"); !ok || rekeyHostKey(t) != "whisper_live_rekeyed" || !res.hostKey.rekeyed {
		t.Fatalf("a keyless bound host must get its agent key back; ops %v key %q", opsSeen(*seen), rekeyHostKey(t))
	}
}

// The connection service connects with the profile's key: that file is not the sensor's, so
// no key is reissued for it (the old agent key keeps working wherever it is), and nothing changes.
func TestEnrollRekey_KeySharedWithTheConnectionIsNotReissued(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	seen := enrollRecording(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(agentKeyFilePath(filepath.Dir(client.DefaultKeyFile())))
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	withConnectionSharing(t, true)
	*seen = nil

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 0 || res.hostKey.rekeyed || res.hostKey.rekeyFailed != "" {
		t.Fatalf("a key the connection uses must not be reissued; ops %v %+v", opsSeen(*seen), res.hostKey)
	}
	if keyAt(client.DefaultKeyFile()) != "whisper_live_test" {
		t.Fatal("the connection service's key must be left alone")
	}
}

// A reissued key is kept beside the marker as the agent's, so a later settle (service install,
// adopt) promotes the same key and a second re-run asks for nothing.
func TestEnrollRekey_ReissuedKeyIsKeptBesideTheMarker(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	seen := enrollRecording(t, nil)
	first, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(agentKeyFilePath(filepath.Dir(client.DefaultKeyFile())))
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	agent, key, ok := readAgentKey(filepath.Dir(client.DefaultKeyFile()))
	if !ok || agent != first.agent || key != "whisper_live_rekeyed" {
		t.Fatalf("want the reissued key kept for %q, got %q %q %v", first.agent, agent, key, ok)
	}
	*seen = nil
	withAgentKeyAnswer(t, nil)
	if _, err := runEnroll("", false); err != nil || len(*seen) != 0 {
		t.Fatalf("a second re-run must ask nothing; ops %v %v", opsSeen(*seen), err)
	}
}

// What an older server answers is said plainly, and a long reply is cut to one line.
func TestEnrollRekey_RekeyFailureReasonIsShort(t *testing.T) {
	if got := rekeyFailureReason(errors.New("UNKNOWN_OP: op 'rekey'")); !strings.Contains(got, "does not offer") {
		t.Fatalf("got %q", got)
	}
	long := rekeyFailureReason(errors.New(strings.Repeat("x", 400) + "\nsecond line"))
	if strings.Contains(long, "\n") || len(long) > 170 {
		t.Fatalf("want one short line, got %d chars", len(long))
	}
}

// The profile's key is the agent's own, but the file that records it as the agent's is gone, so
// enroll cannot tell. op:rekey refuses that key as REKEY_OWNER_ONLY; enroll then asks with the
// next key it has (here the invoking user's account key) instead of stopping at the refusal.
func TestEnrollRekey_AnAgentKeyRefusedAsOwnerOnlyFallsThroughToTheAccountKey(t *testing.T) {
	home := testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	enrollRecording(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(agentKeyFilePath(filepath.Dir(client.DefaultKeyFile())))
	g.key = "" // no --key: the keys enroll finds are the profile's and the invoking user's
	account := filepath.Join(home, "invoker-key")
	writeKey(t, account, "whisper_live_test")
	savedInvoker := sudoInvokerKeyForFn
	sudoInvokerKeyForFn = func(identityTarget) (string, string, bool) { return "alice", account, true }
	t.Cleanup(func() { sudoInvokerKeyForFn = savedInvoker })
	var asked []string
	savedRekey := enrollRekeyFn
	enrollRekeyFn = func(c *client.Client, _ string) (string, error) {
		asked = append(asked, c.Credential().Value)
		if c.Credential().Value != "whisper_live_test" {
			return "", &client.ProblemError{Status: 403, Title: "REKEY_OWNER_ONLY",
				Detail: "only the account that owns an agent can reissue its key"}
		}
		return "whisper_live_rekeyed", nil
	}
	t.Cleanup(func() { enrollRekeyFn = savedRekey })

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || asked[0] != "whisper_live_oncekey" || asked[1] != "whisper_live_test" {
		t.Fatalf("want the profile's key refused, then the account key asked; asked %v", asked)
	}
	if keyAt(client.DefaultKeyFile()) != "whisper_live_rekeyed" || !res.hostKey.rekeyed {
		t.Fatalf("the host must hold the reissued key, got %q %+v", keyAt(client.DefaultKeyFile()), res.hostKey)
	}
}

// Any other refusal is the answer: the next key is not tried.
func TestEnrollRekey_AnyOtherRefusalStopsAtTheFirstKey(t *testing.T) {
	calls := 0
	saved := enrollRekeyFn
	enrollRekeyFn = func(*client.Client, string) (string, error) {
		calls++
		return "", &client.ProblemError{Status: 403, Title: "FORBIDDEN", Detail: "another account's agent"}
	}
	t.Cleanup(func() { enrollRekeyFn = saved })
	a := client.New(client.Config{Cred: client.Credential{Value: "whisper_live_a"}})
	b := client.New(client.Config{Cred: client.Credential{Value: "whisper_live_b"}})
	if key, failed := reissueAgentKeyFrom([]*client.Client{a, b}, "2001:db8:9::1", "agent-a1"); key != "" ||
		failed == "" || calls != 1 {
		t.Fatalf("want one call and its refusal, got %q %q after %d calls", key, failed, calls)
	}
}

// A superseded agent key whose record was lost is refused as unknown (401), and an agent key
// that lacks the scope is refused for the scope; both are the wrong key, so the next key is
// asked. Another account's agent, an unknown agent and an outage are the answer.
func TestEnrollRekey_WrongKeyRefusalsFallThroughAndAgentRefusalsDoNot(t *testing.T) {
	wrongKey := []error{
		&client.ProblemError{Status: 401, Title: "UNAUTHORIZED", Detail: "unknown API key"},
		&client.ProblemError{Status: 403, Title: "AGENT_OWNER_ONLY", Detail: "an agent key cannot govern"},
		&client.ProblemError{Status: 403, Title: "FORBIDDEN_SCOPE", Detail: "Missing required scope: admin:dns"},
		&client.ProblemError{Status: 403, Title: "DEVICE_RESOLVE_ONLY", Detail: "a device key only resolves"},
		&client.ProblemError{Status: 403, Title: "REKEY_OWNER_ONLY", Detail: "only the account"},
	}
	theAnswer := []error{
		&client.ProblemError{Status: 403, Title: "FORBIDDEN", Detail: "'agent-a1' is another account's agent"},
		&client.ProblemError{Status: 404, Title: "NOT_FOUND", Detail: "no agent"},
		&client.ProblemError{Status: 503, Title: "REKEY_UNAVAILABLE", Detail: "retry"},
	}
	a := client.New(client.Config{Cred: client.Credential{Value: "whisper_live_a"}})
	b := client.New(client.Config{Cred: client.Credential{Value: "whisper_live_b"}})
	for _, tc := range []struct {
		errs      []error
		wantCalls int
	}{{wrongKey, 2}, {theAnswer, 1}} {
		for _, first := range tc.errs {
			calls := 0
			saved := enrollRekeyFn
			enrollRekeyFn = func(c *client.Client, _ string) (string, error) {
				calls++
				if c.Credential().Value == "whisper_live_a" {
					return "", first
				}
				return "whisper_live_rekeyed", nil
			}
			key, _ := reissueAgentKeyFrom([]*client.Client{a, b}, "2001:db8:9::1", "agent-a1")
			enrollRekeyFn = saved
			if calls != tc.wantCalls || (tc.wantCalls == 2) != (key == "whisper_live_rekeyed") {
				t.Fatalf("%v: want %d call(s), got %d and key %q", first, tc.wantCalls, calls, key)
			}
		}
	}
}
