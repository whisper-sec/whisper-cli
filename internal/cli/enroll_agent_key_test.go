// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// A host keeps only its agent's own key. These rows drive the service context
// through its seam, never as real root.

// rootWithSensor is root's own shell on a host whose sensor runs as root and reads root's
// profile: the one-line installer's re-run, or `sudo -i whisper enroll`.
func rootWithSensor() serviceIdentityContext {
	return serviceIdentityContext{Installed: true, Service: "whisper-sensor", Account: "root",
		Self: true, Elevated: true, CanRead: true, Sensor: true}
}

func withConnectionSharing(t *testing.T, shares bool) {
	t.Helper()
	saved := connectionSharesKeyFn
	connectionSharesKeyFn = func(serviceIdentityContext, string) bool { return shares }
	t.Cleanup(func() { connectionSharesKeyFn = saved })
	withConnectionRunning(t, false, "its installed unit cannot be read")
}

// withConnectionRunning answers whether the connection service runs this host's agent.
func withConnectionRunning(t *testing.T, runs bool, why string) {
	t.Helper()
	saved := connectionRunsAgentFn
	connectionRunsAgentFn = func(string, string) (bool, string) { return runs, why }
	t.Cleanup(func() { connectionRunsAgentFn = saved })
}

func writeKey(t *testing.T, path, key string) {
	t.Helper()
	if err := client.SaveServiceKey(path, key); err != nil {
		t.Fatal(err)
	}
}

func keyAt(path string) string {
	k, _ := readKeyFile(path)
	return k
}

// The installer's re-run on a host whose sensor is installed: the account key goes, the
// minted agent key comes in, and the legacy mirror of the account key goes too.
func TestEnrollAgentKey_SensorProfileKeepsOnlyTheAgentKey(t *testing.T) {
	home := testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	enrollRecording(t, nil)
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	legacy := filepath.Join(home, ".config", "whisper-ns", "key")
	writeKey(t, legacy, "whisper_live_test")

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	if keyAt(client.DefaultKeyFile()) != "whisper_live_oncekey" {
		t.Fatalf("the sensor's key must be the agent's own, got %q", keyAt(client.DefaultKeyFile()))
	}
	if !res.hostKey.stored || heldAgentKey(client.DefaultKeyFile()) != res.agent {
		t.Fatalf("the key must read as agent %q's, got %+v", res.agent, res)
	}
	if exists(legacy) {
		t.Fatal("the installer's legacy mirror of the account key must go too")
	}
	if res.agentKey != "" {
		t.Fatal("the minted key must not be carried in the result after it is kept")
	}
}

// Root on a VPS or in a container with NO sensor installed is a
// person's own profile. Their login key stays; the agent key is kept beside the marker.
func TestEnrollAgentKey_RootWithoutASensorKeepsItsLoginKey(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, serviceIdentityContext{}) // nothing installed
	withHostname(t, "vps-01")
	enrollRecording(t, nil)
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	if keyAt(client.DefaultKeyFile()) != "whisper_live_test" {
		t.Fatalf("a person's login key must be left alone, got %q", keyAt(client.DefaultKeyFile()))
	}
	if res.hostKey != (hostKeyOutcome{}) {
		t.Fatalf("no sensor, so no settle: %+v", res.hostKey)
	}
	agent, key, ok := readAgentKey(filepath.Dir(client.DefaultBoundFile()))
	if !ok || agent != res.agent || key != "whisper_live_oncekey" {
		t.Fatalf("the minted key must be kept beside the marker for a later sensor install, got %q %q %v",
			agent, key, ok)
	}
}

// Only the connection service is installed: its key file is not the sensor's to change.
func TestEnrollAgentKey_ConnectionServiceOnlyIsLeftAlone(t *testing.T) {
	testenv.HermeticHome(t)
	ctx := rootWithSensor()
	ctx.Service, ctx.Sensor = "whisper-connect", false
	withServiceContext(t, ctx)
	withHostname(t, "lab-01")
	enrollRecording(t, nil)
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	if keyAt(client.DefaultKeyFile()) != "whisper_live_test" {
		t.Fatal("the connection service's key must be left alone")
	}
}

// The sensor and the connection service share root's profile: the connection connects with
// that key, so it stays, and one line says why.
func TestEnrollAgentKey_KeyTheConnectionServiceUsesStaysAndIsSaid(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withConnectionSharing(t, true)
	withHostname(t, "lab-01")
	enrollRecording(t, nil)
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")

	res, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	if keyAt(client.DefaultKeyFile()) != "whisper_live_test" || !res.hostKey.kept {
		t.Fatalf("the connection's key must stay, and say so: %+v", res.hostKey)
	}
	var buf bytes.Buffer
	writeHostKeyNote(&buf, res.agent, res.hostKey)
	if strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), "connection service") {
		t.Fatalf("want one line naming the connection service, got %q", buf.String())
	}
}

// A host enrolled before this release holds the account key. Its next enroll (the re-run
// every installer makes) asks op:rekey for its agent's own key with that account key, stores
// it in its place, and says so in one line.
func TestEnrollAgentKey_ReRunOnAnOldHostReplacesTheAccountKeyWithItsAgentKey(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	seen := enrollRecording(t, nil)
	first, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	// the old release: no agent key kept, the account key in the key file
	_ = os.Remove(agentKeyFilePath(filepath.Dir(client.DefaultKeyFile())))
	writeKey(t, client.DefaultKeyFile(), "whisper_live_test")
	*seen = nil

	res, err := runEnroll("", false)
	if err != nil || !res.already {
		t.Fatalf("want already bound, got %+v %v", res, err)
	}
	if ops := opsSeen(*seen); len(ops) != 1 || ops[0] != "rekey" {
		t.Fatalf("the re-run must ask op:rekey once and nothing else; ops %v", ops)
	}
	if body, _ := bodyForOp(*seen, "rekey"); !strings.Contains(body, first.addr) {
		t.Fatalf("op:rekey must name this host's /128 %s, got %q", first.addr, body)
	}
	if b, _ := os.ReadFile(client.DefaultKeyFile()); strings.TrimSpace(string(b)) != "whisper_live_rekeyed" {
		t.Fatalf("the host key must be the reissued agent key, got %q", b)
	}
	if !res.hostKey.stored || !res.hostKey.rekeyed || res.hostKey.removed ||
		heldAgentKey(client.DefaultKeyFile()) != first.agent {
		t.Fatalf("the reissued key must be held as agent %q's, got %+v", first.agent, res.hostKey)
	}
	var buf bytes.Buffer
	writeHostKeyNote(&buf, res.agent, res.hostKey)
	if strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), "reissued agent") {
		t.Fatalf("want one line saying so, got %q", buf.String())
	}
}

// The agent key a previous enroll kept survives every re-run.
func TestEnrollAgentKey_ReRunKeepsTheAgentKey(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withHostname(t, "lab-01")
	enrollRecording(t, nil)
	first, err := runEnroll("", false)
	if err != nil {
		t.Fatal(err)
	}
	res, err := runEnroll("", false)
	if err != nil || res.hostKey.removed || res.hostKey.stored {
		t.Fatalf("an agent key must never read as an account key: %+v %v", res.hostKey, err)
	}
	if heldAgentKey(client.DefaultKeyFile()) != first.agent {
		t.Fatal("the agent key must still be in place")
	}
}

// A login written over the agent key is an account key again; the kept agent key says so,
// and the next settle puts the agent key back.
func TestEnrollAgentKey_AKeyWrittenOverTheAgentKeyIsNotTheAgents(t *testing.T) {
	testenv.HermeticHome(t)
	kp := client.DefaultKeyFile()
	if err := saveAgentKey(filepath.Dir(kp), "ag_1", "whisper_live_agent"); err != nil {
		t.Fatal(err)
	}
	writeKey(t, kp, "whisper_live_agent")
	if heldAgentKey(kp) != "ag_1" {
		t.Fatal("the agent key must read as ag_1's")
	}
	writeKey(t, kp, "whisper_live_account")
	if heldAgentKey(kp) != "" {
		t.Fatal("a key written over the agent key must not read as the agent's")
	}
	o, err := settleHostKey(rootWithSensor(), kp, "ag_1", "")
	if err != nil || !o.stored || keyAt(kp) != "whisper_live_agent" {
		t.Fatalf("the agent key must replace the account key over it: %+v %v", o, err)
	}
}

// The copy of an account key that another one replaced goes with the account key, whether the agent's own key takes
// the place or the place stays empty. When it cannot be removed, the line says so and claims nothing else.
func TestEnrollAgentKey_ACopyOfAnAccountKeyIsNotKept(t *testing.T) {
	for name, tc := range map[string]struct {
		kept string // whose agent key the host holds
		sum  func(hostKeyOutcome) bool
	}{
		"the agent key goes in": {"ag_1", func(o hostKeyOutcome) bool { return o.stored }},
		"the account key goes":  {"ag_other", func(o hostKeyOutcome) bool { return o.removed }},
	} {
		for _, stuck := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stuck=%v", name, stuck), func(t *testing.T) {
				testenv.HermeticHome(t)
				kp := client.DefaultKeyFile()
				if err := saveAgentKey(filepath.Dir(kp), tc.kept, "whisper_live_agent"); err != nil {
					t.Fatal(err)
				}
				writeKey(t, kp, "whisper_live_account_b")
				old := client.ReplacedKeyFile(kp)
				if stuck { // a directory with something in it cannot be removed as a file
					writeKey(t, filepath.Join(old, "x"), "x")
				} else {
					writeKey(t, old, "whisper_live_account_a")
				}
				o, err := settleHostKey(rootWithSensor(), kp, "ag_1", "")
				if err != nil || !tc.sum(o) || exists(old) != stuck || (o.copyLeft != "") != stuck {
					t.Fatalf("%+v %v, the copy is there: %v", o, err, exists(old))
				}
				var buf strings.Builder
				writeHostKeyNote(&buf, "ag_1", o)
				said := buf.String()
				if strings.Contains(said, "still on this host, in "+old) != stuck ||
					stuck && strings.Contains(said, "not kept on the host") {
					t.Fatalf("the line says: %s", said)
				}
			})
		}
	}
}

// Another agent's key cannot report as this /128, so it does not stay beside this binding.
func TestEnrollAgentKey_AnotherAgentsKeyIsNotKeptForThisBinding(t *testing.T) {
	testenv.HermeticHome(t)
	kp := client.DefaultKeyFile()
	if err := saveAgentKey(filepath.Dir(kp), "ag_other", "whisper_live_other"); err != nil {
		t.Fatal(err)
	}
	writeKey(t, kp, "whisper_live_other")
	o, _ := settleHostKey(rootWithSensor(), kp, "ag_this", "")
	if !o.removed || exists(kp) {
		t.Fatalf("another agent's key must not stay beside this binding: %+v", o)
	}
}

// One file, written by rename. A leftover temp file never reads as the key, and a
// malformed file reads as none.
func TestEnrollAgentKey_TheAgentKeyFileIsOneAtomicFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(agentKeyFilePath(dir)+".tmp", []byte("ag_half\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := readAgentKey(dir); ok {
		t.Fatal("a temp file is not the agent key")
	}
	if err := saveAgentKey(dir, "ag_1", "whisper_live_k"); err != nil {
		t.Fatal(err)
	}
	if exists(agentKeyFilePath(dir) + ".tmp") {
		t.Fatal("the temp file must not outlive the rename")
	}
	if a, k, ok := readAgentKey(dir); !ok || a != "ag_1" || k != "whisper_live_k" {
		t.Fatalf("got %q %q %v", a, k, ok)
	}
	for _, bad := range [][2]string{{"", "k"}, {"a", ""}, {"a b", "k"}, {"a", "k\nx"}} {
		if err := saveAgentKey(dir, bad[0], bad[1]); err == nil {
			t.Errorf("saveAgentKey(%q, %q) must refuse", bad[0], bad[1])
		}
	}
	if err := os.WriteFile(agentKeyFilePath(dir), []byte("only-one-field\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := readAgentKey(dir); ok {
		t.Fatal("a malformed agent key file reads as none")
	}
}

// `service install --sensor` settles the key with no enroll in between (the RMM
// path): the kept agent key is promoted, and with none the account key is removed.
func TestServiceInstallAgentKey_SettlePromotesTheKeptAgentKey(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	kp := client.DefaultKeyFile()
	addr := mustAddr("2001:db8::beef")
	if err := client.WriteServiceBoundFile(client.DefaultBoundFile(), "register", addr, "lab", "ag_1"); err != nil {
		t.Fatal(err)
	}
	if err := saveAgentKey(filepath.Dir(kp), "ag_1", "whisper_live_agent"); err != nil {
		t.Fatal(err)
	}
	writeKey(t, kp, "whisper_live_account")
	if o := settleSensorKey(); !o.stored || keyAt(kp) != "whisper_live_agent" {
		t.Fatalf("want the agent key promoted, got %+v and %q", o, keyAt(kp))
	}
	if hostKeyWord(settleSensorKey()) != "" {
		t.Fatal("a second settle has nothing to do")
	}
}

func TestServiceInstallAgentKey_SettleRemovesAnAccountKeyWithNoAgentKey(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	kp := client.DefaultKeyFile()
	writeKey(t, kp, "whisper_live_account")
	if o := settleSensorKey(); !o.removed || exists(kp) || hostKeyWord(o) != "removed" {
		t.Fatalf("an RMM install that never enrolled must not leave the account key: %+v", o)
	}
}

func TestServiceInstallAgentKey_SettleDoesNothingWithoutAnInstalledSensor(t *testing.T) {
	testenv.HermeticHome(t)
	withServiceContext(t, serviceIdentityContext{})
	kp := client.DefaultKeyFile()
	writeKey(t, kp, "whisper_live_account")
	if o := settleSensorKey(); o != (hostKeyOutcome{}) || keyAt(kp) != "whisper_live_account" {
		t.Fatalf("no sensor, nothing touched: %+v", o)
	}
}
