// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// The agent was enrolled on another host too, which reissued its key: the one kept here is dead.

const deadKey = "whisper_live_dead"

// deadKeyHost is a bound host whose two services read one key file, holding an agent key that
// gets kept as its answer; every other key answers.
func deadKeyHost(t *testing.T, kept error) (keyPath string, seen *[]recordedCall) {
	t.Helper()
	testenv.HermeticHome(t)
	withServiceContext(t, rootWithSensor())
	withConnectionSharing(t, true)
	withConnectionRunning(t, true, "")
	withHostname(t, "lab-01")
	seen = enrollRecording(t, []agentChoice{{name: "lab-01", addr: sharedAddr, id: "ag_1"}})
	kp := client.DefaultKeyFile()
	if err := client.WriteServiceBoundFile(client.DefaultBoundFile(), "existing", mustAddr(sharedAddr), "lab-01", "ag_1"); err != nil {
		t.Fatal(err)
	}
	if err := saveAgentKey(filepath.Dir(kp), "ag_1", deadKey); err != nil {
		t.Fatal(err)
	}
	writeKey(t, kp, deadKey)
	saved := agentKeyAnswersFn
	agentKeyAnswersFn = func(_, _, key string) error {
		if key == deadKey {
			return kept
		}
		return nil
	}
	t.Cleanup(func() { agentKeyAnswersFn = saved })
	return kp, seen
}

func TestDeadKey_EnrollGivesTheHostANewKey(t *testing.T) {
	for name, force := range map[string]bool{"enroll": false, "enroll --force": true} {
		t.Run(name, func(t *testing.T) {
			kp, seen := deadKeyHost(t, &client.ProblemError{Status: 401, Title: "UNAUTHORIZED"})
			res, err := runEnroll("", force)
			if err != nil {
				t.Fatal(err)
			}
			if registered(*seen) {
				t.Fatalf("the same agent, never a second one; ops %v", opsSeen(*seen))
			}
			if keyAt(kp) != "whisper_live_rekeyed" || heldAgentKey(kp) != "ag_1" || !res.hostKey.rekeyed || res.hostKey.dead {
				t.Fatalf("a key the control plane no longer knows is replaced: key %q %+v", keyAt(kp), res.hostKey)
			}
			var buf bytes.Buffer
			writeHostKeyNote(&buf, res.agent, res.hostKey)
			if strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), "whisper service restart") {
				t.Fatalf("one line says how the running connection takes it: %q", buf.String())
			}
		})
	}
}

func TestDeadKey_NoAnswerIsNotADeadKey(t *testing.T) {
	for name, answer := range map[string]error{
		"works":     nil,
		"no reply":  errors.New("dial tcp: i/o timeout"),
		"an outage": &client.ProblemError{Status: 503, Title: "UNAVAILABLE"},
		"not found": &client.ProblemError{Status: 404, Title: "NOT_FOUND"},
	} {
		t.Run(name, func(t *testing.T) {
			kp, seen := deadKeyHost(t, answer)
			res, err := runEnroll("", false)
			if err != nil || !res.already {
				t.Fatalf("still bound: %+v %v", res, err)
			}
			if len(*seen) != 0 || keyAt(kp) != deadKey || res.hostKey.dead {
				t.Fatalf("only a 401 ends the kept key; ops %v key %q %+v", opsSeen(*seen), keyAt(kp), res.hostKey)
			}
		})
	}
}

func TestDeadKey_WithNoAccountKeyTheHostSaysWhatToRun(t *testing.T) {
	kp, _ := deadKeyHost(t, &client.ProblemError{Status: 401, Title: "UNAUTHORIZED"})
	failRekey(t, &client.ProblemError{Status: 401, Title: "UNAUTHORIZED", Detail: "unknown API key"})
	res, err := runEnroll("", false)
	if err != nil || !res.already || !res.hostKey.dead || keyAt(kp) != deadKey {
		t.Fatalf("bound, and the dead key is reported: %+v %v", res, err)
	}
	var buf bytes.Buffer
	writeHostKeyNote(&buf, res.agent, res.hostKey)
	if strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), "no longer works") ||
		!strings.Contains(buf.String(), "run 'whisper login', then 'sudo whisper enroll',") ||
		hostKeyWord(res.hostKey) != "dead" {
		t.Fatalf("want one line with the two steps, got %q", buf.String())
	}
	// On a Mac the line also says "--keychain", which carries no key.
	if strings.Contains(strings.ReplaceAll(buf.String(), "--keychain", ""), "--key") {
		t.Fatalf("an account key does not belong on a command line: %q", buf.String())
	}
}

// The two steps that line names: a login as yourself, then a sudo enroll that finds that key.
func TestDeadKey_ALoginThenASudoEnrollGivesTheHostANewKey(t *testing.T) {
	kp, _ := deadKeyHost(t, &client.ProblemError{Status: 401, Title: "UNAUTHORIZED"})
	g.key = "" // nothing on the command line
	login := filepath.Join(t.TempDir(), "key")
	writeKey(t, login, "whisper_live_account")
	savedInvoker, savedRekey := sudoInvokerKeyForFn, enrollRekeyFn
	t.Cleanup(func() { sudoInvokerKeyForFn, enrollRekeyFn = savedInvoker, savedRekey })
	sudoInvokerKeyForFn = func(identityTarget) (string, string, bool) { return "ada", login, true }
	enrollRekeyFn = func(c *client.Client, _ string) (string, error) {
		if c.Credential().Value != "whisper_live_account" {
			return "", &client.ProblemError{Status: 401, Title: "UNAUTHORIZED"}
		}
		return "whisper_live_rekeyed", nil
	}
	res, err := runEnroll("", false)
	if err != nil || res.hostKey.dead || !res.hostKey.rekeyed || keyAt(kp) != "whisper_live_rekeyed" {
		t.Fatalf("the host has a working key of its own: key %q %+v %v", keyAt(kp), res.hostKey, err)
	}
}

// The same two steps where sudo keeps the person's HOME, as macOS does: this process is not in the
// service's own context, so the login's key is found by the ordinary ladder and the new key goes to
// the service's profile.
func TestDeadKey_ALoginThenASudoEnrollThatKeepsHOMEGivesTheHostANewKey(t *testing.T) {
	deadKeyHost(t, &client.ProblemError{Status: 401, Title: "UNAUTHORIZED"})
	dir := filepath.Join(t.TempDir(), "root", ".config", "whisper")
	withServiceContext(t, serviceIdentityContext{Installed: true, Service: "whisper-sensor", Account: "root",
		Dir: dir, Elevated: true, CanRead: true, Reach: "sudo ", Sensor: true})
	if err := client.WriteServiceBoundFile(filepath.Join(dir, "bound"), "existing", mustAddr(sharedAddr), "lab-01", "ag_1"); err != nil {
		t.Fatal(err)
	}
	if err := saveAgentKey(dir, "ag_1", deadKey); err != nil {
		t.Fatal(err)
	}
	service, own := filepath.Join(dir, "key"), client.DefaultKeyFile()
	writeKey(t, service, deadKey)
	g.key = "" // nothing on the command line
	writeKey(t, own, "whisper_live_account")
	savedRekey := enrollRekeyFn
	t.Cleanup(func() { enrollRekeyFn = savedRekey })
	enrollRekeyFn = func(c *client.Client, _ string) (string, error) {
		if c.Credential().Value != "whisper_live_account" {
			return "", &client.ProblemError{Status: 401, Title: "UNAUTHORIZED"}
		}
		return "whisper_live_rekeyed", nil
	}
	res, err := runEnroll("", false)
	if err != nil || res.hostKey.dead || !res.hostKey.rekeyed || keyAt(service) != "whisper_live_rekeyed" {
		t.Fatalf("the service has a working key of its own: key %q %+v %v", keyAt(service), res.hostKey, err)
	}
	if keyAt(own) != "whisper_live_account" {
		t.Fatalf("the person's login is theirs and stays, got %q", keyAt(own))
	}
}

// A key kept in the login keychain leaves no file for the sudo step, so macOS says so.
func TestDeadKey_OnMacOSTheNoteSaysSudoCannotReadTheKeychain(t *testing.T) {
	for goos, want := range map[string]bool{"darwin": true, "linux": false} {
		withPasteGOOS(t, goos)
		var buf bytes.Buffer
		writeHostKeyNote(&buf, "ag_1", hostKeyOutcome{dead: true, path: "/k"})
		if got := strings.Contains(buf.String(), "without --keychain"); got != want ||
			strings.Count(buf.String(), "\n") != 1 {
			t.Errorf("%s: %q", goos, buf.String())
		}
	}
}
