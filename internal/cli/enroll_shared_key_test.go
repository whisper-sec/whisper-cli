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

// The connection service and the sensor read one key file. The agent's own key takes the
// account key's place there only when the connection is known to keep working on it.

func withAgentKeyAnswer(t *testing.T, err error) *[]string {
	t.Helper()
	var asked []string
	saved := agentKeyAnswersFn
	agentKeyAnswersFn = func(addr, agent, key string) error {
		asked = append(asked, addr+" "+agent+" "+key)
		return err
	}
	t.Cleanup(func() { agentKeyAnswersFn = saved })
	return &asked
}

// sharedHost is a host whose two services read one profile, holding the account key, with the
// agent's own key kept beside the marker.
func sharedHost(t *testing.T) (keyPath string) {
	t.Helper()
	testenv.HermeticHome(t)
	withConnectionSharing(t, true)
	kp := client.DefaultKeyFile()
	if err := saveAgentKey(filepath.Dir(kp), "ag_1", "whisper_live_agent"); err != nil {
		t.Fatal(err)
	}
	writeKey(t, kp, "whisper_live_account")
	return kp
}

const sharedAddr = "2a04:2a01:9::1"

func TestSharedKey3443_TheAgentKeyReplacesTheAccountKeyForBothServices(t *testing.T) {
	kp := sharedHost(t)
	withConnectionRunning(t, true, "")
	asked := withAgentKeyAnswer(t, nil)
	o, err := settleHostKey(rootWithSensor(), kp, "ag_1", sharedAddr)
	if err != nil || !o.stored || o.kept || keyAt(kp) != "whisper_live_agent" {
		t.Fatalf("no account key may stay on the host: %+v %v, key %q", o, err, keyAt(kp))
	}
	if len(*asked) != 1 || (*asked)[0] != sharedAddr+" ag_1 whisper_live_agent" {
		t.Fatalf("the key is tried before the other is given up: %v", *asked)
	}
	var buf bytes.Buffer
	writeHostKeyNote(&buf, "ag_1", o)
	if strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), "both use agent ag_1's own API key") {
		t.Fatalf("want one line for both services, got %q", buf.String())
	}
	// settled: the next run has nothing to do and asks nobody
	if o, _ = settleHostKey(rootWithSensor(), kp, "ag_1", sharedAddr); o.stored || o.kept || len(*asked) != 1 {
		t.Fatalf("a settled host is left alone: %+v, asked %v", o, *asked)
	}
}

func TestSharedKey3443_AnyDoubtKeepsTheKeyThatConnects(t *testing.T) {
	for name, c := range map[string]struct {
		runs   bool
		why    string
		answer error
		bound  string
		want   string
	}{
		"another agent's config":  {false, "its config /x runs ag_2", nil, "ag_1", "ag_2"},
		"the key does not answer": {true, "", errors.New("401 unknown key"), "ag_1", "401 unknown key"},
		"no key of this agent":    {true, "", nil, "ag_9", "does not hold its agent's own key"},
		"no marker":               {true, "", nil, "", "does not hold its agent's own key"},
	} {
		t.Run(name, func(t *testing.T) {
			kp := sharedHost(t)
			withConnectionRunning(t, c.runs, c.why)
			withAgentKeyAnswer(t, c.answer)
			o, err := settleHostKey(rootWithSensor(), kp, c.bound, sharedAddr)
			if err != nil || !o.kept || o.stored || keyAt(kp) != "whisper_live_account" {
				t.Fatalf("the connection would lose its key: %+v %v, key %q", o, err, keyAt(kp))
			}
			var buf bytes.Buffer
			writeHostKeyNote(&buf, c.bound, o)
			if strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), c.want) {
				t.Fatalf("one line must say why (%q), got %q", c.want, buf.String())
			}
		})
	}
}

func TestSharedKey3443_AReissueIsAskedOnlyWithTheKeyTheConnectionUses(t *testing.T) {
	kp := sharedHost(t)
	ctx, dir := rootWithSensor(), t.TempDir() // dir: a host that holds no agent key yet
	withAgentKeyAnswer(t, nil)
	if want, _ := wantsReissue(ctx, kp, dir, "ag_1", sharedAddr); want {
		t.Fatal("a connection that runs another agent, or an unknown one, gets no new key")
	}
	withConnectionRunning(t, true, "")
	if want, _ := wantsReissue(ctx, kp, dir, "ag_1", sharedAddr); !want {
		t.Fatal("the same agent on both services: the host needs that agent's key")
	}
	if want, _ := wantsReissue(ctx, kp, filepath.Dir(kp), "ag_1", sharedAddr); want {
		t.Fatal("a host whose agent key works gets no other")
	}
	with := func(key string) *client.Client {
		return client.New(client.Config{Cred: client.Credential{Value: key}})
	}
	same, other := with("whisper_live_account"), with("whisper_live_someone")
	if got := safeToReissueWith(ctx, kp, other, nil, same); len(got) != 1 || got[0] != same {
		t.Fatalf("only the file's own key may end the agent's earlier keys: %d clients", len(got))
	}
	withConnectionSharing(t, false)
	if got := safeToReissueWith(ctx, kp, other, same); len(got) != 2 {
		t.Fatalf("a key file the connection does not use keeps every client: %d", len(got))
	}
}

func TestSharedKey3443_TheDaemonKnowsItsOwnAddressFromTheMarker(t *testing.T) {
	kp := sharedHost(t)
	writeKey(t, kp, "whisper_live_agent")
	if err := client.WriteServiceBoundFile(client.DefaultBoundFile(), "existing", mustAddr(sharedAddr), "h", "ag_1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ key, sel, want string }{
		{"whisper_live_agent", "ag_1", sharedAddr},
		{"whisper_live_agent", "ag_2", "ag_2"},
		{"whisper_live_agent", sharedAddr, sharedAddr},
		{"whisper_live_other", "ag_1", "ag_1"}, // a key from the environment, not this file's
	} {
		if got := hostAgentAddr(c.key, c.sel); got != c.want {
			t.Errorf("hostAgentAddr(%s, %s) = %s, want %s", c.key, c.sel, got, c.want)
		}
	}
	writeKey(t, kp, "whisper_live_account")
	if got := hostAgentAddr("whisper_live_account", "ag_1"); got != "ag_1" {
		t.Errorf("an account key resolves the name as before, got %s", got)
	}
}
