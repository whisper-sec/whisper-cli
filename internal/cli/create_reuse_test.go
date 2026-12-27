// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- create must SIGNAL an idempotent reuse, never silently return it ---------

// TestCreate_ReusedIdentity_SignalsReuse: op:identity is idempotent on the server (one
// key = one /128) - when the caller already holds the returned /128, create must say
// "reusing existing agent ..." (with the EXISTING agent's name) instead of claiming a
// fresh create. The stub's pre-list returns the same /128 op:identity then echoes.
func TestCreate_ReusedIdentity_SignalsReuse(t *testing.T) {
	var seen []recordedCall
	srv := recordingServer(t, []agentChoice{{name: "created-name", addr: "2a04:2a01:9::abcd"}}, &seen)
	defer srv.Close()

	savedG := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", timeout: 5 * time.Second}
	defer func() { g = savedG }()

	_, stderr := captureStd(t, func() {
		cmd := newCreateCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{"--name", "fresh-name"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("create errored: %v", err)
		}
	})
	if !strings.Contains(stderr, "reusing existing agent created-name - 2a04:2a01:9::abcd") {
		t.Fatalf("a reused identity must be signalled with the existing agent; stderr=%q", stderr)
	}
	if strings.Contains(stderr, "whisper: created") {
		t.Fatalf("a reuse must never also claim \"created\"; stderr=%q", stderr)
	}
	// The signal needs the look-before-leap listing AND the create itself.
	ops := opsSeen(seen)
	if !containsOp(ops, "list") || !containsOp(ops, "identity") {
		t.Fatalf("reuse detection needs op:list then op:identity, ops=%v", ops)
	}
}

// TestCreate_FreshAccount_NoReuseNote: a genuinely fresh mint keeps the plain
// "created" line - no reuse note when the /128 was not held before the call.
func TestCreate_FreshAccount_NoReuseNote(t *testing.T) {
	var seen []recordedCall
	srv := recordingServer(t, nil, &seen) // nil => the pre-list sees no identities
	defer srv.Close()

	savedG := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", timeout: 5 * time.Second}
	defer func() { g = savedG }()

	_, stderr := captureStd(t, func() {
		cmd := newCreateCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{"--name", "scout"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("create errored: %v", err)
		}
	})
	if !strings.Contains(stderr, "created") {
		t.Fatalf("a fresh mint must report created; stderr=%q", stderr)
	}
	if strings.Contains(stderr, "reusing") {
		t.Fatalf("a fresh mint must carry NO reuse note; stderr=%q", stderr)
	}
}

// --- `create --register --reuse` must NOT mint a duplicate for a known name ----

// TestCreateRegister_Reuse_ReusesExistingAgentByName: the installer's fleet
// auto-bind re-runs on every upgrade; with --reuse the register bind is
// idempotent on the endpoint's name - an agent already registered under --name
// is returned VERBATIM (same /128), op:register never fires, and the --json
// envelope carries the reuse marker so install.sh's json_field reads the same
// address it bound last time. This is the fix: a binary swap + restart
// must never strand the old /128 by minting a fresh one.
func TestCreateRegister_Reuse_ReusesExistingAgentByName(t *testing.T) {
	var seen []recordedCall
	srv := recordingServer(t, []agentChoice{{name: "runner-3", addr: "2a04:2a01:9::abcd"}}, &seen)
	defer srv.Close()

	savedG := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", jsonOut: true, timeout: 5 * time.Second}
	defer func() { g = savedG }()

	stdout, _ := captureStd(t, func() {
		cmd := newCreateCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{"--register", "--reuse", "--name", "runner-3"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("create --register --reuse errored: %v", err)
		}
	})
	ops := opsSeen(seen)
	if containsOp(ops, "register") {
		t.Fatalf("--reuse with an existing agent must NOT mint (no op:register), ops=%v", ops)
	}
	if !containsOp(ops, "list") {
		t.Fatalf("--reuse needs the op:list lookup, ops=%v", ops)
	}
	if !strings.Contains(stdout, "2a04:2a01:9::abcd") {
		t.Fatalf("the reuse envelope must carry the EXISTING /128; stdout=%q", stdout)
	}
	if !strings.Contains(stdout, `"reused":true`) {
		t.Fatalf("the reuse envelope must be marked reused; stdout=%q", stdout)
	}
	if strings.Contains(stdout, "api_key") {
		t.Fatalf("a reuse can never re-show an API key; stdout=%q", stdout)
	}
}

// TestCreateRegister_Reuse_MintsWhenNoneExists: a genuinely fresh endpoint (no
// agent under this name) still mints - reuse changes NOTHING for first contact.
func TestCreateRegister_Reuse_MintsWhenNoneExists(t *testing.T) {
	var seen []recordedCall
	srv := recordingServer(t, nil, &seen) // nil => the account has no agents yet
	defer srv.Close()

	savedG := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", jsonOut: true, timeout: 5 * time.Second}
	defer func() { g = savedG }()

	stdout, _ := captureStd(t, func() {
		cmd := newCreateCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{"--register", "--reuse", "--name", "runner-3"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("create --register --reuse (fresh) errored: %v", err)
		}
	})
	ops := opsSeen(seen)
	if !containsOp(ops, "list") || !containsOp(ops, "register") {
		t.Fatalf("a fresh endpoint must look first THEN mint, ops=%v", ops)
	}
	if !strings.Contains(stdout, "2a04:2a01:9::beef") {
		t.Fatalf("the fresh mint must return the register envelope; stdout=%q", stdout)
	}
}

// TestCreateRegister_NoReuse_AlwaysMints pins the documented --register contract
// unchanged: WITHOUT --reuse, register mints unconditionally and performs no
// listing - "mint a genuinely new agent" stays exactly that.
func TestCreateRegister_NoReuse_AlwaysMints(t *testing.T) {
	var seen []recordedCall
	srv := recordingServer(t, []agentChoice{{name: "runner-3", addr: "2a04:2a01:9::abcd"}}, &seen)
	defer srv.Close()

	savedG := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", timeout: 5 * time.Second}
	defer func() { g = savedG }()

	captureStd(t, func() {
		cmd := newCreateCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{"--register", "--name", "runner-3"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("create --register errored: %v", err)
		}
	})
	ops := opsSeen(seen)
	if !containsOp(ops, "register") {
		t.Fatalf("plain --register must mint, ops=%v", ops)
	}
	if containsOp(ops, "list") {
		t.Fatalf("plain --register must NOT run the reuse lookup, ops=%v", ops)
	}
}

// TestCreateRegister_Reuse_QuietStaysBare: --quiet on a reuse emits EXACTLY the
// existing address on stdout and zero chrome, mirroring the mint path's quiet
// contract - so scripted callers read one value either way.
func TestCreateRegister_Reuse_QuietStaysBare(t *testing.T) {
	srv := recordingServer(t, []agentChoice{{name: "runner-3", addr: "2a04:2a01:9::abcd"}}, nil)
	defer srv.Close()

	savedG := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", quiet: true, timeout: 5 * time.Second}
	defer func() { g = savedG }()

	stdout, stderr := captureStd(t, func() {
		cmd := newCreateCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{"--register", "--reuse", "--name", "runner-3"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("create --register --reuse --quiet errored: %v", err)
		}
	})
	if strings.TrimSpace(stdout) != "2a04:2a01:9::abcd" {
		t.Fatalf("quiet reuse stdout = %q, want ONLY the existing address", stdout)
	}
	if stderr != "" {
		t.Fatalf("quiet reuse must emit NO chrome, got %q", stderr)
	}
}

// --- a name the server did not use is never dropped in silence ----------

// runReuse runs one command against a key that already holds an identity: listed is what the account
// lists, reply (when set) is the op:identity answer.
func runReuse(t *testing.T, listed []agentChoice, reply string, args ...string) (stdout, stderr string) {
	t.Helper()
	pickHarness(t)
	clearNewborn(t)
	p := &pickPlane{agents: listed, identityReply: reply}
	srv := p.serve(t)
	g = globalFlags{}
	root := NewRootCommand()
	root.SetArgs(append([]string{"--key", "whisper_live_test", "--control-url", srv.URL}, args...))
	var err error
	stdout, stderr = captureStd(t, func() { err = root.Execute() })
	if err != nil {
		t.Fatalf("whisper %v: %v\n%s", args, err, stderr)
	}
	if containsOp(p.ops(), "register") {
		t.Fatalf("the command under test asks op:identity, never op:register: %v", p.ops())
	}
	return stdout, stderr
}

// reusedAnswer is op:identity as the service sends it for an identity the key already held: created:false,
// and an fqdn whose first label is the handle made of the address, never the agent's name. A service that
// knows the name says it in label; "-" leaves the column out, as an older service does.
func reusedAnswer(label string) string {
	cols := `"address","fqdn","ptr","state","doh_url","resolver_ip","created"`
	row := `"` + pickOwnAddr + `","` + pickOwnHandle + `.t0123456789abcdef0123456789abcdef.agents.whisper.online.","","active","","",false`
	if label != "-" {
		cols, row = cols+`,"label"`, row+`,"`+label+`"`
	}
	return `{"ok":true,"status":200,"result":{"columns":[` + cols + `],"rows":[[` + row + `]]}}`
}

// pickOwnHandle is the handle the service makes of pickOwnAddr: its low 64 bits.
var pickOwnHandle = "a" + hex.EncodeToString(netip.MustParseAddr(pickOwnAddr).AsSlice()[8:])

func mustSay(t *testing.T, stderr, want string) {
	t.Helper()
	if strings.Count(stderr, "reusing existing agent") != 1 || !strings.Contains(stderr, "reusing existing agent "+want) {
		t.Fatalf("stderr must say %q, once: %q", want, stderr)
	}
	if strings.Contains(stderr, pickOwnHandle) {
		t.Fatalf("the handle is nobody's name for the agent: %q", stderr)
	}
}

const (
	saysUnused  = "old-scout - " + pickOwnAddr + `; the name "fresh-name" was not used (`
	saysUnknown = pickOwnAddr + ` (this key already holds its identity, and the service did not say its name, so do not count on "fresh-name";`
)

func TestCreate_ReusedUnderAnotherName_QuietSaysItInOneLine(t *testing.T) {
	for _, tc := range []struct {
		name   string
		listed []agentChoice
		label  string
		want   string
	}{
		{"the service says the name, the account lists no agents", nil, "old-scout", saysUnused},
		{"the service's word goes before the listing's", []agentChoice{{name: "stale", addr: pickOwnAddr}}, "old-scout", saysUnused},
		{"an older service, the account lists it", []agentChoice{{name: "old-scout", addr: pickOwnAddr}}, "-", saysUnused},
		{"an older service, the account lists no agents", nil, "-", saysUnknown},
		{"an older service, the listing has only the handle", []agentChoice{{name: pickOwnHandle, addr: pickOwnAddr}}, "-", saysUnknown},
		{"the agent has no name", nil, "", saysUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr := runReuse(t, tc.listed, reusedAnswer(tc.label), "create", "--name", "fresh-name", "--quiet")
			if stdout != pickOwnAddr+"\n" {
				t.Fatalf("quiet stdout = %q, want ONLY the address", stdout)
			}
			mustSay(t, stderr, tc.want)
			if strings.Count(stderr, "\n") != 1 {
				t.Fatalf("one plain line and no other chrome: %q", stderr)
			}
		})
	}
}

// The service cleans a name into a DNS label, so the name asked for may come back in its cleaned form.
func TestCreate_ReusedUnderTheSameName_QuietStaysBare(t *testing.T) {
	for wanted, label := range map[string]string{
		"old-scout": "old-scout", "Old-Scout": "old-scout", "k laptop": "k-laptop", "k-laptop": "K Laptop", " _db (01)! ": "db-01",
	} {
		stdout, stderr := runReuse(t, nil, reusedAnswer(label), "create", "--name", wanted, "--quiet")
		if stdout != pickOwnAddr+"\n" || stderr != "" {
			t.Fatalf("%q came back as %q: stdout=%q stderr=%q, want the address and nothing else", wanted, label, stdout, stderr)
		}
	}
}

// Outside ASCII, and past the length the service keeps, this side cannot tell whether the names agree.
func TestCreate_ReusedUnderANameThatCannotBeCompared_ClaimsNothing(t *testing.T) {
	for _, wanted := range []string{"caf\u00e9", strings.Repeat("x", maxCleanName+1)} {
		_, stderr := runReuse(t, nil, reusedAnswer("xn--caf-dma"), "create", "--name", wanted, "--quiet")
		mustSay(t, stderr, "xn--caf-dma - "+pickOwnAddr+"; you asked for ")
		if strings.Contains(stderr, "not used") {
			t.Fatalf("%q may be this very agent's name: %q", wanted, stderr)
		}
	}
}

// The service hands back a name as it was typed, perhaps by another holder of a key of this account.
func TestCreate_ReusedNameCannotDriveTheTerminal(t *testing.T) {
	_, stderr := runReuse(t, nil, reusedAnswer(`old\u001b[2J\nscout\u202e`), "create", "--name", "fresh-name", "--quiet")
	if strings.ContainsAny(stderr, "\u001b\u202e") || strings.Count(stderr, "\n") != 1 || !strings.Contains(stderr, "was not used") {
		t.Fatalf("one line, and nothing a terminal acts on: %q", stderr)
	}
}

func TestCreate_FreshIdentity_QuietStaysBare(t *testing.T) {
	fresh := strings.Replace(reusedAnswer("fresh-name"), `"",false`, `"",true`, 1)
	stdout, stderr := runReuse(t, nil, fresh, "create", "--name", "fresh-name", "--quiet")
	if stdout != pickOwnAddr+"\n" || stderr != "" {
		t.Fatalf("a fresh identity: stdout=%q stderr=%q, want the address and nothing else", stdout, stderr)
	}
}

func TestCreate_ReusedUnderAnotherName_JSONStdoutIsTheAnswerVerbatim(t *testing.T) {
	for _, args := range [][]string{{"--json"}, {"--json", "--quiet"}} {
		stdout, stderr := runReuse(t, nil, reusedAnswer("old-scout"), append([]string{"create", "--name", "fresh-name"}, args...)...)
		if strings.TrimSpace(stdout) != reusedAnswer("old-scout") {
			t.Fatalf("%v: stdout must stay the service's answer: %q", args, stdout)
		}
		mustSay(t, stderr, saysUnused)
	}
}

// The listing of an agent with no label names it by its friendly name, never by the handle in its fqdn.
func TestTheSnapshotNeverNamesAnAgentByItsHandle(t *testing.T) {
	for friendly, want := range map[string]string{"old-scout.t0.agents.whisper.online.": "old-scout", "": ""} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"status":200,"result":{"columns":["kind","item"],"rows":[["identity",{"address":"` + pickOwnAddr +
				`","agent":"` + pickOwnHandle + `","friendly":"` + friendly + `","fqdn":"` + pickOwnHandle + `.t0.agents.whisper.online."}]]}}`))
		}))
		savedG := g
		g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", timeout: 5 * time.Second}
		pre := preCreateIdentityAddrs(globalClient(t))
		g = savedG
		srv.Close()
		if got, seen := pre[pickOwnAddr]; !seen || got != want {
			t.Fatalf("friendly %q: the snapshot names it %q (seen=%v), want %q", friendly, got, seen, want)
		}
	}
}

// The front door: `whisper --create --name X --quiet` on an account that lists no agents asks op:identity.
func TestBareCreate_ReusedUnderAnotherName_QuietSaysIt(t *testing.T) {
	saved := connectVia
	defer func() { connectVia = saved }()
	for label, tc := range map[string]struct{ name, want string }{"old-scout": {"old-scout", saysUnused}, "-": {"", saysUnknown}} {
		var chosen agentChoice
		connectVia = func(_ guidedOptions, _ guidedIO, ch agentChoice) error {
			chosen = ch
			return nil
		}
		stdout, stderr := runReuse(t, nil, reusedAnswer(label), "--create", "--name", "fresh-name", "--quiet")
		mustSay(t, stderr, tc.want)
		if stdout != "" {
			t.Fatalf("the note is stderr's, stdout stays the connect step's: %q", stdout)
		}
		if chosen.name != tc.name || chosen.addr != pickOwnAddr {
			t.Fatalf("the connect step reports the agent under its own name, got %+v", chosen)
		}
	}
}

// `whisper run` never says "created" about an agent it did not make.
func TestRun_ReusedUnderAnotherName_IsNotReportedAsCreated(t *testing.T) {
	_, stderr := runReuse(t, nil, reusedAnswer("old-scout"), "run", "--create", "--name", "fresh-name",
		"--agent-file", filepath.Join(t.TempDir(), "a"), "--tier", "socks5", "--", "true")
	mustSay(t, stderr, saysUnused)
	if strings.Contains(stderr, "created agent") || !strings.Contains(stderr, "took this key's existing agent old-scout") {
		t.Fatalf("a reuse is not a create: %s", stderr)
	}
}
