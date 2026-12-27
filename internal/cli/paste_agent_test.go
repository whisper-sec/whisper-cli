// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

const (
	pasteAddr = "2001:db8:9::de"
	pasteID   = "agent-0a1b2c3d4e5f"
)

func TestPasteAgentPrintsAPlainNameAndNeverOneAShellReads(t *testing.T) {
	for _, name := range []string{"scout", "db-01", "my_agent.2"} {
		if got := pasteAgent(name, pasteAddr, pasteID); got != name {
			t.Errorf("a plain name is printed as it is: pasteAgent(%q) = %q", name, got)
		}
	}
	for _, name := range []string{"it's mine", "my agent", `say "hi"`, "a;b", "a$(b)", "a`b`", "a%b%", "a&b", "-rf", ""} {
		if got := pasteAgent(name, pasteAddr, pasteID); got != pasteAddr {
			t.Errorf("pasteAgent(%q) = %q, want the address", name, got)
		}
		if got := pasteAgent(name, "", pasteID); got != pasteID {
			t.Errorf("pasteAgent(%q) with no address = %q, want the id", name, got)
		}
		if got := pasteAgent(name, "", ""); got != pastePlaceholder("agent") {
			t.Errorf("pasteAgent(%q) with nothing else = %q, want the placeholder", name, got)
		}
	}
}

// The three sentences that show a `whisper use` command: a plain name as before, else the address or id.
func TestShownUseCommandsHoldOnePlainWord(t *testing.T) {
	pickHarness(t)
	for _, c := range []struct{ name, want string }{
		{"scout", "scout"}, {"it's mine", pasteAddr}, {"my agent", pasteAddr},
	} {
		msg := hostNameTakenRefusal(agentChoice{name: c.name, addr: pasteAddr, id: pasteID}, "box").Error()
		for _, want := range []string{"called " + c.name + " (", "--agent " + c.want + " and", "`whisper use " + c.want + "`"} {
			if !strings.Contains(msg, want) {
				t.Errorf("name %q: the refusal must say %q: %s", c.name, want, msg)
			}
		}
	}
	for _, c := range []struct{ id, name, want string }{
		{pasteID, "it's mine", pasteID}, {"", "scout", "scout"}, {"", "it's mine", pastePlaceholder("agent")}, {"", "my agent", pastePlaceholder("agent")},
	} {
		err := headlessOneAgent(guidedOptions{agentFile: filepath.Join(t.TempDir(), "agent")}, guidedIO{}, agentChoice{id: c.id, name: c.name})
		if err == nil {
			t.Fatalf("name %q: an agent nobody chose must not be used", c.name)
		}
		for _, want := range []string{"--agent " + c.want + " (", "`whisper use " + c.want + "`"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("id %q name %q: the refusal must say %q: %v", c.id, c.name, want, err)
			}
		}
	}
}

func TestRunCreateShowsAUseCommandThatCanBePasted(t *testing.T) {
	for _, c := range []struct{ name, want string }{
		{"new-agent", "new-agent"}, {"it's mine", pickMinted}, {"my agent", pickMinted},
	} {
		t.Run(c.name, func(t *testing.T) {
			pickHarness(t)
			// the fake's own label parser stops at a quote, so this answer carries the name itself
			p := &pickPlane{agents: pickFleet, registerReply: `{"ok":true,"status":200,"result":{"columns":["agent","address","label","api_key","fqdn"],` +
				`"rows":[["ag_2165","` + pickMinted + `","` + c.name + `","whisper_live_shownonce","x.agents.whisper.online."]]}}`}
			srv := p.serve(t)
			af := filepath.Join(t.TempDir(), "agent")
			if err := client.SaveAgent(af, pickDemo); err != nil { // a saved agent stays, so the hint is shown
				t.Fatal(err)
			}
			stderr, err := runRoot(t, srv.URL, "run", "--create", "--name", c.name,
				"--agent-file", af, "--tier", "wireguard", "--", "true")
			if err != nil {
				t.Fatalf("run --create --name %q: %v\n%s", c.name, err, stderr)
			}
			if !strings.Contains(stderr, "(`whisper use "+c.want+"` makes this one the default)") {
				t.Errorf("name %q: want `whisper use %s` in: %s", c.name, c.want, stderr)
			}
		})
	}
}

// The two sentences about a project's agent show it as one plain word, else as the placeholder.
func TestProjectGateShowsOnePlainWord(t *testing.T) {
	savedG := g
	t.Cleanup(func() { g = savedG })
	g = globalFlags{}
	root := t.TempDir()
	trust := filepath.Join(t.TempDir(), "projects")
	hole := pastePlaceholder("agent")
	for _, c := range []struct{ typed, sel, want string }{
		{"demo", pasteAddr, "demo"},
		{"it's mine", pasteAddr, pasteAddr},
		{"my agent", pasteAddr, pasteAddr},
		{"::1 a", "::1 a", hole},
		{"::1;a", "::1;a", hole},
		{"::1$a", "::1$a", hole},
		{"::1`a`", "::1`a`", hole},
		{"::1\x1b[2J", "::1\x1b[2J", hole},
		{"::1\na", "::1\na", hole},
	} {
		pick := func() agentPick {
			return agentPick{sel: c.sel, name: c.typed, source: pickProjectUnvouched, projectRoot: root, projectAgent: c.typed}
		}
		p := pick()
		gio, errb := gateIO("")
		if tier, err := projectGate(&p, "", gio, false, true, trust, "whisper run"); err != nil || tier != tierSocks5 {
			t.Fatalf("agent %q: got %q %v", c.typed, tier, err)
		}
		p = pick()
		_, err := projectGate(&p, "wireguard", gateIO2(), false, true, trust, "whisper run")
		if err == nil {
			t.Fatalf("agent %q: a script is refused", c.typed)
		}
		for msg, want := range map[string]string{
			errb.String(): "pass --agent " + c.want + " --tier wireguard",
			err.Error():   "pass --agent " + c.want + " to choose it",
		} {
			if !strings.Contains(msg, want) || strings.ContainsAny(strings.TrimSpace(msg), "\x1b\n") {
				t.Errorf("agent %q: want %q and no control character in %q", c.typed, want, msg)
			}
		}
	}
}

// A project's folder name is shown as readable text in what the gate writes to the terminal.
func TestProjectGateShowsTheFolderNameAsText(t *testing.T) {
	savedG := g
	t.Cleanup(func() { g = savedG })
	g = globalFlags{}
	trust := filepath.Join(t.TempDir(), "projects")
	for _, tier := range []string{"", "wireguard"} {
		p := unvouchedPick("/src/odd\x1b[2Jname")
		gio, errb := gateIO("n\n")
		_, err := projectGate(&p, tier, gio, true, true, trust, "whisper run")
		if (err != nil) != (tier == "wireguard") {
			t.Fatalf("tier %q: %v", tier, err)
		}
		if got := errb.String(); strings.Contains(got, "\x1b") || !strings.Contains(got, "/src/odd[2Jname (1 hidden character removed)/.whisper/config") {
			t.Errorf("tier %q: the folder name must be readable text: %q", tier, got)
		}
	}
}

func TestPasteNameQuotesOnlyWhereTheShellReadsItRight(t *testing.T) {
	saved := pasteGOOS
	t.Cleanup(func() { pasteGOOS = saved })
	for _, c := range []struct{ goos, in, want string }{
		{"linux", "db-01", "db-01"}, {"linux", "it's", `'it'\''s'`}, {"linux", "a$(b)", "'a$(b)'"},
		{"windows", "db-01", "db-01"}, {"windows", "my agent", `"my agent"`}, {"windows", "it's", `"it's"`},
		{"windows", "a$(b)", `"{name}"`}, {"windows", "a`b", `"{name}"`}, {"windows", "%PATH%", `"{name}"`},
		{"windows", `say "hi"`, `"{name}"`}, {"windows", `a b\`, `"{name}"`},
		{"linux", "a\nb", "{name}"}, {"linux", "a\x1b[2J", "{name}"}, {"linux", "-x", "{name}"},
		{"windows", "a\nb", `"{name}"`}, {"windows", "a\x1b[2J", `"{name}"`}, {"windows", "-x", `"{name}"`},
	} {
		pasteGOOS = c.goos
		if got := pasteName(c.in, "name"); got != c.want {
			t.Errorf("%s: pasteName(%q) = %q, want %q", c.goos, c.in, got, c.want)
		}
	}
	pasteGOOS = "linux"
	if got := nameTakenError("it's mine").Error(); !strings.Contains(got, `--name 'it'\''s mine' (`) || !strings.Contains(got, `--agent 'it'\''s mine',`) {
		t.Errorf("a taken name is quoted in both commands: %s", got)
	}
}
