// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// guided.go is the linear "front door" that bare `whisper` runs. It is the only
// path a non-technical user ever sees: resolve a key, look at their agents, then connect.
//
//	resolve key
//	  └─ none + TTY → login (device flow or paste key); save 600
//	  └─ none + no-TTY → friendly "set WHISPER_API_KEY or run: whisper login" → the ONLY hard exit
//	op:list
//	  ├─ 0 agents → create + MANDATORY name → connect → verify
//	  ├─ 1 agent → quick-confirm "Use <name>? [Y/n]" (Enter = yes) → connect → verify
//	  └─ N agents → pick-or-create menu → connect → verify
//
// The flow ends in the real shared connect+verify: it brings the chosen agent's egress
// up (op:connect → local proxy), folds verify in, and prints one calm ✓-verified line.
// We never fake a connection (conservative in what we emit).
//
// Everything here is Scandinavian: one line, generous silence, never busy, never a Go
// stack trace. Every interactive branch has a headless equivalent driven by flags
// so an agent/LLM scripts the exact same flow.

// guidedOptions is the resolved request for one guided run, assembled from the global
// flags. Keeping it a struct (rather than reading g directly) makes the branch logic
// unit-testable with no global state.
type guidedOptions struct {
	create    bool   // --create: force a new agent (with name)
	name      string // --name: the human name for a created agent
	agent     string // --agent: select an existing agent by id or /128
	quiet     bool   // --quiet: print ONLY the load-bearing value
	tty       bool   // interactive terminal available for prompts
	agentFile string // override for the persisted-agent file (tests)
}

// guidedIO is the injectable I/O seam: a reader for prompts and the two streams. Tests
// supply a scripted reader + buffers; production wires os.Stdin/Stdout/Stderr.
type guidedIO struct {
	in  *bufio.Reader
	out io.Writer // stdout - machine-load-bearing value only
	err io.Writer // stderr - human chrome
}

func stdGuidedIO() guidedIO {
	return guidedIO{in: bufio.NewReader(os.Stdin), out: os.Stdout, err: os.Stderr}
}

// agentChoice is one selectable agent distilled from op:list: a display name, its /128,
// and the domain (zone) its FQDN sits under - so a BYOD-domain identity is distinguishable
// from a hosted agents.whisper.online one in the picker.
type agentChoice struct {
	name string
	addr string
	// The agent id, kept SEPARATELY from name. name takes the label first, so on any
	// agent that has one the id used to be discarded here - and the id is exactly what
	// `whisper list` prints in its AGENT column, so the string a user copies out of our own
	// output could never be matched and came back as "that agent isn't in your account".
	id     string
	domain string
	// born is true only for an agent this process just minted: op:register, or an op:identity that
	// answered created:true (or, from a service too old to say, one the listing before the call did not hold).
	// It is what lets the first routed connect publish this host's key as the agent's birth pin.
	born bool
	// reused is true when op:identity handed back an identity the key already held, so nothing was made.
	reused bool
	// created is the agent's creation epoch from op:list (0 when the row has none), so a
	// listing can be shown newest first, the order `whisper list` prints.
	created int64
}

// runGuided is the entry point for bare `whisper`. It resolves the credential (guiding
// the user to login when missing - the door never fails except on no-key-no-TTY), lists
// the agents, branches 0/1/N, and hands off to the shared connect+verify step.
func runGuided(opts guidedOptions, gio guidedIO) error {
	c, err := guidedClient(opts, gio)
	if err != nil {
		return err
	}

	cx, cancel := ctx()
	defer cancel()
	choices, err := listAgents(c, cx)
	if err != nil {
		return err
	}

	// --create and --name mean exactly what they mean on `whisper run` (decideFlagSelection):
	// --create makes a new agent (a name already in the account is a clear refusal),
	// --name uses the agent of that name or makes it. A create on an account that already has
	// agents mints a genuinely new one (mintAgent): it used to go through op:identity, which on
	// such an account hands back an existing agent under the new name.
	if opts.create {
		if strings.TrimSpace(opts.agent) != "" {
			return usageErr("--create makes a new agent and --agent names an existing one: pass one of them, not both")
		}
		d, derr := decideFlagSelection(true, opts.name, choices)
		if derr != nil {
			return derr
		}
		name, nerr := requireName(guidedOptions{name: d.name, tty: opts.tty}, gio)
		if nerr != nil {
			return nerr
		}
		if _, terr := decideFlagSelection(true, name, choices); terr != nil {
			return terr
		}
		choice, cerr := mintAgent(c, name, "", len(choices) != 0)
		if cerr != nil {
			return cerr
		}
		return connectAndReport(opts, gio, choice)
	}

	// Explicit selector: use it (validated against the fleet so a typo is a clean error,
	// not an opaque control-plane failure later).
	if sel := strings.TrimSpace(opts.agent); sel != "" {
		if strings.TrimSpace(opts.name) != "" {
			return usageErr("--agent and --name both choose the agent: pass one of them, not both")
		}
		choice, serr := pickBySelector(choices, sel)
		if serr != nil {
			return serr
		}
		return connectAndReport(opts, gio, choice)
	}

	// --name: the agent of that name, else (with no one at a keyboard to ask, or nobody to ask
	// about) make it. On a terminal an unmatched name falls through to the menu, which offers to
	// create an agent under it.
	if strings.TrimSpace(opts.name) != "" {
		d, _ := decideFlagSelection(false, opts.name, choices)
		if d.kind == selExisting {
			return connectAndReport(opts, gio, d.choice)
		}
		if len(choices) != 0 && !opts.tty {
			choice, cerr := mintAgent(c, d.name, "", true)
			if cerr != nil {
				return cerr
			}
			return connectAndReport(opts, gio, choice)
		}
	}

	switch len(choices) {
	case 0:
		return guidedZero(c, opts, gio)
	case 1:
		return guidedOne(opts, gio, choices[0])
	default:
		return guidedMany(c, opts, gio, choices)
	}
}

// guidedClient resolves the credential for the guided flow. A missing key on a TTY runs
// the login flow (device-flow or paste) inline, then re-resolves; a missing key with no
// TTY, or with WHISPER_NO_KEY_FILE set, is the ONE hard exit - a friendly error,
// never a hang or a help dump.
func guidedClient(opts guidedOptions, gio guidedIO) (*client.Client, error) {
	c, err := resolveClient(false, false)
	if err != nil {
		return nil, err
	}
	if c != nil && !c.Credential().IsZero() {
		return c, nil
	}
	// No key. With WHISPER_NO_KEY_FILE set, signing in cannot help: it saves the key where the
	// switch says not to look. So say that and stop, on a terminal or not.
	if client.KeyFileDisabled() {
		return nil, noKeyProblem()
	}
	if !opts.tty {
		return nil, &client.ProblemError{Status: 401, Title: "no key",
			Detail: "no API key yet - set WHISPER_API_KEY or run: whisper login"}
	}
	// A managed host can switch interactive sign-in off. Bare `whisper` is the
	// front door, so it is exactly where a user would otherwise be walked into signing
	// into a personal tenant on a machine whose key their administrator provisions.
	if !interactiveLoginAllowed() {
		return nil, sysPolicyLoginRefusal()
	}
	// TTY: run the real login flow (browser device-flow or paste), then re-resolve.
	fmt.Fprintln(gio.err, "whisper: let's sign you in first.")
	if err := guidedLogin(); err != nil {
		return nil, err
	}
	c2, err := resolveClient(true, false)
	if err != nil {
		return nil, err
	}
	if c2 == nil || c2.Credential().IsZero() {
		return nil, &client.ProblemError{Status: 401, Title: "no key",
			Detail: "still no API key - run: whisper login"}
	}
	return c2, nil
}

// guidedLogin is the seam the guided flow uses to acquire+save a key on a TTY. It is a
// package var so a test drives the flow without a real browser/console. The production
// implementation reuses `whisper login`'s interactive path (press-Enter device flow OR
// paste a key, saved mode-600), so there is ONE login implementation.
var guidedLogin = func() error {
	cmd := newLoginCmd()
	cmd.SetArgs(nil)
	return cmd.RunE(cmd, nil)
}

// listAgents runs op:list and distils it into the selectable choices (newest-first is
// not load-bearing for selection, so we keep the server order). A listing that did not
// answer is an accountReadError, never an empty account: every caller decides something
// from what it finds (create a first agent, "no agent by that name", the saved agent is
// gone), and none of that is known from a reply that listed nothing.
func listAgents(c *client.Client, cx context.Context) ([]agentChoice, error) {
	res, err := readAccount(c, cx)
	if err != nil {
		return nil, err
	}
	return choicesFromResult(res), nil
}

// choicesFromResult extracts (name, addr) for every agent row in an op:list result,
// tolerating the {kind,item} wrapper the list op uses (Postel: liberal in what we read).
func choicesFromResult(res *client.Result) []agentChoice {
	var out []agentChoice
	for _, rec := range res.Records() {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		name := field(item, "label", "agent", "id")
		addr := field(item, "address", "addr128")
		// Read the id in its own right rather than only as a fallback for a missing label.
		id := field(item, "agent", "id")
		if name == "" && addr == "" {
			continue
		}
		out = append(out, agentChoice{name: name, addr: addr, id: id, domain: agentDomain(field(item, "fqdn")),
			created: parseEpoch(field(item, "created", "allocated_at"))})
	}
	return out
}

// guidedZero handles the 0-agent branch: create a first agent with a MANDATORY name,
// then connect. On a TTY we re-prompt until the name is non-blank; headless we require
// --name (a clear usage error, never a silent unnamed agent).
func guidedZero(c *client.Client, opts guidedOptions, gio guidedIO) error {
	if !opts.tty && strings.TrimSpace(opts.name) == "" {
		return usageErr("no agents yet - pass --create --name <name> to create your first one")
	}
	if opts.tty {
		fmt.Fprintln(gio.err, "Welcome. Let's name your first agent.")
	}
	name, err := requireName(opts, gio)
	if err != nil {
		return err
	}
	choice, err := createAgent(c, name)
	if err != nil {
		return err
	}
	return connectAndReport(opts, gio, choice)
}

// guidedOne handles the 1-agent branch: a quick yes/no confirm (Enter = yes). A "no" on a
// TTY drops to the create path so the user is never stuck. Headless, nobody is there to say
// yes, so the only agent is used only when it is provably this host's or this key's own
// (headlessOneAgent).
func guidedOne(opts guidedOptions, gio guidedIO, only agentChoice) error {
	if !opts.tty {
		return headlessOneAgent(opts, gio, only)
	}
	fmt.Fprintf(gio.err, "Use %s? [Y/n] ", only.name)
	ans, _ := gio.in.ReadString('\n')
	if isNo(ans) {
		// They declined the only agent: offer to make a new one.
		name, err := requireName(opts, gio)
		if err != nil {
			return err
		}
		if _, terr := decideFlagSelection(true, name, []agentChoice{only}); terr != nil {
			return terr
		}
		c, cerr := resolveClient(true, false)
		if cerr != nil {
			return cerr
		}
		choice, cerr := mintAgent(c, name, "", true) // the account has an agent: mint, never op:identity's reuse
		if cerr != nil {
			return cerr
		}
		return connectAndReport(opts, gio, choice)
	}
	return connectAndReport(opts, gio, only)
}

// headlessOneAgent is bare `whisper` with nobody at a keyboard and exactly one agent in the
// account. It used to bind that agent unasked. On a shared account it may be another
// host's, so it is used only when one of two facts says it is not:
//
//   - this host's saved agent file names it, or
//   - the control plane says every agent of this key files under the key's own handle
//     (agent_tenants 0, the proof keysOwnSoleAgent rests on): an agent key and its one /128,
//     or an owner key and its own identity.
//
// Anything unproven, a failed read included, is a usage error that names the agent and the
// one flag that uses it, so the fix is a paste and nothing is connected behind anyone's back.
func headlessOneAgent(opts guidedOptions, gio guidedIO, only agentChoice) error {
	if saved := client.ReadAgentFile(opts.agentFile); saved != "" && choiceMatchesSelector(only, saved) {
		return connectAndReport(opts, gio, only)
	}
	sel := firstNonBlank(only.id, only.addr, only.name)
	why := ""
	if only.addr != "" {
		c, err := resolveClient(true, false)
		if err != nil {
			return err
		}
		cx, cancel := ctx()
		_, others, terr := callerTenant(cx, c)
		cancel()
		switch {
		case terr == nil && others != nil && *others == 0:
			if !opts.quiet {
				fmt.Fprintf(gio.err, "whisper: no agent was named, and your only agent is this key's own, so using %s\n",
					describeAgent(only.name, only.addr))
			}
			return connectAndReport(opts, gio, only)
		case terr != nil:
			why = fmt.Sprintf(" (whether it is this key's own could not be read: %s)", friendly(terr))
		}
	}
	return usageErr("your account has one agent, %s, and none is saved for this host, so whisper did not use it for you: "+
		"it may be another host's%s. Use it with --agent %s (keep it for this host with 'whisper use %s'), "+
		"or make a new one with --create --name {name}",
		describeAgent(only.name, only.addr), why, sel, sel)
}

// guidedMany handles the N-agent branch: a numbered pick-or-create menu. The Bubble Tea
// list lives in the TUI surface; here (and for dumb terminals) we use a plain numbered
// prompt that is byte-identical to script. Entry 0 = "create a new agent".
func guidedMany(c *client.Client, opts guidedOptions, gio guidedIO, choices []agentChoice) error {
	// Headless with multiple agents and no --agent: we can't guess - ask the caller to
	// pick one explicitly (the decision table). A clear usage error, never a silent default.
	if !opts.tty {
		return usageErr("you have multiple agents - pass --agent <id|name> to choose one")
	}
	fmt.Fprintln(gio.err, "Which agent?")
	fmt.Fprintln(gio.err, "  0) + create a new agent")
	// Align the name+addr block so the trailing domain (BYOD vs hosted) lines up - a user
	// must be able to tell a BYOD-domain identity from a hosted agents.whisper.online one.
	nameW, addrW := 0, 0
	for _, ch := range choices {
		if l := len(ch.name); l > nameW {
			nameW = l
		}
		if l := len(orDash(ch.addr)); l > addrW {
			addrW = l
		}
	}
	for i, ch := range choices {
		line := fmt.Sprintf("  %d) %-*s  %-*s", i+1, nameW, ch.name, addrW, orDash(ch.addr))
		if ch.domain != "" {
			line += "  " + ch.domain
		}
		fmt.Fprintln(gio.err, line)
	}
	// Re-prompt on garbage (out-of-range / non-numeric / blank) exactly like requireName
	// loops on a blank name: a fat-fingered '9' or 'xyz' must NEVER silently connect to the
	// wrong agent. ONLY a valid number in [0, n] proceeds. On EOF (closed stdin / non-TTY
	// piped in), drop to the SAME headless path a no-TTY run takes - never a silent #1.
	idx := -1
	for {
		fmt.Fprintf(gio.err, "Pick a number 0-%d: ", len(choices))
		line, rerr := gio.in.ReadString('\n')
		idx = parseMenuChoice(line, len(choices))
		if idx >= 0 {
			break
		}
		if rerr != nil {
			// EOF with no valid pick: this run isn't really a person at a keyboard. Take the
			// documented headless error (the decision-table path), not a silent default.
			return usageErr("you have multiple agents - pass --agent <id|name> to choose one")
		}
		fmt.Fprintf(gio.err, "whisper: pick a number between 0 and %d.\n", len(choices))
	}
	if idx == 0 {
		name, err := requireName(opts, gio)
		if err != nil {
			return err
		}
		if _, terr := decideFlagSelection(true, name, choices); terr != nil {
			return terr
		}
		choice, err := mintAgent(c, name, "", true) // the account has agents: mint, never op:identity's reuse
		if err != nil {
			return err
		}
		return connectAndReport(opts, gio, choice)
	}
	return connectAndReport(opts, gio, choices[idx-1])
}

// connectAndReport is the tail of every guided branch: the connect step is live. Once
// the agent is chosen we persist it (so later commands bind to it with zero
// config), bring the egress up via the SHARED connect (op:connect → local proxy → fold
// verify), and print the ONE calm ✓-verified success line. --quiet prints ONLY
// socks5h://127.0.0.1:<port> (the load-bearing value). The bearer never appears anywhere.
//
// A persistent guided connect (bare `whisper` on a TTY) holds the terminal open as the
// egress until the user interrupts; a headless run prints the line and exits 0 (the
// local proxy is torn down - a headless caller that wants a held egress uses `whisper
// run`/`whisper connect`, which keep it alive for the child / the session).
//
// connectVia is a package var so a test drives the flow with a stub control plane.
func connectAndReport(opts guidedOptions, gio guidedIO, choice agentChoice) error {
	// Persist the selection: later `connect`/`status` bind to THIS identity.
	if choice.addr != "" {
		_ = client.SaveAgent(opts.agentFile, choice.addr)
	} else if choice.name != "" {
		_ = client.SaveAgent(opts.agentFile, choice.name)
	}
	return connectVia(opts, gio, choice)
}

// connectVia performs the real shared connect+verify for a chosen agent. Factored out
// (and a package var) so guided tests can inject a stub while production runs the live
// path. It binds egress to the chosen agent, folds verify in, and renders the result.
var connectVia = func(opts guidedOptions, gio guidedIO, choice agentChoice) error {
	c, err := resolveClient(true, false)
	if err != nil {
		return err
	}
	// detect-and-reuse: a live `whisper connect` daemon already serving this agent's /128
	// means the front door is ALREADY connected - report/hold through the running proxy instead
	// of opening a competing op:connect that would clobber (and on exit, kill) the daemon's
	// server-side peer. The reused session's Stop() is a no-op (local==nil), so neither the
	// quiet/headless teardown below nor a TTY hold can touch the daemon's tunnel.
	// A choice may carry only a NAME (an explicit --agent on the guided front
	// door, or an op:list row with no address column) - resolve it through the
	// SHARED resolver so op:connect gets the /128/id it understands. The common
	// picker path, where the choice already carries its address, passes through
	// with zero extra round-trips. The
	// choice is always explicit here (picked or flagged), never the persisted
	// file, so the stale-file fallback does not apply.
	rawSel := firstNonBlank(choice.addr, choice.name)
	cxa, cancela := ctx()
	sel, rerr := resolveAgentArg(c, cxa, rawSel, false, opts.agentFile)
	cancela()
	if rerr != nil {
		return rerr
	}
	// Reuse only a session proved to egress as this agent, exactly as `whisper run` does.
	cxr, cancelr := ctx()
	reused, perr := findProvenSession(cxr, c, sel, false)
	cancelr()
	if perr != nil {
		return perr
	}
	if reused != nil {
		if reused.name == "" {
			reused.name = choice.name
		}
		if opts.quiet {
			fmt.Fprintln(gio.out, reused.endpoint)
			reused.Stop() // no-op by design - the daemon owns the proxy
			return nil
		}
		writeSuccessLine(gio.out, gio.err, reused, false)
		if opts.tty {
			holdUntilSignal(reused) // parks; teardown no-ops (the daemon keeps serving)
			return nil
		}
		reused.Stop()
		return nil
	}

	args := map[string]any{}
	if sel != "" {
		args["agent"] = sel
	}
	// cx bounds ONLY the control call + the one-shot verify; it is NOT the proxy's lifetime
	// (the proxy is Background-rooted and ends only on Stop() - see egress.StartLocalProxy).
	// So we can cancel cx right after verify and the proxy stays LIVE for the hold below.
	cx, cancel := ctx()
	env, err := opConnect(cx, c, args)
	if err != nil {
		cancel()
		return err
	}
	if perr := envelopeError(env); perr != nil {
		cancel()
		return perr
	}
	name := choice.name
	if name == "" && !choice.reused { // a reused agent whose name nobody said is named by its address
		name = displayName(env.Result)
	}
	// The guided front door uses the default (socks5) tier - nil wgKey.
	sess, cerr := connectAndVerify(cx, c, env.Result, name, nil)
	cancel() // ends ONLY the control ctx; the proxy lives on until sess.Stop()
	if cerr != nil {
		return cerr
	}

	if opts.quiet {
		fmt.Fprintln(gio.out, sess.endpoint)
		sess.Stop()
		return nil
	}
	writeSuccessLine(gio.out, gio.err, sess, false)
	// A real terminal: hold the egress open until the user interrupts (the "front door"
	// stays connected). Headless: we already printed the verified line - tear down + exit
	// 0 (a script gates on the exit code; a held egress is `whisper run`/`connect`).
	if opts.tty {
		holdUntilSignal(sess)
		return nil
	}
	sess.Stop()
	return nil
}

// --- naming -----------------------------------------------------------------------

// requireName resolves the MANDATORY agent name for a create. --name wins; otherwise on a
// TTY we re-prompt until the user types a non-blank name; headless with no --name is a
// clear usage error (never a silent unnamed agent). All name validation lives
// in createAgent; this only secures a non-empty candidate to pass to it.
func requireName(opts guidedOptions, gio guidedIO) (string, error) {
	if n := strings.TrimSpace(opts.name); n != "" {
		return n, nil
	}
	if !opts.tty {
		return "", usageErr("--name is required to create an agent")
	}
	for {
		fmt.Fprint(gio.err, "Name: ")
		line, err := gio.in.ReadString('\n')
		name := strings.TrimSpace(line)
		if name != "" {
			return name, nil
		}
		if err != nil {
			// EOF with nothing typed: don't loop forever on a closed stdin.
			return "", usageErr("--name is required to create an agent")
		}
		fmt.Fprintln(gio.err, "whisper: a name is required - every agent has one.")
	}
}

// --- selection helpers ------------------------------------------------------------

// pickBySelector matches a --agent value against the fleet through the shared selector (label,
// id or /128; exact before case-folded; a tie refused). A miss is a clean not-found error
// (confined to the caller's tenant), never an opaque later failure.
func pickBySelector(choices []agentChoice, sel string) (agentChoice, error) {
	if ch, ok, err := selectAgent(choices, sel); err != nil {
		return agentChoice{}, err
	} else if ok {
		return ch, nil
	}
	return agentChoice{}, &client.ProblemError{Status: 404,
		Detail: fmt.Sprintf("agent %q not found in your account", sel)}
}

// parseMenuChoice maps a typed menu line to a menu index in [0, n], or -1 meaning
// "re-prompt" (the caller loops). 0 ⇒ create a new agent; 1..n ⇒ that agent. We are
// liberal in only one safe way - stray whitespace is trimmed - but a blank line, a
// non-number, a negative, or an out-of-range value all return -1 so the caller re-asks
// (never a silent default to agent #1, which would connect to the WRONG agent on a typo).
func parseMenuChoice(line string, n int) int {
	s := strings.TrimSpace(line)
	if s == "" {
		return -1 // blank ⇒ re-prompt (no silent "first agent" default)
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > n {
		return -1 // non-numeric / out of range ⇒ re-prompt
	}
	return v
}

// isNo reports whether a yes/no answer is an explicit "no" (Enter / anything else = yes).
func isNo(ans string) bool {
	switch strings.ToLower(strings.TrimSpace(ans)) {
	case "n", "no":
		return true
	default:
		return false
	}
}
