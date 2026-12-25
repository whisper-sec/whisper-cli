// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/egress"
)

// --- connect ---------------------------------------------------------------------

func newConnectCmd() *cobra.Command {
	var tier, label, email, name, agent, agentFile, configFile string
	var vin, ecuSerial string
	var verbose, ensure, adoptKey bool
	var port int
	var acceptPorts, acceptFrom []string
	var acceptPublic, acceptYes bool
	var share string
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Connect egress bound to your /128 (auto: Tier-1 WireGuard, falling back to Tier-1.5 SOCKS5)",
		Long: "Bring up a local, no-config egress bound to an existing agent's /128 and hold it\n" +
			"open. It prints ONE bearer/key-free local proxy string (socks5h://127.0.0.1:<port>)\n" +
			"- point ALL_PROXY / http_proxy at it and every connection leaves from your /128.\n\n" +
			"Tiers (--tier):\n" +
			"  auto    (default)  Negotiate the best tier: try Tier-1 (WireGuard) first, and on\n" +
			"                     ANY failure fall back to Tier-1.5 (SOCKS5) automatically. The\n" +
			"                     success line names the tier you landed on.\n" +
			"  wireguard          Tier-1: a ROUTED Whisper /128 over a userspace WireGuard tunnel\n" +
			"                     (wireguard-go netstack - still no root, no kernel wg, no TUN).\n" +
			"                     Your key is generated locally and never leaves this host; the\n" +
			"                     same local SOCKS5 endpoint fronts it, so tools need no change.\n" +
			"  socks5             Tier-1.5: a userspace SOCKS5/HTTPS egress, source-bound to your\n" +
			"                     /128 - no root, works everywhere.\n" +
			"An explicit --tier is forced exactly as asked - no auto-downgrade.\n\n" +
			"Which identity it binds: --agent <name|id|/128> pins a specific one; --create\n" +
			"--name <name> makes a new one; --name <name> alone uses the agent of that name.\n" +
			"Else the agent saved for this host in ~/.config/whisper/agent (written when you\n" +
			"pick or create one). With no saved agent, the one agent whose published identity\n" +
			"key is a key this host holds is this host's own, and is used and saved again. With\n" +
			"none of those it creates a NEW agent for this host and saves it, and on the routed\n" +
			"tier it publishes this host's identity key. It never picks another of your\n" +
			"account's agents for you, because on the WireGuard tier that would replace the\n" +
			"peer another host holds for it.\n" +
			"A saved agent your account no longer has is refused, naming your agents.\n\n" +
			"Every agent has a human name, so a create asks for --name (a terminal prompts;\n" +
			"headless --name is required). connect never mints an unnamed agent.\n\n" +
			"Inbound (--accept): on the routed tier this node's /128 answers only the ports you\n" +
			"open. `--accept 22` passes TCP on port 22 of the /128 to 127.0.0.1:22, and\n" +
			"`--accept 2222=127.0.0.1:22` maps one port to another. It is off by default and\n" +
			"admits your fleet only; --accept-from adds addresses or prefixes, and\n" +
			"--accept-public admits the whole internet once you confirm it. `whisper whale\n" +
			"status` lists what is accepted, and `whisper service install --accept 22 --now`\n" +
			"keeps it up across reboots.\n\n" +
			"Who may use it (--share): the local proxy admits your own user and refuses every\n" +
			"other local user unless it presents this session's credential (RFC 1929, or HTTP\n" +
			"Basic), kept owner-only in the .cred file beside the session record. --share\n" +
			"credential requires the credential from everyone; --share any admits every local\n" +
			"user, as before. A process of your own user is trusted either way, including a\n" +
			"--network=host container running as your uid.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mode, serr := egress.ParseShareMode(share)
			if serr != nil {
				return usageErr("%s", serr.Error())
			}
			setHolderShareMode(mode)
			if mode == egress.ShareAny && !g.quiet {
				fmt.Fprintln(os.Stderr, "whisper: --share any: EVERY local user and process can use this connection and leave from your /128")
			}
			// --ensure: the IDEMPOTENT daemon path (used by `whisper init claude` + the
			// SessionStart hook). Reuse a live proxy on the project's pinned port, else spawn
			// the tunnel DETACHED and wait (bounded) until it's live. It does NOT hold this
			// process open - the daemon does. Reads .whisper/config (via --config or discovery).
			if adoptKey && !isAutoTier(tier) && !isWireGuardTier(tier) {
				return usageErr("--adopt-key publishes the routed tier's identity key; use it without --tier, or with --tier wireguard")
			}
			if adoptKey && ensure {
				return usageErr("--adopt-key is a one-off request; run it as a plain `whisper connect --adopt-key`, then use --ensure as usual")
			}
			// --accept: validated, and the public form confirmed, before anything is
			// built. It needs the routed tier, because only a routed node has a /128 to answer on.
			acceptReq, aerr := buildAcceptRequest(acceptPorts, acceptFrom, acceptPublic)
			if aerr != nil {
				return usageErr("%s", aerr.Error())
			}
			if acceptReq != nil {
				if ensure {
					return usageErr("--accept is held by a connection that stays up; for a project, write it into the " +
						"service with `whisper service install --accept ...`, or run `whisper connect --accept ...` itself")
				}
				switch {
				case isAutoTier(tier):
					tier = tierWireGuard // no fallback: Tier-1.5 has no /128 of its own to answer on
				case !isWireGuardTier(tier):
					return usageErr("--accept answers on this node's own /128, which only the routed tier has; "+
						"drop --tier %s, or use --tier wireguard", tier)
				}
				if cerr := confirmAcceptPublic(acceptReq, acceptYes); cerr != nil {
					return cerr
				}
			}
			if ensure {
				return runEnsure(configFile, port)
			}

			// A connect that cannot start says why where a person will look, not only on a
			// stderr that a launchd job sends to /dev/null: the refusal is recorded for the
			// panel, and the line printed here names the reason and the fix (connect_refusal.go).
			// identityGone is the one fact the body learns without a typed error.
			identityGone := false
			// Where the agent this attempt tried to bind came from, and what it was, so the
			// panel offers a one-click fix only for the device's own binding, never for an
			// agent a person named.
			refusalSource, refusalSelector := "none", ""
			err := func() error {
				// The tier itself is decided below (auto vs forced); args carries everything
				// tier-independent - each attempt adds its own tier + keys on a copy.
				args := map[string]any{}
				// --name / --label both mean the agent's human name → the server LABEL,
				// consistent with `whisper create`. --name wins; --label is the legacy
				// spelling. (It is NOT a separate friendly_name field - that left the agent
				// unnamed.)
				chosenName := firstNonBlank(name, label)
				if v := strings.TrimSpace(chosenName); v != "" {
					args["label"] = v
				}
				if email != "" {
					args["contact_email"] = email
				}
				// Automotive vehicle/ECU identity: bind this routed /128 to the vehicle's
				// own VIN (+ optional ECU serial) as NAMED op:connect args, so the car derives the
				// SAME identity every time it connects. --ecu-serial needs --vin (the ECU is scoped
				// within its vehicle). No-op for the non-vehicle common case.
				if v := strings.TrimSpace(vin); v != "" {
					args["vin"] = v
					if s := strings.TrimSpace(ecuSerial); s != "" {
						args["ecu_serial"] = s
					}
				} else if strings.TrimSpace(ecuSerial) != "" {
					return usageErr("--ecu-serial needs --vin (the ECU is identified within its vehicle)")
				}
				// Agent selection: the one rule every connect-shaped command shares
				// (agent_pick.go). --agent; --create/--name; this host's saved agent (a saved
				// agent the account no longer knows is refused); otherwise a NEW agent, named
				// with --name or at the prompt, and saved so the next connect binds it again.
				// It used to end in "no selector", which let the control plane hand this host an
				// existing agent of the account and, on the routed tier, replace its peer.
				// Provenance (flag vs file) feeds the refusal record the panel reads.
				rawSel, selFromFile, selErr := resolveAgentSelectorSource(agent, agentFile)
				if selErr != nil {
					return selErr
				}
				refusalSelector = rawSel
				switch {
				case selFromFile:
					refusalSource = "file"
				case rawSel != "":
					refusalSource = "flag"
				}

				c, err := resolveClient(true, false)
				if err != nil {
					return err
				}
				if acceptReq != nil {
					fcx, fcancel := context.WithTimeout(context.Background(), acceptStartupBudget)
					plan := newAcceptPlan(fcx, c, acceptReq, foregroundLogf())
					fcancel()
					defer installAcceptPlan(plan)()
				}
				// With --agent, --name is the label op:connect carries, not a
				// second selector, so the pick sees it only when no agent was named.
				pickName := chosenName
				if strings.TrimSpace(agent) != "" {
					pickName = ""
				}
				wait := newControlWait(c, nil)
				pick, perr := pickAgent(c, agentPickOpts{
					wait:  wait,
					agent: agent, agentFile: agentFile, create: g.create, name: pickName, email: email,
					command: "whisper connect",
				})
				identityGone = pick.identityGone
				if perr != nil {
					return perr
				}
				sel := pick.sel
				if note := peerReplacementNote(pick, tier); note != "" && !g.quiet {
					fmt.Fprintln(os.Stderr, note)
				}
				if sel != "" {
					args["agent"] = sel
				}
				if adoptKey {
					// The user's own request, by name, to publish this host's key. It rides
					// only this command's first connect: renewals and the Tier 1.5 leg strip it.
					args["adopt_identity_key"] = true
				}

				// The tier decision (the robustness default): NO --tier (or --tier auto)
				// negotiates the best tier - Tier-1 (WireGuard) first under a short bound,
				// auto-downgrading to Tier-1.5 (SOCKS5) on ANY failure; the success line then
				// names the tier it landed on. An EXPLICIT --tier forces exactly that tier -
				// no downgrade, a clear error if it cannot. Both modes run the SAME
				// connectTierAttempt body: per-tier key prep (WG keypair + identity
				// key, public halves only on the wire), op:connect, local bring-up, verify -
				// and never surface a secret (the sanitized renderConnect runs after).
				//
				// cx is the SHORT control ctx - it bounds op:connect + the one-shot verify and
				// is cancelled on return. It is NOT the proxy's lifetime: the proxy is
				// Background-rooted and ends ONLY on Stop() (see egress.StartLocalProxy), so the
				// 30s timeout firing here can never tear down a held-open connect.
				//
				// --port pins the local loopback port (0 ⇒ a free one); the attempt routes it
				// through connectAndVerifyOnPort directly (a pinned port binds a REAL socket
				// the connectAndVerify test stubs must not shadow).
				// Refuse up front, rather than cut its tunnel at the box, when an enforced run
				// holds this agent; held for the whole session, released when the command returns.
				agentLock, lerr := lockAgentForConnect(sel)
				if lerr != nil {
					return lerr
				}
				defer func() { agentLock.Release() }()
				var sess *egressSession
				cerr := wait.do(func(cx context.Context) (aerr error) {
					if isAutoTier(tier) {
						sess, aerr = negotiateConnect(cx, c, args, sel, port)
					} else {
						sess, aerr = connectTierAttempt(cx, c, args, tier, sel, port)
					}
					return aerr
				})
				if cerr != nil {
					return proveIdentityAfterCheck(c, cerr)
				}
				// Held: whatever stopped the last attempt is no longer true, and a fix that was
				// waiting for this session to come up has finished.
				if agentLock == nil {
					if agentLock, lerr = lockAgentForConnect(sess.addr); lerr != nil {
						sess.Stop()
						return lerr
					}
				}
				clearConnectRefusal()
				clearEnrollResult()
				// A persistent `whisper connect` keeps the proxy alive for the WHOLE session:
				// print the success line, then hold until the user interrupts. The proxy stays
				// LIVE through the hold (its lifetime is Stop(), not cx) - holdUntilSignal calls
				// sess.Stop() on SIGINT/SIGTERM. `--quiet` prints ONLY socks5h://127.0.0.1:<port>
				// and holds silently. For one-shot scripted use prefer `whisper run`/`whisper ip`.
				renderConnect(sess, verbose)
				// A Tier 1 tunnel whose box drops its peer is re-connected by the hold (see
				// session_renew.go), for the same agent and with the same identity key.
				if isWireGuardTier(sess.tier) {
					sess.renew = renewerFor(c, args, sess, sess.negotiated, sel)
				}
				holdUntilSignal(sess)
				return nil
			}()
			if err != nil {
				r := classifyConnectRefusal(err, identityGone, port, firstNonBlank(tier, "auto"))
				r.Source, r.Selector = refusalSource, refusalSelector
				var gone *identityGoneError
				if errors.As(err, &gone) && gone.selector != "" {
					r.Selector = gone.selector
				}
				writeConnectRefusal(r)
				return &connectRefusedError{refusal: r, err: err}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&tier, "tier", "", "egress tier: auto (default: wireguard, falling back to socks5) | wireguard | socks5 | anyip - an explicit tier is forced, no downgrade")
	cmd.Flags().StringVar(&label, "label", "", "legacy alias for --name (--name wins)")
	cmd.Flags().StringVar(&email, "email", "", "public contact email (opt-in)")
	cmd.Flags().StringVar(&name, "name", "", "the agent's human name (required to create one; maps to the server label)")
	cmd.Flags().StringVar(&agent, "agent", "", "bind egress to this agent (id or /128); overrides the persisted agent")
	cmd.Flags().BoolVar(&adoptKey, "adopt-key", false, "publish this host's identity key for the agent, replacing its published TLSA/SSHFP/OPENPGPKEY (Tier 1 only; use once, when this host should hold the key; a key the agent already holds is replaced by the owner's signed recovery)")
	cmd.Flags().StringVar(&vin, "vin", "", "bind this routed /128 to a vehicle VIN (automotive; op:connect)")
	cmd.Flags().StringVar(&ecuSerial, "ecu-serial", "", "an ECU serial to combine with --vin (automotive)")
	_ = cmd.Flags().MarkHidden("label") // --name is the documented spelling
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	cmd.Flags().BoolVar(&verbose, "verbose", false, "show the full egress detail block (default: one line)")
	cmd.Flags().BoolVar(&ensure, "ensure", false, "idempotent: reuse a live proxy on the project's port, else start the tunnel as a detached daemon (used by `whisper init claude`)")
	cmd.Flags().IntVar(&port, "port", 0, "pin the local proxy to a fixed loopback port (default: a free one)")
	cmd.Flags().StringSliceVar(&acceptPorts, "accept", nil, "answer TCP on this node's /128 and pass it to a local service: 22, or 2222=127.0.0.1:22 (repeatable; off by default; your fleet only)")
	cmd.Flags().StringSliceVar(&acceptFrom, "accept-from", nil, "also admit these source addresses or prefixes to the accepted ports (repeatable)")
	cmd.Flags().BoolVar(&acceptPublic, "accept-public", false, "admit THE WHOLE INTERNET to the accepted ports, not only your fleet (asks you to confirm)")
	cmd.Flags().BoolVar(&acceptYes, "yes", false, "confirm --accept-public without the prompt (scripts)")
	cmd.Flags().StringVar(&configFile, "config", "", "path to a project's .whisper/config (for --ensure; default: discovered from the cwd)")
	cmd.Flags().StringVar(&share, "share", "owner", "who may use the local proxy without its credential: owner (your user) | credential (nobody) | any (every local user)")
	return cmd
}

// runEnsure is the body of `whisper connect --ensure`: resolve the project config (a pinned
// --port overrides the config's port - used by `init` before the config exists / to re-pin),
// then idempotently reuse-or-spawn the detached daemon and print a calm one-liner. It returns
// 0 when the proxy is live (reused OR freshly started), so a SessionStart hook gates on the
// exit code.
func runEnsure(configFile string, portOverride int) error {
	p, cfg, err := loadProjectConfig(configFile)
	if err != nil {
		return err
	}
	if portOverride > 0 {
		cfg.Port = portOverride
	}
	if strings.TrimSpace(cfg.Agent) == "" {
		// Said here, before a daemon is spawned to say it where nobody reads it.
		return errNoProjectAgent
	}
	if !g.quiet && !probeWhisperProxy(cfg.Port) {
		// Nothing serves yet, so a daemon is about to be started. It has no terminal, so what only
		// a person can read is settled first: the control API is there, and it takes the key. Not
		// under --quiet, which is how a session hook asks: a session start must not be held for it,
		// and the daemon waits for the control API by itself.
		if rerr := controlReady(); rerr != nil {
			return rerr
		}
	}
	spawnPIDFileRefused = "" // this run's spawn, if any, says its own
	_, alreadyLive, derr := ensureDaemon(p, cfg)
	// A pidfile that was refused is part of the verdict, success or not: the refusal itself is
	// unchanged, and the one line saying so travels with the answer instead of beside it.
	note := ensurePIDFileNote(cfg.Port, cfg.Agent)
	if derr != nil {
		if note == "" {
			return derr
		}
		var pe *client.ProblemError
		if errors.As(derr, &pe) {
			folded := *pe
			folded.Detail = pe.Detail + "; " + note
			return &folded
		}
		return fmt.Errorf("%w; %s", derr, note)
	}
	if !g.quiet || note != "" {
		verdict := fmt.Sprintf("whisper: connection up on 127.0.0.1:%d", cfg.Port)
		if alreadyLive {
			verdict = fmt.Sprintf("whisper: connection already live on 127.0.0.1:%d", cfg.Port)
		}
		if note != "" {
			verdict += "; " + note
		}
		fmt.Fprintln(os.Stderr, verdict)
	}
	return nil
}

// resolveAgentSelector picks the agent selector for op:connect in precedence order:
// the explicit --agent flag wins; else the persisted agent file (written by install.sh);
// else "" (no selector ⇒ the server's reuse-most-recent default). Trimmed; an empty flag
// AND an absent/blank file yield "" so the arg is omitted entirely - zero-config by default.
// Thin wrapper over resolveAgentSelectorSource (agent_resolve.go), which additionally
// reports the flag-vs-file provenance the stale-file refusal needs.
func resolveAgentSelector(flagAgent, agentFile string) string {
	sel, _, _ := resolveAgentSelectorSource(flagAgent, agentFile)
	return sel
}

// resolveConnectAgent turns a raw connect selector into what op:connect actually
// understands - a /128 or an agent id - by resolving a bare human display name
// client-side. A /128 (has a colon, per looksLikeV6) passes straight through with no
// extra round-trip: the common persisted-default/--agent <addr> paths pay nothing.
// Anything else (an id or a display name like "scout") is checked against the
// account's agents (op:list) by selectAgent and resolves to that agent's /128: an exact
// id/label/address match first, else a CASE-INSENSITIVE one, so `--agent scout` and
// `--agent Scout` both work, the same way `whisper list` displays it, and a selector two
// agents answer to is refused with both named. No match at all is a clear, actionable error
// naming the real candidates, never the control plane's opaque "not found".
func resolveConnectAgent(c *client.Client, cx context.Context, sel string) (string, error) {
	sel = strings.TrimSpace(sel)
	if sel == "" || looksLikeV6(sel) {
		return sel, nil
	}
	choices, err := listAgents(c, cx)
	if err != nil {
		return "", err
	}
	// The shared selector: an exact label, id or /128 wins over a case-folded one, and two agents
	// answering at the same strength is refused rather than settled by row order. Prefer
	// the /128 for the returned selector.
	if ch, ok, aerr := selectAgent(choices, sel); aerr != nil {
		return "", aerr
	} else if ok {
		return firstNonBlank(ch.addr, ch.id, ch.name), nil
	}
	var candidates []string
	for _, ch := range choices {
		if ch.name != "" {
			candidates = append(candidates, ch.name)
		}
	}
	if len(candidates) == 0 {
		return "", &client.ProblemError{Status: 404,
			Detail: fmt.Sprintf("no agent named %q; run 'whisper list' or pass --agent <id|/128>", sel)}
	}
	return "", &client.ProblemError{Status: 404,
		Detail: fmt.Sprintf("no agent named %q - you have: %s (run 'whisper list' or pass --agent <id|/128>)",
			sel, strings.Join(candidates, ", "))}
}

// renderConnect prints the lean, Scandinavian result of a verified connect:
// by default ONE human line on stderr - `Connected as <name> - <addr> ✓ verified` -
// and NOTHING on stdout. --quiet prints ONLY the bearer-free local endpoint
// (socks5h://127.0.0.1:<port>) on stdout. --verbose adds the local-endpoint detail
// (NO server proxy strings - they carry the bearer, so they are NEVER rendered: the
// connection_string/http_proxy/socks5_endpoint fields are deliberately dropped, for
// bearer hygiene).
func renderConnect(sess *egressSession, verbose bool) {
	if g.jsonOut {
		// Scriptable, SANITIZED shape - the bearer/key-free local endpoint + the verified /128
		// + the active tier (and, for WireGuard, tunnel health). NEVER the raw control-plane
		// envelope (it carries the et_ bearer / minted WG private key in its fields).
		out := map[string]any{
			"endpoint": sess.endpoint, // socks5h://127.0.0.1:<port> (no secret)
			"address":  sess.addr,
			"verified": sess.verified,
			"tier":     orVal(sess.tier, "socks5"),
		}
		if sess.negotiated {
			out["negotiated"] = true // AUTO mode picked the tier (scripts can tell forced from landed)
		}
		if h, ok := sess.tunnelHealthy(); ok {
			out["tunnel_healthy"] = h
		}
		emitJSONValue(out)
		return
	}
	if g.quiet {
		// Only the load-bearing value: the bearer/key-free local endpoint.
		fmt.Fprintln(os.Stdout, sess.endpoint)
		return
	}
	writeSuccessLine(io.Discard, os.Stderr, sess, false)
	if verbose {
		// The local connection detail ONLY - never a server proxy string / WG key (secret-free).
		if sess.tier != "" {
			fmt.Fprintf(os.Stderr, "  %-12s %s\n", "tier", connectTierLabel(sess.tier))
		}
		if sess.endpoint != "" {
			fmt.Fprintf(os.Stderr, "  %-12s %s\n", "proxy", sess.endpoint)
		}
		if sess.addr != "" {
			fmt.Fprintf(os.Stderr, "  %-12s %s\n", "address", sess.addr)
		}
		if h, ok := sess.tunnelHealthy(); ok {
			state := "up"
			if !h {
				state = "handshaking…"
			}
			fmt.Fprintf(os.Stderr, "  %-12s %s\n", "tunnel", state)
		}
	}
}

// connectTierLabel renders a plain, human label for the active tier:
// WireGuard is a routed Whisper /128 over a userspace tunnel; socks5/anyip is the source-bound
// egress. Never overclaims - the label matches what the transport actually is.
func connectTierLabel(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "wireguard", "wg":
		return "wireguard (Tier-1 routed /128, userspace, no root)"
	case "anyip":
		return "anyip (Tier-1.5 egress)"
	default:
		return "socks5 (Tier-1.5 egress)"
	}
}

// displayName pulls a friendly agent name from the op:connect result for the success
// line (the canonical FQDN's first label, e.g. "scout" from "scout.agents.…"). Empty
// when unknown - writeSuccessLine then falls back to the /128.
func displayName(res *client.Result) string {
	recs := res.Records()
	if len(recs) == 0 {
		return ""
	}
	fqdn := trimDot(field(recs[0], "fqdn"))
	if fqdn == "" {
		return ""
	}
	if i := strings.IndexByte(fqdn, '.'); i > 0 {
		return fqdn[:i]
	}
	return fqdn
}

// holdUntilSignal blocks a persistent `whisper connect` until the user interrupts
// (Ctrl-C / SIGTERM), then tears the local proxy down cleanly. A persistent connect is
// the "hold this terminal open as my egress" mode; one-shot scripted use should prefer
// `whisper run` (spawns a child) or `whisper ip` (verifies and exits).
//
// It is a package var so a command test can replace it with an immediate, non-blocking
// teardown (a test must not park on a real signal).
//
// A held-open session is registered in the local session registry for its whole hold, so
// a one-shot (`whisper ip`/`run`/`claude`) detects it and REUSES the running proxy instead of
// opening a competing op:connect that would clobber (and on exit, kill) this session's
// server-side peer. Owner-guarded: a REUSED session (local==nil) is neither written nor cleared.
var holdUntilSignal = holdUntilSignalLive

// holdUntilSignalLive is the real hold, which a test can drive with its own tick and signal.
func holdUntilSignalLive(sess *egressSession) {
	stopping := holdsStopping() // before the record is visible, so no stop can be missed
	writeSessionRecord(sess)
	// Watch the session until the signal, renewing a Tier 1 tunnel whose box has dropped it,
	// then stop whatever session is current and clear its record.
	superviseUntilSignalFrom(sess, foregroundLogf(), stopping)
	if !g.quiet {
		fmt.Fprintln(os.Stderr, "whisper: disconnected.")
	}
}

// foregroundLogf is a persistent connect's line out: stderr, silent under --quiet so a scripted
// endpoint capture stays clean, the same rule the tunnel's own notes follow.
func foregroundLogf() func(string, ...any) {
	if g.quiet {
		return nil
	}
	return func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
}
