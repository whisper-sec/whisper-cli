// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/enforce"
	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// whisperPrefix is the Whisper agent address space (2a04:2a01::/32, announced by
// AS219419). The egress source MUST land inside it AND equal the selected agent's
// /128 for `whisper ip` to report verified. This is the node-free, third-party-free
// replacement for any node+ipify launcher.
//
// It is the agent block of the installation in effect (instcfg); the public one's is above.
func whisperPrefix() netip.Prefix { return instcfg.AgentPrefix() }

// newIPCmd is `whisper ip [--json]`: bring up (or reuse) the local egress
// proxy, HTTP GET the keyless Whisper echo THROUGH it, and assert the observed source
// IP is within 2a04:2a01::/32 AND == the selected agent's /128. It prints ONE green
// line `<addr> ✓ egress verified` (or --json {ip,verified,agent}); EXIT CODE is the
// answer (0 = verified, 1 = not) so scripts, agents and the test harness can gate on it.
func newIPCmd() *cobra.Command {
	var agent, agentFile string
	cmd := &cobra.Command{
		Use:   "ip",
		Short: "Show and verify your egress IP (proves it's your Whisper /128)",
		Long: "Prove your traffic leaves from YOUR Whisper identity. It brings up the local\n" +
			"Whisper connection, asks a Whisper-owned endpoint what source address it sees,\n" +
			"and checks that address is your agent's /128 (inside 2a04:2a01::/32).\n\n" +
			"Exit 0 = verified (the egress IS your /128); exit 1 = not verified (a plain\n" +
			"remediation line tells you what to run). `--json` emits {ip,verified,agent}.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if addr := strings.TrimSpace(os.Getenv(enforcedAddrEnv)); addr != "" && enforce.InsideEnforced() {
				return enforcedIP(addr)
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			// The shared selection rule (agent_pick.go): --agent, then this host's saved
			// agent (a stale one is refused, naming the account's agents), then a `whisper
			// connect` running here. `ip` verifies and never creates, so with none of those it
			// refuses, naming the fix. It used to send op:connect with no selector and verify
			// whichever existing agent the control plane picked.
			opts := agentPickOpts{agent: agent, agentFile: agentFile, noCreate: true, nameless: true, command: "whisper ip"}
			if strings.TrimSpace(agentFile) == "" {
				opts.hostSession = func() (*egressSession, error) {
					cx, cancel := ctx()
					defer cancel()
					if s, ok := findLiveSession(cx, c, ""); ok {
						return s, nil
					}
					return nil, nil
				}
			}
			pick, rerr := pickAgent(c, opts)
			if rerr != nil {
				return rerr
			}
			sel := pick.sel
			cx, cancel := ctx()
			defer cancel()
			// Detect-and-reuse: when a long-lived `whisper connect` daemon on this host
			// already serves the target /128, verify THROUGH its live proxy instead of opening
			// a competing op:connect (which would replace - and on our exit, remove - the
			// daemon's server-side peer, killing its tunnel). The verify below is the SAME
			// echo-through-the-egress assertion, so a wrong/mismatched egress is still caught.
			var sess *egressSession
			if reused, ok := findLiveSession(cx, c, sel); ok {
				if reused.refused != nil {
					return reused.refused
				}
				if err := verifyEgress(cx, c, reused); err != nil {
					if g.jsonOut {
						emitJSONValue(map[string]any{"ip": "", "verified": false, "agent": sel})
					}
					return err
				}
				sess = reused
			} else {
				args := map[string]any{}
				if sel != "" {
					args["agent"] = sel
				}
				env, err := opConnect(cx, c, args)
				if err != nil {
					return err
				}
				if perr := envelopeError(env); perr != nil {
					return perr
				}
				// Bring the egress up, fetch the echo THROUGH it, assert == /128. `whisper ip`
				// uses the default tier (the verify is identical across tiers) - nil wgKey.
				sess, err = connectAndVerify(cx, c, env.Result, "", nil)
				if err != nil {
					// A clean, non-leaky failure: render the remediation + a non-zero exit.
					if g.jsonOut {
						emitJSONValue(map[string]any{"ip": "", "verified": false, "agent": sel})
					}
					return err
				}
			}
			defer sess.Stop() // one-shot: tear OUR proxy down on return (a REUSED session no-ops)
			if g.jsonOut {
				emitJSONValue(map[string]any{"ip": sess.addr, "verified": sess.verified, "agent": agentDisplay(sess, sel)})
				return nil
			}
			// ONE green line (the address is the load-bearing value → stdout).
			fmt.Fprintln(os.Stdout, green(sess.addr+"  ✓ egress verified"))
			return nil
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", "verify THIS agent's egress (id or /128); overrides the persisted agent")
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	return cmd
}

// enforcedIP is `whisper ip` inside an enforced agent. There is no proxy to bring up and no key
// to spend. On Linux the namespace's network IS the tunnel, so the keyless echo is asked directly;
// on macOS it is asked directly too, and the Whisper network extension carries that direct dial
// into the tunnel, which is the very property an enforced run exists for. On Windows the local
// proxy is the agent's only door, so it is asked through the proxy the run put in the environment.
// Either way the source the echo saw must be the /128 the agent
// was enforced as.
func enforcedIP(addr string) error {
	c, err := resolveClient(false, false)
	if err != nil {
		return err
	}
	cx, cancel := ctx()
	defer cancel()
	observed, oerr := enforcedEcho(cx, c, runtime.GOOS, os.Getenv)
	verified := oerr == nil && inWhisperRange(observed) && sameIP(observed, addr)
	if g.jsonOut {
		emitJSONValue(map[string]any{"ip": observed, "verified": verified, "agent": addr, "enforced": true})
		if !verified {
			os.Exit(1)
		}
		return nil
	}
	if oerr != nil {
		return &client.ProblemError{Status: 502, Detail: "the Whisper echo could not be reached from inside the " +
			"enforced agent, which means the tunnel is not carrying right now (connections are refused, not leaked)"}
	}
	if !verified {
		return &client.ProblemError{Status: 502, Detail: "the egress seen from inside this enforced agent is " +
			observed + ", not " + addr}
	}
	fmt.Fprintln(os.Stdout, green(observed+"  ✓ egress verified (enforced)"))
	return nil
}

// enforcedEcho asks the keyless echo the way an enforced agent on goos can reach it: through the
// proxy named in its environment on Windows, directly elsewhere.
func enforcedEcho(cx context.Context, c *client.Client, goos string, getenv func(string) string) (string, error) {
	if goos == "windows" {
		ep := strings.TrimSpace(getenv("ALL_PROXY"))
		if ep == "" {
			ep = strings.TrimSpace(getenv("all_proxy"))
		}
		return c.ObservedEgressIP(cx, ep)
	}
	return c.DirectEgressIP(cx)
}

// agentDisplay picks the most useful agent identifier for the --json `agent` field:
// the explicit selector if any, else the verified /128.
func agentDisplay(s *egressSession, sel string) string {
	if sel != "" {
		return sel
	}
	return s.addr
}

// green wraps s in a green SGR sequence when colour is enabled (a real stdout TTY,
// NO_COLOR/--no-color honoured); otherwise it returns s unchanged.
func green(s string) string {
	if !colorEnabled() {
		return s
	}
	return "\033[32m" + s + "\033[0m"
}

// inWhisperRange reports whether addr (a string IP literal) parses to an IPv6 address
// inside 2a04:2a01::/32. A non-parseable or out-of-range address is false (the egress
// is NOT a Whisper /128 - verification fails).
func inWhisperRange(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	return whisperPrefix().Contains(a)
}

// sameIP reports whether two IP literals are the SAME address (normalized compare, so
// 2a04:2a01:0:53::5 and its fully-expanded form match). A parse failure on either side
// is a non-match (conservative: never claim a match we can't prove).
func sameIP(a, b string) bool {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return x == y
}
