// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// --- policy ----------------------------------------------------------------------

func newPolicyCmd() *cobra.Command {
	var block, allow []string
	var def, mode, retention, ofAgent string
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Read or set your per-tenant DNS resolver policy (op:policy)",
		Long: "Set the caller's per-tenant DNS policy (op:policy). With NO flags it READS the\n" +
			"current policy back. --default allow|deny sets the default action; repeat --block\n" +
			"/--allow for list entries (max 1000 combined). A list entry is a domain and covers\n" +
			"that domain and every subdomain of it, so evil.com already covers a.evil.com; the\n" +
			"*.evil.com spelling is accepted and means the same rule. --mode picks how names resolve\n" +
			"(graph-only | hybrid | always-forward); --retention sets how many days ordinary\n" +
			"DNS/query logs are kept (0-3650). Only the flags you pass are changed - anything\n" +
			"you leave off keeps its current value, the lists included: omitting --allow keeps the\n" +
			"allow list you already have. To CLEAR a list rather than keep it, pass it explicitly\n" +
			"empty over the API (allow: []).\n\n" +
			"--agent <name|id|/128> reads or sets the rules on that one device's address instead of\n" +
			"the tenant's policy. For lookups from that address, or over the device's own DoH URL,\n" +
			"they stand in for the tenant's policy. Over its Private DNS host (DNS over TLS) they\n" +
			"are asked beside the device's own policy, and a name either one blocks is blocked.\n\n" +
			"--of-agent <name|id|/128> reads or sets the policy the agent or device carries itself,\n" +
			"the one it follows wherever it looks names up and no rules stand on its address. Only\n" +
			"the account's own key can use it. A device has one, and so has an agent made with\n" +
			"`whisper create --register`; any other agent follows the tenant's policy, and setting\n" +
			"its own is refused. Pass one of --agent and --of-agent, not both.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			args := map[string]any{}
			if len(block) > 0 {
				args["block"] = toAnySlice(block)
			}
			if len(allow) > 0 {
				args["allow"] = toAnySlice(allow)
			}
			if def != "" {
				args["default"] = def
			}
			// Only send mode/retention when the caller actually passed the flag, so an
			// unset flag never clobbers a value already stored server-side.
			if cmd.Flags().Changed("mode") {
				m, err := normalizePolicyMode(mode)
				if err != nil {
					return err
				}
				args["mode"] = m
			}
			if cmd.Flags().Changed("retention") {
				days, err := parseRetentionDays(retention)
				if err != nil {
					return err
				}
				args["retention"] = days
			}
			of := strings.TrimSpace(ofAgent)
			if cmd.Flags().Changed("of-agent") {
				if of == "" {
					return usageErr("--of-agent needs an agent: its name, its id or its /128")
				}
				if strings.TrimSpace(g.agent) != "" {
					return usageErr("--agent and --of-agent name two different policies: pass one of them")
				}
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			cx, cancel := ctx()
			defer cancel()
			// --agent (the global selector) scopes the call to that device's own policy:
			// op:policy takes the device by {address} or {agent}. It used to be accepted and
			// ignored, so `whisper policy --agent X --default deny` set the WHOLE tenant to deny.
			// A name resolves through the shared resolver, like every other selector.
			if sel := strings.TrimSpace(g.agent); sel != "" {
				resolved, rerr := resolveAgentArg(c, cx, sel, false, "")
				if rerr != nil {
					return rerr
				}
				if looksLikeV6(resolved) {
					args["address"] = resolved
				} else {
					args["agent"] = resolved
				}
			}
			// --of-agent: the agent's own policy, which is another one than the rules on its address.
			if of != "" {
				resolved, rerr := resolveAgentArg(c, cx, of, false, "")
				if rerr != nil {
					return rerr
				}
				args["of_agent"] = resolved
			}
			env, err := c.Agents(cx, "policy", args)
			if err != nil {
				return err
			}
			handled, perr := renderEnvelope(env)
			if handled || perr != nil {
				return perr
			}
			renderKeyValue(env.Result, "POLICY")
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&block, "block", nil, "a name to block (repeatable)")
	cmd.Flags().StringArrayVar(&allow, "allow", nil, "a name to allow (repeatable)")
	cmd.Flags().StringVar(&def, "default", "", "default action: allow | deny")
	cmd.Flags().StringVar(&ofAgent, "of-agent", "", "read or set this agent's or device's own policy, by name, id or /128 (account key only)")
	cmd.Flags().StringVar(&mode, "mode", "", "resolution mode: graph-only | hybrid | always-forward")
	cmd.Flags().StringVar(&retention, "retention", "", "days to keep ordinary DNS/query logs (0-3650); 0 = keep none (the security floor - firewall-deny / SSRF-block / budget-breach - is still retained for a fixed operator window)")
	return cmd
}

// normalizePolicyMode validates and canonicalises a --mode value. Postel: we ACCEPT it
// liberally (case-insensitive, and either underscores or hyphens as the word separator) and
// EMIT it strictly as one of the three canonical hyphenated tokens the control plane stores.
// An unrecognised value fails with a clear, actionable message - never an opaque error.
func normalizePolicyMode(raw string) (string, error) {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "_", "-")
	switch s {
	case "graph-only", "hybrid", "always-forward":
		return s, nil
	default:
		return "", usageErr("invalid --mode %q: choose one of graph-only, hybrid, or always-forward", raw)
	}
}

// parseRetentionDays validates a --retention day count and returns it as an int in [0,3650]
// (~10 years). A non-integer or out-of-range value fails with a clear, helpful message.
// 0 means keep no ordinary DNS/query logs; the non-suppressible security floor
// (firewall-deny / SSRF-block / budget-breach) is still retained for a fixed operator window.
func parseRetentionDays(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	days, err := strconv.Atoi(s)
	if err != nil {
		return 0, usageErr("invalid --retention %q: give a whole number of days between 0 and 3650", raw)
	}
	if days < 0 || days > 3650 {
		return 0, usageErr("invalid --retention %d: must be between 0 and 3650 days (~10 years)", days)
	}
	return days, nil
}

// renderKeyValue prints a key/value result table (op:policy returns key,value rows).
func renderKeyValue(res *client.Result, title string) {
	recs := res.Records()
	if len(recs) == 0 {
		fmt.Fprintf(os.Stderr, "whisper: no %s set\n", title)
		return
	}
	rows := make([][]string, 0, len(recs))
	for _, r := range recs {
		rows = append(rows, []string{field(r, "key", "action", "match"), field(r, "value")})
	}
	printTable([]string{"KEY", "VALUE"}, rows)
}

func toAnySlice(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}
