// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// rulechannel.go is the owner's side of the channel that hands signed documents to
// hosts. The control plane keeps the bytes and the keys that may publish; it
// signs nothing, and every host verifies what it is given.

// ruleChannel is one kind of signed document.
type ruleChannel struct {
	kind string // as the control plane names it
	what string // as a person does
	// addresses is set when each document is for one host: it finds the address each file is for.
	addresses             func(given, paths, docs []string) ([]string, error)
	publishNote, waitNote string // what the help of publish and hosts adds
}

// ruleChannelCall is one call to the control plane; a test puts its own here.
var ruleChannelCall = func(ctx context.Context, op string, args map[string]any) (*client.Envelope, error) {
	c, err := resolveClient(true, true)
	if err != nil {
		return nil, err
	}
	env, err := c.Agents(ctx, op, args)
	if err != nil {
		return nil, err
	}
	return env, envelopeError(env)
}

// ruleChannelRows are the documents of a reply: the item of each row of this kind.
func (r ruleChannel) rows(env *client.Envelope) []map[string]any {
	var out []map[string]any
	if env == nil {
		return nil
	}
	for _, row := range env.Result.Records() {
		if item, ok := row["item"].(map[string]any); ok && field(row, "kind") == r.kind {
			out = append(out, item)
		}
	}
	return out
}

func (r ruleChannel) act(ctx context.Context, action, name, value string) ([]map[string]any, error) {
	return r.do(ctx, map[string]any{"action": action, name: value})
}

func (r ruleChannel) do(ctx context.Context, what map[string]any) ([]map[string]any, error) {
	env, err := ruleChannelCall(ctx, "firewall", map[string]any{r.kind: what})
	return r.rows(env), err
}

func (r ruleChannel) view(ctx context.Context, view string) ([]map[string]any, error) {
	env, err := ruleChannelCall(ctx, "list", map[string]any{"kind": r.kind, "view": view})
	return r.rows(env), err
}

func addRuleChannelCmds(parent *cobra.Command, r ruleChannel) {
	parent.AddCommand(newRulePublishCmd(r), newRuleRegisterCmd(r), newRuleUnregisterCmd(r), newRuleHostsCmd(r))
}

func newRulePublishCmd(r ruleChannel) *cobra.Command {
	var addresses []string
	cmd := &cobra.Command{
		Use:   "publish <signed.json>...",
		Short: "Publish a signed " + r.what + " for your hosts to pick up",
		Long: "Hand a signed " + r.what + " to the control plane. A key you registered must have signed it, and it must be\n" +
			"newer than what is published: hosts never go back. The control plane keeps the bytes as they are and\n" +
			"cannot change them, because every host checks the signature itself. Publishing the same file again\n" +
			"changes nothing." + r.publishNote,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			docs := make([]string, len(args))
			for i, path := range args {
				b, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				docs[i] = string(b)
			}
			to := make([]string, len(args))
			if len(addresses) > 0 {
				var err error
				if to, err = r.addresses(addresses, args, docs); err != nil {
					return err
				}
			}
			for i, path := range args {
				what := map[string]any{"action": "publish", "document": docs[i]}
				if to[i] != "" {
					what["address"] = to[i]
				}
				rows, err := r.do(cmdContext(cmd), what)
				if err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
				if len(rows) != 1 {
					return fmt.Errorf("%s: the control plane did not say what became of it", path)
				}
				verb := "published"
				if field(rows[0], "status") == "already_published" {
					verb = "is already published:"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s, signed by key %s\n", path, verb, ruleVersion(rows[0]), field(rows[0], "key_id"))
				if r.addresses != nil && field(rows[0], "address") == "" {
					h := field(rows[0], "host")
					fmt.Fprintf(cmd.OutOrStdout(), "  no agent's key can read it yet: publish it again with --address %s={address} to name the agent on that host\n", h)
				}
				if n := field(rows[0], "hosts_ahead"); n != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "  %s host(s) say they run a higher version and would keep it\n", n)
				}
			}
			return nil
		},
	}
	if r.addresses != nil {
		cmd.Flags().StringArrayVar(&addresses, "address", nil, "{host}={address}: the IPv6 address of the agent on that host, whose key may read its policy")
	}
	return cmd
}

func newRuleRegisterCmd(r ruleChannel) *cobra.Command {
	return &cobra.Command{
		Use:   "register <public-key>",
		Short: "Let a signing key publish for your account",
		Long: "Register the public key keygen printed, so that a " + r.what + " it signed can be published. This only decides\n" +
			"who may publish. What a host accepts is decided on the host, by the keys it was given.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rows, err := r.act(cmdContext(cmd), "trust", "key", strings.TrimSpace(args[0]))
			if err != nil {
				return err
			}
			printRuleKeys(cmd.OutOrStdout(), rows)
			return nil
		},
	}
}

func newRuleUnregisterCmd(r ruleChannel) *cobra.Command {
	return &cobra.Command{
		Use:   "unregister <key-id>",
		Short: "Stop a signing key from publishing for your account",
		Long: "Take a key off the list of keys that may publish. What it signed and is published stays: hosts drop a\n" +
			"key when it leaves their own configuration.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rows, err := r.act(cmdContext(cmd), "untrust", "key_id", strings.TrimSpace(args[0]))
			if err != nil {
				return err
			}
			printRuleKeys(cmd.OutOrStdout(), rows)
			return nil
		},
	}
}

func printRuleKeys(w io.Writer, rows []map[string]any) {
	fmt.Fprintf(w, "%d key(s) may publish for this account\n", len(rows))
	for _, k := range rows {
		fmt.Fprintf(w, "  %s\n", field(k, "key_id"))
	}
}

func newRuleHostsCmd(r ruleChannel) *cobra.Command {
	return &cobra.Command{
		Use:   "hosts",
		Short: "Show what is published and which hosts run it; exit 3 when one does not",
		Long: "Show the published version and every host of the account with what it last said it runs. A host that has\n" +
			"never asked is in the list as never_reported. Exits 3 while a host that should run the published version\n" +
			"does not, so a script can wait for a publish to arrive everywhere. " + r.waitNote,
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			heads, err := r.view(cmdContext(cmd), "head")
			if err != nil {
				return err
			}
			hosts, err := r.view(cmdContext(cmd), "hosts")
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if len(heads) == 0 {
				fmt.Fprintf(w, "no %s is published\n", r.what)
				return nil
			}
			for _, h := range heads {
				who := ""
				if n := field(h, "host"); n != "" {
					who = " for " + n
				}
				fmt.Fprintf(w, "published%s: %s, signed by key %s\n", who, ruleVersion(h), field(h, "key_id"))
			}
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "HOST\tSTATE\tRUNS\tLAST HEARD\tNOTE")
			off, due, silent := 0, 0, 0
			for _, h := range hosts {
				switch {
				case field(h, "due") == "true":
					due++
					if field(h, "state") != "current" {
						off++
					}
				case field(h, "state") == "never_reported":
					silent++
				}
				name := field(h, "host")
				if name == "" {
					name = field(h, "agent")
				}
				note := field(h, "refused")
				if note == "" {
					note = field(h, "degraded")
				}
				fmt.Fprintf(tw, "%s %s\t%s\t%s\t%s\t%s\n", field(h, "address"), name, field(h, "state"), field(h, "version"), ruleTime(field(h, "seen_ms")), note)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			if silent > 0 {
				fmt.Fprintf(w, "%d agent(s) never asked for one and are not waited for\n", silent)
			}
			if due == 0 && r.addresses == nil {
				return &exitCodeError{code: alertsExitGate, msg: "no host has asked for the published version yet"}
			}
			if off > 0 {
				return &exitCodeError{code: alertsExitGate, msg: fmt.Sprintf("%d of %d host(s) are not on the published version", off, due)}
			}
			return nil
		},
	}
}

func ruleVersion(item map[string]any) string {
	v := "v" + field(item, "version")
	if e := field(item, "epoch"); e != "" && e != "0" {
		v += " (epoch " + e + ")"
	}
	return v
}

func ruleTime(ms string) string {
	n, err := strconv.ParseInt(ms, 10, 64)
	if err != nil || n <= 0 {
		return "never"
	}
	return time.UnixMilli(n).UTC().Format(time.RFC3339)
}

// cmdContext is the command's context; a command run without one has none.
func cmdContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}
