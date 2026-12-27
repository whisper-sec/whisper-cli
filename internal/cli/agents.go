// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// --- list ------------------------------------------------------------------------

func newListCmd() *cobra.Command {
	var kind string
	var tombstones bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List your agents (or records / identities)",
		Long:  "List the caller's agents, DNS records, or identities - confined to YOUR tenant.",
		Args:  cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			cx, cancel := ctx()
			defer cancel()
			if tombstones {
				if kind != "agents" {
					return usageErr("--tombstones lists agents that are gone; it goes with --kind agents")
				}
				return listWithTombstones(c, cx)
			}
			env, err := c.Agents(cx, "list", map[string]any{"kind": kind})
			if kind == "agents" {
				// The account's agents: a reply with no listing in it is not an empty account.
				if err == nil {
					_, err = env.Listing()
					if err != nil && g.jsonOut {
						emitJSON(env)
					}
				}
				if err != nil {
					return &accountReadError{cause: err}
				}
			}
			if err != nil {
				return err
			}
			handled, perr := renderEnvelope(env)
			if handled {
				return perr
			}
			if perr != nil {
				return perr
			}
			if kind != "agents" {
				// Records and identities are not agents. renderFleet reads agent fields
				// only, so it rendered every other kind as "no agents yet" and exited 0.
				renderListItems(os.Stdout, os.Stderr, env.Result, kind)
				return nil
			}
			renderFleet(env.Result)
			return nil
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "agents", "what to list: agents | records | identities")
	cmd.Flags().BoolVar(&tombstones, "tombstones", false,
		"also list agents that are gone: revoked, released, erased or reaped, when, by whom and why")
	return cmd
}

// tombstoneStates are the lifecycle states a gone agent's row carries. A live agent's state is
// never one of them, so the state alone tells the two apart in a listing.
var tombstoneStates = map[string]bool{"revoked": true, "released": true, "erased": true, "reaped": true}

// lifecycleUnavailable is the client rule for a reply that lacks its capability witness: nothing about
// lifecycles is inferred from it. A fresh value each time, so no caller can change it for the next.
func lifecycleUnavailable() error {
	return &client.ProblemError{Type: client.LocalActionableType, Status: 503,
		Detail: "the control plane is being updated and cannot list agents that are gone yet; " +
			"try again in a few minutes (whisper list still shows the live ones)"}
}

// errListingIncomplete is a tombstone listing that stopped before the server said it was complete.
func errListingIncomplete(why string) error {
	return &client.ProblemError{Type: client.LocalActionableType, Status: 502,
		Detail: "the list of agents that are gone came back incomplete (" + why + "); nothing was left out on " +
			"purpose, so try again"}
}

// maxTombstonePages and maxTombstoneRows bound what one listing reads; tombstonePageSize is the
// server's own page cap, so a listing takes the fewest round trips.
const (
	maxTombstonePages = 1000
	maxTombstoneRows  = 100000
	tombstonePageSize = 500
)

// cellSafe makes a server-supplied value safe to print in a table cell: no control or format
// characters (an escape sequence, a bidi override) and no line or tab breaks.
func cellSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		return r
	}, terminalSafe(s))
}

// isTombstoneItem tells a gone agent's row from a live one: a gone agent's row always carries the
// lifecycle actor, a live row never does; a lifecycle state is the fallback.
func isTombstoneItem(item map[string]any) bool {
	if _, ok := item["state_actor"]; ok {
		return true
	}
	return tombstoneStates[field(item, "state")]
}

// agentsRetryingPending sends one idempotent read and, when the control plane answers that the record
// of what happened is still being written (503 lifecycle_pending, a one-second hint), asks again up to
// twice, a second apart, within the call's own deadline.
func agentsRetryingPending(c *client.Client, cx context.Context, op string, args map[string]any) (*client.Envelope, error) {
	for attempt := 0; ; attempt++ {
		env, err := c.Agents(cx, op, args)
		if err != nil || attempt >= 2 || env == nil || env.Ok || env.Err == nil || env.Err.Reason != "lifecycle_pending" {
			return env, err
		}
		select {
		case <-cx.Done():
			return env, nil
		case <-time.After(time.Second):
		}
	}
}

// listWithTombstones follows op:list {kind:'agents', include:'tombstones'} to its last page and
// renders the live fleet, then the agents that are gone. Every page must end with a page row that
// echoes include (the witness), and the last must say complete with no cursor: a listing that stops
// short for any other reason is an error, never a shorter list.
func listWithTombstones(c *client.Client, cx context.Context) error {
	var live, gone []map[string]any
	cursor := ""
	seen := map[string]bool{}
	complete := false
	pages, dropped := 0, 0
	for ; pages < maxTombstonePages && !complete; pages++ {
		args := map[string]any{"kind": "agents", "include": "tombstones", "pageSize": tombstonePageSize}
		if cursor != "" {
			args["cursor"] = cursor
		}
		env, err := agentsRetryingPending(c, cx, "list", args)
		if err != nil {
			return &accountReadError{cause: err}
		}
		if env != nil && !env.Ok && env.Err != nil && env.Err.Reason != "" {
			return env.Err // keep the plane's own reason and words (lifecycle_pending, registrant_unknown, ...)
		}
		res, lerr := env.Listing()
		if lerr != nil {
			return &accountReadError{cause: lerr}
		}
		var pageRow map[string]any
		for _, row := range res.Rows {
			if len(row) < 2 {
				continue
			}
			kindCell, _ := row[0].(string)
			item, ok := row[1].(map[string]any)
			if !ok {
				continue
			}
			switch {
			case kindCell == "page":
				if inc, _ := item["include"].(string); inc == "tombstones" {
					pageRow = item
				}
			case kindCell != "agents":
				continue
			case isTombstoneItem(item):
				gone = append(gone, item)
			case pages == 0:
				live = append(live, item)
			default:
				dropped++ // later pages carry tombstones only; a live row there is a server fault, counted
			}
		}
		if pageRow == nil {
			return lifecycleUnavailable()
		}
		if len(live)+len(gone) > maxTombstoneRows {
			return errListingIncomplete("more rows than one listing reads")
		}
		next, isString := pageRow["cursor"].(string)
		done, _ := pageRow["complete"].(bool)
		switch {
		case !isString:
			return errListingIncomplete("the page carried no usable cursor")
		case next == "" && done:
			complete = true
		case next == "":
			return errListingIncomplete("the server stopped before the end")
		case seen[next]:
			return errListingIncomplete("the server repeated a page")
		default:
			seen[next] = true
			cursor = next
		}
	}
	if !complete {
		return errListingIncomplete("more pages than one listing reads")
	}
	if dropped > 0 {
		fmt.Fprintf(os.Stderr, "whisper: %d live row(s) arrived after the first page and were not shown\n", dropped)
	}
	if g.jsonOut {
		// A synthesized envelope, not one server reply: every page's agents and ONE final page row, so
		// a script never meets an intermediate cursor and pages again.
		rows := make([][]any, 0, len(live)+len(gone)+1)
		for _, m := range live {
			rows = append(rows, []any{"agents", m})
		}
		for _, m := range gone {
			rows = append(rows, []any{"agents", m})
		}
		rows = append(rows, []any{"page", map[string]any{"include": "tombstones", "cursor": "",
			"tombstones": len(gone), "complete": true, "pages": pages}})
		emitJSONValue(map[string]any{"ok": true, "status": 200,
			"result": map[string]any{"columns": []string{"kind", "item"}, "rows": rows}})
		return nil
	}
	if len(live) > 0 || len(gone) == 0 {
		liveRows := make([][]any, 0, len(live))
		for _, m := range live {
			liveRows = append(liveRows, []any{"agents", m})
		}
		renderFleet(&client.Result{Columns: []string{"kind", "item"}, Rows: liveRows})
	} else {
		fmt.Fprintln(os.Stderr, "no live agents")
	}
	renderGone(gone)
	return nil
}

// renderGone prints the agents that are gone, most recent change first.
func renderGone(gone []map[string]any) {
	if len(gone) == 0 {
		fmt.Fprintln(os.Stderr, "no agents gone in the time the control plane keeps")
		return
	}
	sort.SliceStable(gone, func(i, j int) bool {
		return parseEpoch(field(gone[i], "state_at")) > parseEpoch(field(gone[j], "state_at"))
	})
	cells := make([][]string, 0, len(gone))
	for _, m := range gone {
		why := field(m, "state_reason")
		if rev, _ := m["reversible"].(bool); rev {
			why += " (reversible)"
		}
		cells = append(cells, []string{
			cellSafe(orDash(field(m, "agent"))),
			cellSafe(field(m, "address")),
			cellSafe(orDash(field(m, "label"))),
			cellSafe(field(m, "state")),
			cellSafe(humanTime(field(m, "state_at"))),
			cellSafe(field(m, "state_actor")),
			cellSafe(why),
		})
	}
	fmt.Fprintln(os.Stdout)
	printTable([]string{"GONE", "ADDRESS", "LABEL", "STATE", "WHEN", "BY", "WHY"}, cells)
	fmt.Fprintf(os.Stderr, "%d agent(s) gone\n", len(gone))
}

// renderFleet prints the agent fleet table, newest first. Each row's `item` is the
// per-agent map (the op:list shape: kind,item).
func renderFleet(res *client.Result) {
	recs := res.Records()
	type row struct {
		created int64
		cells   []string
	}
	var rows []row
	for _, rec := range recs {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		name := field(item, "agent", "id", "label")
		if name == "" {
			continue
		}
		created := field(item, "created", "allocated_at")
		rows = append(rows, row{
			created: parseEpoch(created),
			cells: []string{
				cellSafe(name),
				cellSafe(field(item, "address", "addr128")),
				cellSafe(orDash(field(item, "label"))),
				cellSafe(orDash(agentDomain(field(item, "fqdn")))),
				cellSafe(orVal(field(item, "state"), "active")),
				cellSafe(humanTime(created)),
				cellSafe(field(item, "contact")),
			},
		})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].created > rows[j].created })
	if len(rows) == 0 {
		fmt.Fprintln(os.Stderr, "whisper: no agents yet - create one:  whisper create")
		return
	}
	cells := make([][]string, len(rows))
	for i, r := range rows {
		cells[i] = r.cells
	}
	printTable([]string{"AGENT", "ADDRESS", "LABEL", "DOMAIN", "STATE", "CREATED", "CONTACT"}, cells)
	fmt.Fprintf(os.Stderr, "%d agent(s)\n", len(rows))
}

// --- agent <agent|address> -------------------------------------------------------

func newAgentCmd() *cobra.Command {
	var addr string
	cmd := &cobra.Command{
		Use:   "agent [agent|address|label]",
		Short: "Per-agent info + live counters",
		Long: "Show one agent's detail and counters (op:agent). Pass anything `whisper list` printed: the\n" +
			"agent id, the /128 address or the label. A label two of your agents share is refused, naming both.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			args2 := map[string]any{}
			switch {
			case addr != "":
				args2["address"] = addr
			case len(args) == 1:
				// Accept every selector form (liberal): an agent id, a /128 address or a label.
				if sel := strings.TrimSpace(args[0]); looksLikeV6(sel) {
					args2["address"] = sel
				} else {
					args2["agent"] = sel
				}
			default:
				return usageErr("agent needs an <agent|address|label> (or --address)")
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			cx, cancel := ctx()
			defer cancel()
			// Ask for the lifecycle too, so an agent that is gone says what became of it.
			args2["include"] = "tombstones"
			env, err := agentsRetryingPending(c, cx, "agent", args2)
			if sel, ok := args2["agent"].(string); ok && agentNotFoundReply(env, err) {
				env, err = agentByLabel(c, cx, sel, args2, env, err)
			}
			if err != nil {
				return err
			}
			handled, perr := renderEnvelope(env)
			if handled {
				return perr
			}
			if perr != nil {
				return lifecycleNotFound(perr)
			}
			return renderAgentDetail(env.Result)
		},
	}
	cmd.Flags().StringVar(&addr, "address", "", "select by /128 address")
	return cmd
}

// agentNotFoundReply reports whether op:agent answered that it knows no such agent.
func agentNotFoundReply(env *client.Envelope, err error) bool {
	if err == nil {
		err = envelopeError(env)
	}
	pe, ok := client.AsProblem(err)
	return ok && pe.Status == 404
}

// agentByLabel asks op:agent again for the agent sel names in the account's own listing. op:agent
// takes an id or an address and answers 404 to a label, so an agent the account owns read as not in
// it. It runs only after that 404: an id costs no second call, and an agent that is gone,
// which no listing of live agents holds, keeps the plane's account of it. When nothing in the
// listing answers to sel, the first reply (env, err) stands.
func agentByLabel(c *client.Client, cx context.Context, sel string, args map[string]any, env *client.Envelope, err error) (*client.Envelope, error) {
	choices, lerr := listAgents(c, cx)
	if lerr != nil {
		return nil, lerr // sel may be a label: without the listing, "not in your account" is not known
	}
	ch, ok, serr := selectAgent(choices, sel)
	if serr != nil {
		return nil, serr
	}
	if !ok || (ch.addr == "" && (ch.id == "" || sameAgentID(ch.id, sel))) {
		return env, err
	}
	delete(args, "agent")
	if ch.addr != "" {
		args["address"] = ch.addr
	} else {
		args["agent"] = ch.id
	}
	return agentsRetryingPending(c, cx, "agent", args)
}

// lifecycleNotFound keeps a 404 that carries the witness (reason no_record) as the plain answer,
// and says so when it does not: an older control plane cannot tell "never existed" from "gone".
func lifecycleNotFound(err error) error {
	pe, ok := client.AsProblem(err)
	if !ok || pe.Status != 404 || pe.Reason == "no_record" {
		return err
	}
	return &client.ProblemError{Type: client.LocalActionableType, Status: 404, Detail: pe.Error() +
		" (the control plane is being updated, so it cannot say yet whether this agent existed and is gone)"}
}

func renderAgentDetail(res *client.Result) error {
	recs := res.Records()
	if len(recs) == 0 {
		// A 200 always carries the agent and the lifecycle columns (the witness); one with no row is not
		// "not found", it is a control plane that did not answer the question.
		return &client.ProblemError{Type: client.LocalActionableType, Status: 503,
			Detail: "the control plane answered without the agent's details; it may be being updated, try again shortly"}
	}
	rec := recs[0]
	order := []string{
		"agent", "address", "fqdn", "ptr", "label", "state", "allocated_at", "contact",
		"last_seen", "dns_queries", "dns_blocked", "dns_nxdomain", "packets",
		"bytes_up", "bytes_down", "connections_active", "connections_total",
		"state_at", "state_actor", "state_reason", "reversible",
	}
	rows := make([][]string, 0, len(order))
	for _, k := range order {
		if v, ok := rec[k]; ok && v != nil {
			val := asString(v)
			if k == "state_at" || k == "allocated_at" {
				val = humanTime(val)
			}
			rows = append(rows, []string{k, cellSafe(val)})
		}
	}
	printTable([]string{"FIELD", "VALUE"}, rows)
	for _, col := range []string{"state_at", "state_actor", "state_reason"} {
		if _, ok := rec[col]; !ok {
			// The capability witness is missing: an older control plane answered. Nothing is inferred.
			fmt.Fprintln(os.Stderr, "whisper: lifecycle detail is not available yet (the control plane is being updated)")
			return nil
		}
	}
	reversible, known := rec["reversible"].(bool)
	if note := lifecycleNote(field(rec, "state"), field(rec, "state_actor"), field(rec, "state_reason"),
		reversible, known, field(rec, "agent"), field(rec, "address")); note != "" {
		fmt.Fprintln(os.Stderr, note)
	}
	return nil
}

// cypherQuoted makes a server value safe inside a single-quoted Cypher string the user pastes: no
// control characters, and a backslash or a quote escaped.
func cypherQuoted(v string) string {
	return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(cellSafe(v))
}

// lifecycleNote is the one line under a gone agent's detail. A containment by the account's
// administrator offers no fix here: it is theirs to lift, in the console. A revoke is called permanent
// only when the row says it is not reversible.
func lifecycleNote(state, actor, reason string, reversible, reversibleKnown bool, agent, address string) string {
	if actor == "operator" && reason == "containment" {
		return "This identity was suspended by your account's administrator. They manage it at " +
			client.EndpointConsoleURL + "."
	}
	switch state {
	case "revoked":
		if reversible {
			sel := "agent:'" + cypherQuoted(agent) + "'"
			if strings.TrimSpace(agent) == "" {
				sel = "address:'" + cypherQuoted(address) + "'" // a connect-first identity may carry no agent id
			}
			return "This revoke can be undone: CALL whisper.agents({op:'revoke', args:{" + sel +
				", reverse:true}}) brings the identity back."
		}
		if !reversibleKnown {
			return "This agent was revoked. whisper create makes a new one."
		}
		return "This agent was revoked; a revoked agent does not come back. whisper create makes a new one."
	case "released":
		return "This agent's /128 was released. whisper create makes a new agent."
	case "erased":
		return "This agent was erased. whisper create makes a new agent."
	case "reaped":
		return "This agent was removed after it stayed disconnected past its window. whisper create makes a new one."
	}
	return ""
}

// --- create ----------------------------------------------------------------------

func newCreateCmd() *cobra.Command {
	var email, name, label, retention string
	var register, reuse bool
	var idemKey string
	var ids identifierFlags
	var wallet, walletChain string
	var join whaleJoinFlags
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a named agent (your routable /128 identity), or --register a new agent+key",
		Long: "Create the caller's own /128 identity via op:identity. Every agent has a human\n" +
			"name - pass --name (an unnamed agent is a future support ticket; we refuse\n" +
			"to create one). On a terminal with no --name we ask for it; headless, --name is\n" +
			"required. One key holds ONE identity: if this key already has its /128, create\n" +
			"reuses it and says so on stderr, also with --quiet when the name you gave was not\n" +
			"used; --register is the way to mint a genuinely new agent.\n\n" +
			"With --register, mint a brand-new agent with its own API key via op:register\n" +
			"(the key is shown ONCE - capture it). Add --reuse to make that bind idempotent\n" +
			"on the name: when an agent is ALREADY registered under --name, its existing\n" +
			"/128 is returned instead of minting a duplicate, so an upgrade or re-run keeps\n" +
			"the endpoint's identity (a reuse cannot re-show the agent's API key; only a\n" +
			"fresh mint carries one). When the account cannot be read, --reuse registers\n" +
			"nothing and says so; run it again once the control plane answers.\n\n" +
			"Typed identity (one of): register the object under a domain-specific identifier it\n" +
			"already carries, and its /128 is DERIVED from that identifier - the same id always\n" +
			"yields the same address, on either nameserver and after any restart, so re-running\n" +
			"this command for the same object returns the same agent rather than a second one.\n" +
			"Passing one implies --register (the object gets its own routable /128 + key):\n" +
			"  --vin (+ --ecu-serial)  a vehicle / ECU (automotive)\n" +
			"  --nf-instance-id        a 5G network function (telecom)\n" +
			"  --lfdi                  a DER / smart-grid device (energy, IEEE 2030.5)\n" +
			"  --udi                   a medical device (health, FHIR endpoint)\n" +
			"  --applicationuri        an OPC-UA / MUD industrial asset (OT)\n" +
			"  --c2pa-serial           a C2PA / CAWG content signer\n" +
			"  --agent-id              an A2A / AP2 / x402 commerce agent id\n" +
			"These are mutually exclusive; each is sent as the derivation's device_id. The\n" +
			"derivation is scoped to YOUR account, so the same VIN under a different account\n" +
			"gives a different address and a public identifier is not a lookup table for\n" +
			"anyone else. When the object holds its OWN hardware key, `whisper connect --tier\n" +
			"wireguard --vin <VIN>` derives from that key as well, so the binding is provable\n" +
			"by the device rather than only by us.\n\n" +
			"With --wallet, additionally pin an x402 wallet (EOA) to the new /128 as a\n" +
			"resolvable TXT binding (via op:host) so a facilitator can tie the wallet to the\n" +
			"verifiable, revocable agent identity.\n\n" +
			"With --register, --retention sets how many days the new agent's DNS/query logs\n" +
			"are kept (0-3650); change it later with `whisper policy --retention`.\n\n" +
			"Whalenet join settings ride the new key, and each one implies --register:\n" +
			"  --tag tag:prod   the node's tags (repeatable); fixed for the key's life\n" +
			"  --single-use     the key establishes a node once; a second connect is refused\n" +
			"  --ephemeral      the node is released once it holds no connection for 15 minutes\n" +
			"  --preapproved    admitted to east-west at once, even under a manual join rule\n" +
			"  --ttl 24h        the key expires (not with --tag: a tag's authority outlives its minter)\n" +
			"The node joins with the new key from a file, so that the key is in no shell history:\n" +
			"  " + saveKeyFileCmd + "   asks for the key; only you can read the file\n" +
			"  " + joinFromKeyFileCmd + "\n" +
			"A WHISPER_API_KEY that is set there wins over the file: unset it first.\n" +
			"`whisper whale nodes` shows who joined and `whisper whale approve` admits a pending one.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// --label is the legacy spelling of the name; --name wins.
			chosen := firstNonBlank(name, label)

			// Exactly-one typed identifier (or none) -> the derivation's device_id (fleet
			// attribution). A typed identifier IMPLIES the register path: op:register is where a
			// device_id is stored + surfaced (op:identity returns the caller's own /128 and does
			// not attribute a device), so a typed id on the default path would be a silent no-op.
			deviceID, derr := ids.resolve()
			if derr != nil {
				return derr
			}
			if deviceID != "" {
				register = true
			}
			// An idempotency key belongs to op:register (the server dedups a register on the account and the
			// key), so it implies --register, as a typed identifier does.
			idemKey = strings.TrimSpace(idemKey)
			if len(idemKey) > 128 {
				return usageErr("--idempotency-key is at most 128 bytes (this one is %d)", len(idemKey))
			}
			if idemKey != "" {
				register = true
			}
			// The Whalenet join settings are properties of a newly minted key, so each
			// one implies --register, and the combinations the server refuses are refused here
			// first, before anything is sent.
			if err := join.validate(reuse); err != nil {
				return err
			}
			if join.any() || strings.TrimSpace(join.ttl) != "" {
				register = true
			}

			// --retention sets the NEW agent's log-retention policy, which only the register
			// path mints. On the plain op:identity path there is nothing to attach it to, so
			// point the user at the right flag rather than silently dropping it (Postel: a
			// clear, helpful error, never a silent no-op).
			if cmd.Flags().Changed("retention") && !register {
				return usageErr("--retention applies when minting a new agent; add --register, or set it later with `whisper policy --retention`")
			}

			if register {
				if strings.TrimSpace(chosen) == "" {
					return usageErr("--register needs a --name")
				}
				args := map[string]any{"label": strings.TrimSpace(chosen)}
				if email != "" {
					args["contact_email"] = email
				}
				if deviceID != "" {
					args["device_id"] = deviceID
				}
				if idemKey != "" {
					args["idempotency_key"] = idemKey
				}
				if wi := join.intent(); wi != nil {
					args["whale"] = wi
				}
				if n, _ := join.ttlSeconds(); n > 0 {
					args["ttl_seconds"] = n
				}
				if cmd.Flags().Changed("retention") {
					days, rerr := parseRetentionDays(retention)
					if rerr != nil {
						return rerr
					}
					args["retention"] = days
				}
				c, err := resolveClient(true, false)
				if err != nil {
					return err
				}
				// --reuse makes the register bind IDEMPOTENT on the agent name.
				// An upgrade / re-image / lost-marker re-run of the installer must
				// re-find the agent this endpoint already registered as, never mint a
				// duplicate /128 (which strands the old identity and moves the
				// telemetry). A listing that did not answer says nothing about whether
				// the name is taken, so it refuses, registers nothing and names the
				// command to run again, exactly as `whisper enroll` does.
				if reuse {
					renv, found, lerr := reuseRegisteredAgent(c, strings.TrimSpace(chosen))
					if lerr != nil {
						return createReuseRefusal(strings.TrimSpace(chosen), lerr)
					}
					if found {
						handled, perr := renderEnvelope(renv)
						if perr != nil {
							return perr
						}
						if err := maybePinWallet(c, renv, wallet, walletChain); err != nil {
							return err
						}
						if handled {
							return nil // --json: the verbatim reuse envelope is already on stdout
						}
						recs := renv.Result.Records()
						addr, existing := "", ""
						if len(recs) > 0 {
							addr = field(recs[0], "address", "addr128")
							existing = field(recs[0], "label", "agent")
						}
						if g.quiet {
							// --quiet: ONLY the load-bearing value, no chrome.
							if addr != "" {
								fmt.Fprintln(os.Stdout, addr)
							}
							return nil
						}
						fmt.Fprintf(os.Stderr,
							"whisper: reusing existing agent %s - %s (already registered under this name; drop --reuse to mint a new one)\n",
							firstNonBlank(existing, chosen), addr)
						return nil
					}
				}
				cx, cancel := ctx()
				defer cancel()
				env, err := registerOnce(c, cx, args, idemKey)
				if err != nil {
					return err
				}
				handled, perr := renderEnvelope(env)
				if handled {
					return perr
				}
				if perr != nil {
					return idempotencyRefusal(perr, idemKey)
				}
				if err := maybePinWallet(c, env, wallet, walletChain); err != nil {
					return err
				}
				if g.quiet {
					// --quiet ⇒ ONLY the load-bearing value (the address) on stdout, no
					// chrome - mirror the identity path's quiet short-circuit. The
					// register-only API key is shown ONCE in the normal (non-quiet) path; a
					// caller that asked for quiet asked for exactly the address.
					if recs := env.Result.Records(); len(recs) > 0 {
						if addr := field(recs[0], "address", "addr128"); addr != "" {
							fmt.Fprintln(os.Stdout, addr)
						}
					}
					return nil
				}
				renderCreated(env.Result, true)
				if sum := join.summary(); sum != "" {
					fmt.Fprintf(os.Stderr, "  join     %s\n", sum)
					fmt.Fprintln(os.Stderr, "  next     on the node: "+saveKeyFileCmd+"   (it asks for the key above)")
					fmt.Fprintln(os.Stderr, "           then:        "+joinFromKeyFileCmd)
				}
				return nil
			}

			// The default (op:identity) path goes through the ONE mandatory-name helper,
			// re-prompting on a TTY / failing clearly headless.
			gio := stdGuidedIO()
			finalName, err := requireName(guidedOptions{name: chosen, tty: isInteractive()}, gio)
			if err != nil {
				return err
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			// Snapshot the identities held BEFORE the call. op:identity is
			// idempotent on the server (one key = one /128) and returns an existing
			// identity with NO wire marker, so looking first is the only honest way
			// to tell "created" from "reused" - and a silent reuse under a fresh
			// --name is exactly the surprise we refuse to emit.
			pre := preCreateIdentityAddrs(c)
			env, err := createIdentityWithDevice(c, finalName, email, deviceID)
			if err != nil {
				return err
			}
			if err := maybePinWallet(c, env, wallet, walletChain); err != nil {
				return err
			}
			// under --json, emit the VERBATIM op:identity envelope (agent/address/
			// fqdn/ptr/state) to STDOUT so a programmatic caller (the whisper-id SDKs'
			// register()) can JSON-parse it; the human one-liner stays on stderr. This
			// mirrors the --register path, which already routes through renderEnvelope.
			// --json wins over --quiet (same precedence as --register).
			handled, perr := renderEnvelope(env)
			if perr != nil {
				return perr
			}
			choice := identityChoice(env, finalName)
			reused, _ := identityOutcome(env, pre, choice.addr)
			// stderr only, on the human and --json paths alike: stdout stays machine-clean.
			if reused {
				sayReused(existingName(env, pre[choice.addr]), finalName, choice.addr)
			}
			if handled {
				return nil
			}
			if g.quiet {
				if choice.addr != "" {
					fmt.Fprintln(os.Stdout, choice.addr)
				}
				return nil
			}
			if reused {
				return nil // the reuse note above IS the report - never also claim "created"
			}
			if choice.addr != "" {
				fmt.Fprintf(os.Stderr, "whisper: created %s - %s\n", choice.name, choice.addr)
			} else {
				fmt.Fprintf(os.Stderr, "whisper: created %s\n", choice.name)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "the agent's human name (required; maps to the server's friendly label)")
	cmd.Flags().StringVar(&label, "label", "", "legacy alias for --name (--name wins)")
	cmd.Flags().StringVar(&email, "email", "", "public contact email (opt-in; surfaced in RDAP)")
	cmd.Flags().BoolVar(&register, "register", false, "mint a NEW agent + its own API key (op:register)")
	cmd.Flags().StringVar(&idemKey, "idempotency-key", "",
		"make this register safe to retry: the same key and arguments return the same agent, never a second one (implies --register)")
	cmd.Flags().BoolVar(&reuse, "reuse", false, "with --register: reuse the agent already registered under --name (mint only when none exists)")
	cmd.Flags().StringVar(&retention, "retention", "", "with --register: days to keep the new agent's DNS/query logs (0-3650); 0 = keep none (the security floor is still retained for a fixed operator window)")
	ids.register(cmd)
	cmd.Flags().StringVar(&wallet, "wallet", "", "pin an x402 wallet (EOA) to the new /128 as a resolvable TXT binding (op:host)")
	cmd.Flags().StringVar(&walletChain, "wallet-chain", "", "the wallet's chain id for --wallet (e.g. eip155:8453)")
	join.register(cmd)
	_ = cmd.Flags().MarkHidden("label") // --name is the documented spelling
	return cmd
}

// registerRetryWait is how long a keyed register waits before asking again after the server said the
// same request is still being minted, or that the node holding its answer was not reached.
var registerRetryWait = 2 * time.Second

// registerOnce sends op:register. With an idempotency key the request is safe to send again, so it is
// asked for once more, on a fresh deadline, when the reply was lost (a transport error or a timeout,
// which may come after the server committed), or when the server answered that the same request is
// still in flight (REGISTER_IN_PROGRESS) or that the node holding its answer was not reached
// (PRIMARY_UNREACHABLE). The server answers the same key and arguments with the same agent, or names it,
// never a second mint. Without a key nothing is retried: a retry could mint twice.
func registerOnce(c *client.Client, cx context.Context, args map[string]any, idemKey string) (*client.Envelope, error) {
	env, err := c.Agents(cx, "register", args)
	if idemKey == "" {
		return env, err
	}
	again := false
	if err != nil {
		_, isProblem := client.AsProblem(err)
		again = !isProblem
	} else if env != nil && !env.Ok && env.Err != nil &&
		(env.Err.Title == "REGISTER_IN_PROGRESS" || env.Err.Title == "PRIMARY_UNREACHABLE") {
		time.Sleep(registerRetryWait)
		again = true
	}
	if !again {
		return env, err
	}
	fresh, cancel := ctx()
	defer cancel()
	return c.Agents(fresh, "register", args)
}

// idempotencyRefusal renders the three idempotency answers as what they mean, naming the agent the server
// named (error.agent). Any other refusal passes through unchanged.
func idempotencyRefusal(err error, idemKey string) error {
	pe, ok := client.AsProblem(err)
	if !ok || pe.Agent == "" {
		return err
	}
	agent := cellSafe(pe.Agent)
	at := ""
	if pe.Address != "" {
		at = " (" + cellSafe(pe.Address) + ")"
	}
	var msg string
	switch pe.Title {
	case "ALREADY_REGISTERED":
		msg = "this request already produced agent " + agent + at + "; its API key was shown once, when it was " +
			"created. `whisper agent " + agent + "` shows it"
	case "IDEMPOTENCY_MISMATCH":
		msg = "idempotency key " + strconv.Quote(cellSafe(idemKey)) + " already produced agent " + agent + at +
			" for a different request. Nothing was registered. Send the original arguments to get that agent " +
			"back, or use a new key to register another"
	case "ATTEMPT_CONSUMED":
		msg = "idempotency key " + strconv.Quote(cellSafe(idemKey)) + " produced agent " + agent + at +
			", which is gone. Nothing was registered. `whisper agent " + agent + "` says what became of it; " +
			"use a new key to register another"
	default:
		return err
	}
	return &client.ProblemError{Type: client.LocalActionableType, Status: 409, Detail: msg}
}

// identifierFlags holds the mutually-exclusive typed-identity flags (automotive/telecom/
// energy/health/OT/content/commerce verticals). Each is a domain-specific identifier the object
// ALREADY carries; resolve() collapses whichever one is set to the single derivation input
// (device_id), so the same VIN / NF-Instance-ID / LFDI / UDI / ApplicationUri / C2PA serial /
// agent id always derives the SAME routable /128 (a deterministic identity, not a fresh alloc).
type identifierFlags struct {
	vin          string
	ecuSerial    string
	nfInstanceID string
	lfdi         string
	udi          string
	appURI       string
	c2paSerial   string
	agentID      string
}

// register binds every typed-identity flag (and its documented aliases) onto cmd. Aliases exist
// because callers reach for the term their own domain uses (Postel: liberal in what we accept);
// they all feed the one derivation input.
func (f *identifierFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.vin, "vin", "", "derive the /128 from a vehicle VIN (automotive)")
	cmd.Flags().StringVar(&f.ecuSerial, "ecu-serial", "", "an ECU serial to combine with --vin (automotive)")
	cmd.Flags().StringVar(&f.nfInstanceID, "nf-instance-id", "", "derive the /128 from a 5G NF Instance ID (telecom)")
	cmd.Flags().StringVar(&f.lfdi, "lfdi", "", "derive the /128 from an IEEE 2030.5 LFDI (energy / DER)")
	cmd.Flags().StringVar(&f.udi, "udi", "", "derive the /128 from a medical-device UDI / FHIR endpoint (health)")
	cmd.Flags().StringVar(&f.appURI, "applicationuri", "", "derive the /128 from an OPC-UA ApplicationUri / MUD url (OT)")
	cmd.Flags().StringVar(&f.c2paSerial, "c2pa-serial", "", "derive the /128 from a C2PA / CAWG signer serial (content)")
	cmd.Flags().StringVar(&f.agentID, "agent-id", "", "derive the /128 from an A2A / AP2 / x402 agent id (commerce)")
	// Aliases (hidden - the canonical spellings above are documented; these accept the term a
	// given ecosystem naturally uses).
	cmd.Flags().StringVar(&f.nfInstanceID, "nf-id", "", "alias of --nf-instance-id")
	cmd.Flags().StringVar(&f.lfdi, "der-serial", "", "alias of --lfdi")
	cmd.Flags().StringVar(&f.udi, "endpoint-id", "", "alias of --udi")
	cmd.Flags().StringVar(&f.appURI, "mud", "", "alias of --applicationuri (a MUD url)")
	cmd.Flags().StringVar(&f.c2paSerial, "cawg", "", "alias of --c2pa-serial (a CAWG identity)")
	for _, a := range []string{"nf-id", "der-serial", "endpoint-id", "mud", "cawg"} {
		_ = cmd.Flags().MarkHidden(a)
	}
}

// resolve returns the single derivation input (device_id) from whichever typed-identity flag is
// set, or "" when none is. It REFUSES more than one (they are mutually exclusive - an object has
// ONE identity), with a clear error naming the conflict (Postel: never an opaque failure). VIN +
// ECU serial is the one legitimate pair: they combine into a single deterministic ECU identity.
func (f *identifierFlags) resolve() (string, error) {
	type pick struct {
		flag, val string
	}
	var set []pick
	if v := strings.TrimSpace(f.vin); v != "" {
		// Upper-case, because a VIN is upper-case by ISO 3779 and the derivation binds the exact
		// bytes: without this, --vin 1hg... and --vin 1HG... are the same car at two addresses,
		// which is the one thing the flag promises cannot happen. The ECU serial is NOT folded -
		// vendor serials may legitimately distinguish case.
		v = strings.ToUpper(v)
		id := v
		if s := strings.TrimSpace(f.ecuSerial); s != "" {
			id = "vin:" + v + ";ecu:" + s // deterministic per-ECU identity
		}
		set = append(set, pick{"--vin", id})
	} else if strings.TrimSpace(f.ecuSerial) != "" {
		return "", usageErr("--ecu-serial needs --vin (the ECU is identified within its vehicle)")
	}
	if v := strings.TrimSpace(f.nfInstanceID); v != "" {
		set = append(set, pick{"--nf-instance-id", v})
	}
	if v := strings.TrimSpace(f.lfdi); v != "" {
		set = append(set, pick{"--lfdi", v})
	}
	if v := strings.TrimSpace(f.udi); v != "" {
		set = append(set, pick{"--udi", v})
	}
	if v := strings.TrimSpace(f.appURI); v != "" {
		set = append(set, pick{"--applicationuri", v})
	}
	if v := strings.TrimSpace(f.c2paSerial); v != "" {
		set = append(set, pick{"--c2pa-serial", v})
	}
	if v := strings.TrimSpace(f.agentID); v != "" {
		set = append(set, pick{"--agent-id", v})
	}
	switch len(set) {
	case 0:
		return "", nil
	case 1:
		return set[0].val, nil
	default:
		names := make([]string, len(set))
		for i, p := range set {
			names[i] = p.flag
		}
		return "", usageErr("only ONE typed identity may be given, got: %s", strings.Join(names, ", "))
	}
}

// createAgent is THE single place that creates a named identity. It is used by the
// guided flow, by `whisper create`, and (indirectly) by the TUI create modal validation.
// It REJECTS an empty/blank/whitespace name with a clear usage error - every agent has a
// human name, no exceptions. The name maps to the server's friendly label (what op:list
// and RDAP surface). Returns the created agent's (name, address) for a one-line report.
func createAgent(c *client.Client, name string) (agentChoice, error) {
	return createAgentWithContact(c, name, "")
}

// createAgentWithContact is createAgent plus an optional opt-in contact email (surfaced in
// RDAP). Splitting it keeps createAgent's signature exactly as specified while the
// `create` command can still pass --email.
func createAgentWithContact(c *client.Client, name, email string) (agentChoice, error) {
	return createAgentWaiting(nil, c, name, email)
}

// createAgentWaiting is createAgentWithContact, asked again while the control API is away. The
// snapshot is taken once, before the first try, so a repeat reads against the state before any.
func createAgentWaiting(w *controlWait, c *client.Client, name, email string) (agentChoice, error) {
	// snapshot-first so the server's idempotent reuse (op:identity returns the
	// caller's existing /128 with no wire marker) is SIGNALLED, never silent.
	pre := preCreateIdentityAddrs(c)
	var env *client.Envelope
	for again := true; again; {
		var err error
		if env, err = createIdentity(c, name, email); err == nil {
			err = envelopeError(env)
		}
		if again, err = w.next(err); err != nil {
			return agentChoice{}, err
		}
	}
	choice := identityChoice(env, strings.TrimSpace(name))
	reused, born := identityOutcome(env, pre, choice.addr)
	if reused {
		// Every later line about this agent names it as the account does, never by the name it did not get.
		choice.name = existingName(env, pre[choice.addr])
		sayReused(choice.name, strings.TrimSpace(name), choice.addr)
	}
	choice.born, choice.reused = born, reused
	return choice, nil
}

// existingName is the name of the identity an op:identity answer handed back: the answer's own label, else
// the name the listing before the call gave it. "" when neither says (a service that sends no label, an
// account that lists no agents). It is never the name that was asked for, nor the technical handle.
//
// A name comes back as somebody typed it, so what a terminal would act on is taken out here.
func existingName(env *client.Envelope, listed string) string {
	if env != nil && env.Result != nil {
		if recs := env.Result.Records(); len(recs) > 0 {
			if l := field(recs[0], "label"); l != "" && !isAddrHandle(l, field(recs[0], "address", "addr128")) {
				return termSafe(l)
			}
		}
	}
	return termSafe(listed)
}

// isAddrHandle is whether name is the handle the service derives from addr, a<its low 64 bits as 16 hex>.
// Nobody gave the agent that name.
func isAddrHandle(name, addr string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	b := a.As16()
	return strings.EqualFold(strings.TrimSpace(name), "a"+hex.EncodeToString(b[8:]))
}

// maxCleanName is how much of a name the service keeps when it makes a DNS label of it.
const maxCleanName = 57

// cleanName is name as the service cleans it into a DNS label: lower case, one hyphen for each run of
// other characters, none at the ends. ok is false when this cannot be told here: a name outside ASCII
// goes through IDNA there, and a longer one is cut.
func cleanName(name string) (clean string, ok bool) {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r > 127:
			return "", false
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() == 0:
		case r == '-', !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-') // a hyphen is kept as written, anything else is one separator a run
		}
	}
	return strings.TrimRight(b.String(), "-"), b.Len() <= maxCleanName
}

// sayReused reports a create that made nothing new, in one stderr line. When the agent that came back is
// not called wanted, the line says that name was not used, and it is said under --quiet too: a script that
// goes on with the name would look for an agent the account does not have. When the name is the one
// asked for there is nothing to correct, so --quiet stays silent. When it cannot be told, the line claims
// neither and is still said.
func sayReused(existing, wanted, addr string) {
	const held = "this key already holds its identity"
	const mint = "`whisper create --register --name <name>` mints a new one"
	if existing == "" {
		fmt.Fprintf(os.Stderr, "whisper: reusing existing agent %s (%s, and the service did not say its name, so do not count on %q; %s)\n",
			addr, held, wanted, mint)
		return
	}
	note := ""
	if !strings.EqualFold(existing, wanted) {
		have, haveOK := cleanName(existing)
		want, wantOK := cleanName(wanted)
		switch {
		case !haveOK || !wantOK:
			note = fmt.Sprintf("; you asked for %q", wanted)
		case have != want:
			note = fmt.Sprintf("; the name %q was not used", wanted)
		}
	}
	if note == "" && g.quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "whisper: reusing existing agent %s - %s%s (%s; %s)\n", existing, addr, note, held, mint)
}

// identityOutcome reads what an op:identity answer did with the /128 it names: reused (the key
// already held it) or born (this call minted it). A service that sends `created` says so positively, and
// that wins. An older one sends nothing, and then the snapshot taken before the call decides: seen there
// is a reuse, absent from a snapshot that answered is a birth. A snapshot that could not be taken proves
// neither, so it is no birth: a birth is what lets the next routed connect publish this host's key, and
// re-pinning an identity another host already serves is the one mistake that must not follow from a guess.
func identityOutcome(env *client.Envelope, pre map[string]string, addr string) (reused, born bool) {
	if addr == "" {
		return false, false
	}
	if env != nil && env.Result != nil {
		if recs := env.Result.Records(); len(recs) > 0 {
			if b, ok := recs[0]["created"].(bool); ok {
				return !b, b
			}
		}
	}
	_, seen := pre[addr]
	return seen, pre != nil && !seen
}

// preCreateIdentityAddrs snapshots the caller's EXISTING identity /128s (address ->
// display name) right before a create. op:identity is idempotent on the server (one
// principal = one /128): when the caller already holds an identity it returns that row
// with NO wire marker, so the only honest way to tell a fresh mint from a reuse is to
// look before we leap. Best-effort by design: any listing failure yields nil -
// the signal is chrome and must never block or fail the create itself. Bounded short
// (the bestEffortTenant pattern) so create stays snappy. op:register is untouched: it
// always mints a brand-new agent, so it has nothing to signal.
func preCreateIdentityAddrs(c *client.Client) map[string]string {
	cx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	env, err := c.Agents(cx, "list", map[string]any{"kind": "identities"})
	if err != nil || env == nil || !env.Ok || env.Result == nil {
		return nil
	}
	out := map[string]string{}
	for _, rec := range env.Result.Records() {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		addr := field(item, "address", "addr128")
		if addr == "" {
			continue
		}
		// The display name: an explicit label, else the friendly/canonical fqdn's
		// first (per-agent) label - liberal in what we read. The handle the service
		// derives from the address is no name, so it is passed over.
		name := ""
		for _, n := range []string{field(item, "label"), firstLabel(field(item, "friendly")),
			firstLabel(field(item, "fqdn"))} {
			if n != "" && !isAddrHandle(n, addr) {
				name = n
				break
			}
		}
		out[addr] = name
	}
	return out
}

// reuseRegisteredAgent implements the idempotent register bind: look for an
// agent ALREADY registered under name (the endpoint's hostname in the installer's
// fleet auto-bind) and, when one exists, synthesize a reuse envelope carrying its
// existing identity - so a re-run (a sensor upgrade, a re-imaged box, a lost or
// unreachable autobind marker, a different $HOME) re-finds the SAME /128 instead
// of minting a duplicate that strands the old identity and moves the telemetry.
//
// A non-nil error is a listing that did not answer, which says nothing about whether
// the agent exists, and the caller refuses; found=false with a nil error is a listing
// that answered without it, and the caller registers.
func reuseRegisteredAgent(c *client.Client, name string) (*client.Envelope, bool, error) {
	if name == "" {
		return nil, false, nil
	}
	live, err := liveAgents(c)
	if err != nil {
		return nil, false, err
	}
	env, found := registeredAgentIn(live, name)
	return env, found, nil
}

// createReuseRefusal is what `create --register --reuse` says when it could not read the
// account: what it was checking, that nothing was registered, and the command to run again.
// Dropping --reuse is named too, as the choice it is: a new agent with no check.
func createReuseRefusal(name string, lerr error) error {
	return fmt.Errorf("could not read this account's agents to check whether an agent named %q "+
		"is already registered: %s. Nothing was registered. Run 'whisper create --register --reuse "+
		"--name %s' again once the control plane answers, or drop --reuse to register a new agent "+
		"without the check", name, strings.TrimRight(friendly(lerr), "."), pasteName(name, "name"))
}

// registeredAgentIn finds the agent registered under name in a listing that answered.
//
// Matching is liberal (Postel): the friendly label, the agent handle, or the
// fqdn's first (per-agent) label, all case-insensitive - whichever the server
// surfaced. Only a live agent is in the listing (state active or unstated); a revoked or
// released one is never resurrected. When several match (exactly the duplicates
// this fix stops accruing), the NEWEST wins: that is the identity currently
// shipping telemetry, so continuity is preserved. The reuse envelope mirrors the
// op:register result shape (columns/rows, so install.sh's json_field and --json
// consumers read it unchanged) but carries NO api_key: a key is shown once at mint,
// never again.
func registeredAgentIn(live []liveAgent, name string) (*client.Envelope, bool) {
	if name == "" {
		return nil, false
	}
	var best *liveAgent
	for i := range live {
		m := &live[i]
		if !registeredUnder(*m, name) {
			continue
		}
		if best == nil || m.created > best.created {
			best = m
		}
	}
	if best == nil {
		return nil, false
	}
	return reuseEnvelope(*best, firstNonBlank(best.label, name))
}

// registeredUnder is whether the bind would take m as the agent registered under name: its
// label, its agent handle or its fqdn's first label, case-insensitively. The listing keeps the
// fqdn a renamed identity was born with, so the old name still names it here. identity new uses
// the same predicate to refuse a name the bind would reuse.
func registeredUnder(m liveAgent, name string) bool {
	return name != "" && (strings.EqualFold(m.label, name) || strings.EqualFold(m.agent, name) ||
		strings.EqualFold(firstLabel(m.fqdn), name))
}

// markedAgentIn finds the identity a bind marker recorded, by its /128 (unique) or its agent
// handle, in a listing that answered. found=false is the identity provably gone.
func markedAgentIn(live []liveAgent, prev client.BoundIdentity) (*client.Envelope, bool) {
	for _, m := range live {
		if (prev.Addr.IsValid() && sameIP(m.addr, prev.Addr.String())) ||
			(prev.Agent != "" && m.agent != "" && strings.EqualFold(m.agent, prev.Agent)) {
			// The handle the marker recorded when the listing carries none, so the marker and the
			// saved agent keep naming the agent, not its (non-unique) label.
			m.agent = firstNonBlank(m.agent, prev.Agent)
			return reuseEnvelope(m, firstNonBlank(m.label, prev.Agent))
		}
	}
	return nil, false
}

// liveAgent is one active agent with an address, as op:list reported it.
type liveAgent struct {
	agent, addr, fqdn, label string
	created                  int64
}

// accountListing lists the account's agents and returns the listing only when the control
// plane genuinely answered one. Everything else is an error: no reply, a timeout, a body that
// does not parse, an envelope that is not ok, a status that is not a success, and a reply that
// carries no listing at all. The envelope decoder reads an empty or shapeless reply as an empty
// result, which is right for a read that only displays, and wrong for a caller that decides
// from it: "no agent here" read off a reply that listed nothing is how a device that has an
// identity gets a second one. A real listing always names its columns, empty or not.
func accountListing(c *client.Client, cx context.Context) (*client.Result, error) {
	env, err := c.Agents(cx, "list", map[string]any{"kind": "agents"})
	if err != nil {
		return nil, err
	}
	return env.Listing()
}

// accountReadError is a listing of the account that did not answer, in the words a person
// needs: the account could not be read. What a reader would otherwise print about the account
// (no agents yet, no agent by that name, the saved agent is gone) is not known, so none of it
// is said. Unwrap keeps the cause visible to a caller that branches on its problem status.
type accountReadError struct{ cause error }

func (e *accountReadError) Error() string {
	msg := "could not read this account's agents: " + strings.TrimRight(friendly(e.cause), ".")
	if pe, ok := client.AsProblem(e.cause); ok && (pe.Status == 401 || pe.Status == 403) {
		return msg
	}
	return msg + ". Try again once the control plane answers"
}

func (e *accountReadError) Unwrap() error { return e.cause }

// isAccountReadError reports whether err is a listing of the account that did not answer.
func isAccountReadError(err error) bool {
	var are *accountReadError
	return errors.As(err, &are)
}

// readAccount is accountListing for a reader that reports the failure as it is.
func readAccount(c *client.Client, cx context.Context) (*client.Result, error) {
	res, err := accountListing(c, cx)
	if err != nil {
		return nil, &accountReadError{cause: err}
	}
	return res, nil
}

// liveAgents lists the account's agents that may be reused: active (or with no state) and
// carrying an address. A revoked or released identity is never resurrected. An error is a
// listing that did not answer (accountListing).
func liveAgents(c *client.Client) ([]liveAgent, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := accountListing(c, cx)
	if err != nil {
		return nil, err
	}
	return liveAgentsIn(res), nil
}

// liveAgentsIn is the reusable agents of a listing that answered.
func liveAgentsIn(res *client.Result) []liveAgent {
	out := []liveAgent{}
	for _, rec := range res.Records() {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		switch strings.ToLower(field(item, "state")) {
		case "", "active":
		default:
			continue // never resurrect a revoked/released identity
		}
		addr := field(item, "address", "addr128")
		if addr == "" {
			continue
		}
		out = append(out, liveAgent{agent: field(item, "agent", "id"), addr: addr,
			fqdn: field(item, "fqdn"), label: field(item, "label"),
			created: parseEpoch(field(item, "created", "allocated_at"))})
	}
	return out
}

// reuseEnvelope mirrors the op:register result shape for a reused agent, with no api_key.
func reuseEnvelope(m liveAgent, label string) (*client.Envelope, bool) {
	res := &client.Result{
		Columns: []string{"agent", "address", "fqdn", "label", "reused"},
		Rows:    [][]any{{m.agent, m.addr, m.fqdn, label, true}},
	}
	raw, merr := json.Marshal(map[string]any{"ok": true, "status": 200, "reused": true, "result": res})
	if merr != nil {
		return nil, false // cannot happen for these types; fail-open to the mint regardless
	}
	return &client.Envelope{Ok: true, Status: 200, Result: res, Raw: raw}, true
}

// createIdentity fires the op:identity wire call and returns the RAW envelope, exactly as
// client.Agents does - only a transport error is returned here; a server-reported ok:false
// lives in the envelope. Splitting the call out from the (name,address) projection lets
// `create` emit the machine JSON envelope VERBATIM to STDOUT under --json while the
// human one-liner stays on stderr. A blank name never reaches the server.
func createIdentity(c *client.Client, name, email string) (*client.Envelope, error) {
	return createIdentityWithDevice(c, name, email, "")
}

// createIdentityWithDevice is createIdentity plus an optional deviceID: when non-empty it is
// passed as the derivation's device_id so the /128 is DETERMINISTICALLY derived from the object's
// own identifier (VIN / NF-Instance-ID / LFDI / UDI / ApplicationUri / C2PA serial / agent id)
// rather than freshly allocated - the same identifier always yields the same address.
func createIdentityWithDevice(c *client.Client, name, email, deviceID string) (*client.Envelope, error) {
	n := strings.TrimSpace(name)
	if n == "" {
		return nil, usageErr("--name is required to create an agent")
	}
	args := map[string]any{"label": n}
	if e := strings.TrimSpace(email); e != "" {
		args["contact_email"] = e
	}
	if d := strings.TrimSpace(deviceID); d != "" {
		args["device_id"] = d
	}
	cx, cancel := ctx()
	defer cancel()
	return c.Agents(cx, "identity", args)
}

// maybePinWallet, when --wallet is set, publishes a resolvable TXT binding tying an x402 wallet
// (an EOA) to the just-created agent's /128, via the SAME op:host record path `whisper` already
// uses. The binding lives at `_x402.<agent-label> TXT "x402-wallet=<wallet>[;chain=<chain>];
// agent=<addr>"`, a RELATIVE name that lands inside the caller's own served, DNSSEC-signed zone
// (the agent's identity fqdn may sit in a BYOD apex the caller cannot write host records into, so
// we anchor the binding under the caller's control subtree - the label is the agent fqdn's first
// label, which is reconstructable from the /128's PTR). It is ADDITIVE: the identity is already
// created; a wallet-pin failure is surfaced clearly and never rolls the identity back. A blank
// wallet is a no-op.
//
// Honest scope: this publishes the wallet<->/128 association as a signed-zone (DNSSEC) TXT record a
// facilitator can resolve keyless. A cryptographically SIGNED binding (the agent signing the
// statement with its identity key) is the stronger form documented in the commerce recipes; this
// command publishes the resolvable association record that a facilitator verifies against the
// DANE-pinned identity.
func maybePinWallet(c *client.Client, env *client.Envelope, wallet, chain string) error {
	w := strings.TrimSpace(wallet)
	if w == "" {
		return nil
	}
	if env == nil || env.Result == nil {
		return &client.ProblemError{Status: 500, Detail: "cannot pin a wallet: the identity result was empty"}
	}
	recs := env.Result.Records()
	if len(recs) == 0 {
		return &client.ProblemError{Status: 500, Detail: "cannot pin a wallet: no identity was returned to bind it to"}
	}
	fqdn := trimDot(field(recs[0], "fqdn"))
	addr := field(recs[0], "address", "addr128")
	label := firstLabel(fqdn)
	if label == "" {
		return &client.ProblemError{Status: 500, Detail: "cannot pin a wallet: the identity has no name to anchor the binding"}
	}
	value := "x402-wallet=" + w
	if ch := strings.TrimSpace(chain); ch != "" {
		value += ";chain=" + ch
	}
	if addr != "" {
		value += ";agent=" + addr
	}
	// A RELATIVE op:host name (no trailing dot) is placed under the caller's own control subtree
	// (t<hash>.agents.whisper.online) - always writable, unlike a BYOD identity apex.
	owner := "_x402." + label
	args := map[string]any{"name": owner, "type": "TXT", "value": value, "ttl": 300}
	cx, cancel := ctx()
	defer cancel()
	henv, err := c.Agents(cx, "host", args)
	if err != nil {
		return err
	}
	if perr := envelopeError(henv); perr != nil {
		return perr
	}
	if !g.quiet && !g.jsonOut {
		bound := owner
		if hr := henv.Result.Records(); len(hr) > 0 {
			if f := trimDot(field(hr[0], "fqdn")); f != "" {
				bound = f
			}
		}
		fmt.Fprintf(os.Stderr, "whisper: pinned wallet %s -> %s  (TXT %s)\n", w, orDash(addr), bound)
	}
	return nil
}

// firstLabel returns the first DNS label of an fqdn (the per-agent leftmost label), trimming a
// trailing dot and surrounding space. Empty in => empty out.
func firstLabel(fqdn string) string {
	s := trimDot(strings.TrimSpace(fqdn))
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return s[:i]
	}
	return s
}

// identityChoice projects an op:identity envelope to the (name,address) summary used for the
// one-line human report, falling back to the requested name when the server echoed no label.
func identityChoice(env *client.Envelope, name string) agentChoice {
	recs := env.Result.Records()
	if len(recs) == 0 {
		return agentChoice{name: name}
	}
	addr := field(recs[0], "address", "addr128")
	disp := field(recs[0], "label")
	if disp == "" {
		disp = name
	}
	return agentChoice{name: disp, addr: addr}
}

// firstNonBlank returns the first argument that is non-blank after trimming, else "".
func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func renderCreated(res *client.Result, register bool) {
	recs := res.Records()
	if len(recs) == 0 {
		fmt.Fprintln(os.Stderr, "whisper: no result from the control plane")
		return
	}
	rec := recs[0]
	fmt.Fprintln(os.Stderr, "whisper: identity ready")
	if v := field(rec, "agent"); v != "" {
		fmt.Fprintf(os.Stderr, "  agent    %s\n", v)
	}
	fmt.Fprintf(os.Stderr, "  address  %s\n", field(rec, "address"))
	if v := field(rec, "fqdn"); v != "" {
		fmt.Fprintf(os.Stderr, "  name     %s\n", trimDot(v))
	}
	if v := field(rec, "ptr"); v != "" {
		fmt.Fprintf(os.Stderr, "  ptr      %s\n", trimDot(v))
	}
	if v := field(rec, "state"); v != "" {
		fmt.Fprintf(os.Stderr, "  state    %s\n", v)
	}
	if register {
		if k := field(rec, "api_key"); k != "" {
			// The key is shown ONCE - print it to STDOUT (so it is capturable) with a loud note.
			fmt.Fprintln(os.Stderr, "  API KEY (shown once - store it now):")
			fmt.Fprintln(os.Stdout, k)
		}
	}
}

// --- kill <agent|address> --------------------------------------------------------

func newKillCmd() *cobra.Command {
	var yes, full bool
	var enrolledBy string
	var count int
	cmd := &cobra.Command{
		Use:   "kill <agent|address|label>",
		Short: "Release an identity (IRREVERSIBLE) - or --revoke an agent's Whisper access",
		Long: "Release the caller's own /128 identity (op:identity release) - IRREVERSIBLE.\n" +
			"Releasing an identity does not cut off the device's key: the agent's API key still\n" +
			"works. To cut off a lost or stolen device, revoke it with --revoke.\n" +
			"\n" +
			"With --revoke (admin:dns), revoke an agent: withdraw its /128, PTR and egress\n" +
			"tokens and refuse its control-plane access (op:revoke). The API key is a Whisper\n" +
			"API key managed by Whisper auth and is NOT deleted. Confirms unless --yes; in a\n" +
			"non-interactive run --yes is required (we refuse to destroy without confirmation).\n" +
			"\n" +
			"The target is anything `whisper list` printed: the AGENT id, the ADDRESS, or the\n" +
			"LABEL. A label that names more than one of your agents is refused rather than\n" +
			"guessed - use the id or the address to say which one.\n" +
			"\n" +
			"A --revoke that finds no agent of yours by that name revokes nothing and exits 3,\n" +
			"so a script can tell \"already gone\" from a failure (exit 1).\n" +
			"\n" +
			killEnrolledByHelp,
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("enrolled-by") {
				return cobra.NoArgs(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("enrolled-by") {
				if !full {
					return usageErr("--enrolled-by goes with --revoke: it revokes agents, it does not release an address")
				}
				if !cmd.Flags().Changed("count") {
					return listEnrolledBy(enrolledBy)
				}
				return revokeEnrolledBy(enrolledBy, count, yes)
			}
			if cmd.Flags().Changed("count") {
				return usageErr("--count goes with --enrolled-by")
			}
			// A pasted id often carries a stray space or newline; the agent is the same.
			target := strings.TrimSpace(args[0])
			if target == "" {
				return usageErr("name the agent to kill: its id, its address or its label ('whisper list' prints all three)")
			}
			if !yes {
				if !isInteractive() {
					return fmt.Errorf("refusing to release %q without confirmation in a non-interactive run - pass --yes", target)
				}
				fmt.Fprintf(os.Stderr, "whisper: release %q? this is IRREVERSIBLE - type the target to confirm: ", target)
				if !confirm(target) {
					fmt.Fprintln(os.Stderr, "whisper: aborted - nothing released")
					return nil
				}
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			cx, cancel := ctx()
			defer cancel()

			var op string
			var a map[string]any
			// revokeAs is the agent a follow-up --revoke must name. A release leaves the
			// agent and its key in place, so the id is read now, from the same list row.
			revokeAs := target
			if full {
				op, a = "revoke", map[string]any{"agent": target}
			} else {
				op = "identity"
				a = map[string]any{"release": true}
				if looksLikeV6(target) {
					a["address"] = target
					// Best effort: an address is released whether or not the list answers.
					if item, lerr := findAgentItem(c, target); lerr == nil {
						revokeAs = agentIDOr(item, target)
					}
				} else {
					// op:identity release wants the address; resolve the id via list if needed.
					item, rerr := findAgentItem(c, target)
					if rerr != nil {
						return rerr
					}
					addr := field(item, "address", "addr128")
					if addr == "" {
						return agentNotFound(target)
					}
					a["address"] = addr
					revokeAs = agentIDOr(item, target)
				}
			}
			env, err := c.Agents(cx, op, a)
			if err != nil {
				return killOutcome(full, err)
			}
			handled, perr := renderEnvelope(env)
			if full && perr == nil && client.RevokeMatchedNothing(env, nil) {
				// A plane from before the fix answers a revoke that matched nothing with an ok row
				// whose status is not_found. That never reads as success here, --json or not.
				perr = revokeMatchedNothingErr(target)
			}
			if handled || perr != nil {
				return killOutcome(full, perr)
			}
			renderKilled(env.Result, target)
			if full {
				noteNext(env.Result.Records())
			} else {
				renderReleaseKeyNote(revokeAs)
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip the confirmation prompt")
	cmd.Flags().BoolVar(&full, "revoke", false, "revoke the agent: withdraw its /128, PTR & tokens and refuse its access (op:revoke; admin:dns)")
	cmd.Flags().StringVar(&enrolledBy, "enrolled-by", "", "with --revoke: every agent this key registered, by the key's id")
	cmd.Flags().IntVar(&count, "count", 0, "with --enrolled-by: the number of agents the list gave; without it nothing is revoked")
	return cmd
}

func renderKilled(res *client.Result, target string) {
	st := killedStatus(res)
	if st == "" {
		st = "submitted"
	}
	fmt.Fprintf(os.Stderr, "whisper: %s - %s\n", target, st)
}

// killedStatus is the status the kill's reply row carries, "" when it carries none.
func killedStatus(res *client.Result) string {
	if res == nil {
		return ""
	}
	if recs := res.Records(); len(recs) > 0 {
		return field(recs[0], "status", "state")
	}
	return ""
}

// killExitNothingMatched is the exit code of a `whisper kill --revoke` that found no agent of this
// account by that name: it ran, and the answer is that there was nothing to revoke. It is kept
// apart from 1 (could not ask) so an uninstaller re-run, or a script cleaning up, can tell
// "already gone" from a failure. Like every verdict code, it is still non-zero.
const killExitNothingMatched = 3

// killOutcome maps a kill's error to its exit: a --revoke that matched nothing is the verdict
// code above, with the plane's own words; anything else is returned as it was.
func killOutcome(full bool, err error) error {
	if full && isRevokeMatchedNothing(err) {
		return &exitCodeError{code: killExitNothingMatched, msg: err.Error()}
	}
	return err
}

// revokeMatchedNothingErr is what `whisper kill --revoke` says when the plane found no agent of
// this account by that name: nothing was revoked, and the forms it does take.
func revokeMatchedNothingErr(target string) error {
	return &client.ProblemError{Status: 404, Title: "NOT_FOUND", Detail: fmt.Sprintf("nothing was revoked: no agent of "+
		"yours matches %q. Pass its id (with or without the agent- prefix), its /128 address or its label, "+
		"as 'whisper list' prints them", target)}
}

// renderReleaseKeyNote says what a release leaves behind: the agent's key, and
// the one command that cuts it off, with the agent filled in so it can be pasted.
func renderReleaseKeyNote(agent string) {
	fmt.Fprintf(os.Stderr, "whisper: the agent's key still works; to cut it off: whisper kill --revoke %s\n", pasteName(agent, "agent"))
}

// agentIDOr is the row's agent id, or fallback when the row carries none.
func agentIDOr(item map[string]any, fallback string) string {
	if id := strings.TrimSpace(asString(item["agent"])); id != "" {
		return id
	}
	return fallback
}

// resolveAddress maps an agent id to its /128 address via op:list (confined to the
// caller's tenant). Returns a clean not-found error for a foreign/unknown id.
func resolveAddress(c *client.Client, target string) (string, error) {
	item, err := findAgentItem(c, target)
	if err != nil {
		return "", err
	}
	if addr := field(item, "address", "addr128"); addr != "" {
		return addr, nil
	}
	return "", agentNotFound(target)
}

// findAgentItem is the caller's list row for target (confined to the caller's tenant):
// the first row that names it and carries an address. A clean not-found otherwise.
func findAgentItem(c *client.Client, target string) (map[string]any, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := readAccount(c, cx)
	if err != nil {
		return nil, err
	}
	for _, rec := range res.Records() {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		if agentItemMatches(item, target) && field(item, "address", "addr128") != "" {
			return item, nil
		}
	}
	return nil, agentNotFound(target)
}

func agentNotFound(target string) error {
	return &client.ProblemError{Status: 404, Detail: fmt.Sprintf("agent %q not found in your account", target)}
}

// agentItemMatches answers whether one list row IS the agent the user named.
//
// The match used to be `field(item, "agent", "id", "label") == target`, and
// field() returns the FIRST of those keys that is present and non-empty. Every
// row carries "agent", so "label" was never reached and `whisper use
// my-first-agent` rejected an agent that `whisper list` had just displayed under
// exactly that name. Selecting it by IPv6 worked, and `connect --agent` accepted
// the name, so the account was fine and only this lookup disagreed.
//
// field() is the right helper for RENDERING a row (show the best name available)
// and the wrong one for MATCHING it: a target may equal ANY identifier the row
// carries, not merely the first one that happens to exist. So every candidate is
// compared individually.
//
// Exact matches are tried across all fields before any case-insensitive one, so
// two agents differing only in case can never resolve to each other while an
// exact name is on the table. The fold exists because these are DNS labels and a
// person who types the name they were shown, in the case they remember it,
// should not get "not in your account".
func agentItemMatches(item map[string]any, target string) bool {
	// The trailing dot is trimmed on BOTH sides: `whisper list` prints the fqdn in
	// its wire form with the root dot, and a person pasting it back has the same
	// name either way. Trimming only the candidate (the first version of this)
	// meant the exact string list had just shown did not match itself.
	t := strings.TrimSuffix(strings.TrimSpace(target), ".")
	if t == "" {
		return false
	}
	cands := agentItemIdentifiers(item)
	for _, c := range cands {
		if c == t {
			return true
		}
	}
	for _, c := range cands {
		if strings.EqualFold(c, t) {
			return true
		}
	}
	return false
}

// agentItemIdentifiers lists every name one row may legitimately be called by.
// A trailing dot is trimmed from the fqdn so the wire form and the form a person
// types both match.
func agentItemIdentifiers(item map[string]any) []string {
	var out []string
	for _, k := range []string{"agent", "id", "label", "name", "address", "addr128", "fqdn"} {
		if v := strings.TrimSpace(asString(item[k])); v != "" {
			out = append(out, strings.TrimSuffix(v, "."))
		}
	}
	return out
}

// --- small helpers ---------------------------------------------------------------

func looksLikeV6(s string) bool {
	// A /128 we care about has a colon; an agent id ("agent-…") never does.
	for _, r := range s {
		if r == ':' {
			return true
		}
	}
	return false
}

func parseEpoch(s string) int64 {
	if s == "" {
		return 0
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func humanTime(s string) string {
	n := parseEpoch(s)
	if n == 0 {
		return s
	}
	// Heuristic: > 1e12 is epoch-ms, else epoch-s.
	if n > 1_000_000_000_000 {
		return time.UnixMilli(n).UTC().Format("2006-01-02 15:04")
	}
	return time.Unix(n, 0).UTC().Format("2006-01-02 15:04")
}

// agentDomain returns the zone an agent's FQDN sits under - its parent domain, i.e. the
// FQDN minus its first (per-agent) label. This is what distinguishes a hosted identity
// ("agents.whisper.online") from a BYOD-domain one ("example.com"). Liberal in what it
// reads (trailing dot or not, empty in → empty out); a bare apex with no dot returns the
// FQDN itself (it IS the zone).
func agentDomain(fqdn string) string {
	s := trimDot(strings.TrimSpace(fqdn))
	if s == "" {
		return ""
	}
	if i := strings.IndexByte(s, '.'); i >= 0 && i+1 < len(s) {
		return s[i+1:]
	}
	return s
}

func trimDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func orVal(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// confirm reads one line and reports whether it equals want.
func confirm(want string) bool {
	var line string
	_, _ = fmt.Fscanln(os.Stdin, &line)
	return line == want
}
