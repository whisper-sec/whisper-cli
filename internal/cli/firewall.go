// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// firewall.go - `whisper firewall`: read and publish an agent's egress firewall (op:firewall).
//
// The list is ordered allow and deny rules on an IP, a CIDR, a host (that name and every name
// under it) or a port; the first rule that matches decides, and a connection no rule matches is
// allowed unless the default says deny. At most 1,000 rules; an agent's own key writes its own
// layer, which holds at most 256.
//
// A publish is one whole-list write, which the control plane applies atomically, followed by a
// SEPARATE read of what the control plane now holds. It is reported as published only when that
// read-back says the same thing the draft said; "accepted" says only that the write was taken.
// The --json form is the document the Mac app's
// Rules place reads: the list, the read-back, whether they match, and the effect line,
// which says plainly that the effect cannot be shown yet while the control plane has no draft
// evaluator over its egress log.
//
// A key that lacks the scope gets a sentence naming the scope and how to obtain it. Nothing here
// ever asks for a scope on the key's behalf.

const (
	firewallDocSchema = 1
	firewallMaxRules  = 1000
	// firewallMaxAgentRules is the service's cap on the layer an agent's own key writes.
	firewallMaxAgentRules = 256
	// firewallMaxValue is the service's longest rule value, counted in UTF-16 code units (as the
	// service counts it) and checked on the destination after a glued port is split off.
	firewallMaxValue = 255
)

// firewallEffectUnavailable is the effect line until the control plane can evaluate a draft
// over its own egress log. No approximation is made here.
const firewallEffectUnavailable = "Whisper cannot show the effect of this change yet"

// fwRule is one rule as the document carries it. Port is the qualifier on an ip, cidr or host
// rule (the rule then matches that destination AND that port); a port rule's port is its value.
type fwRule struct {
	Action string `json:"action"`
	Match  string `json:"match"`
	Value  string `json:"value"`
	Port   *int   `json:"port,omitempty"`
	// raw marks an ip or cidr value this client cannot canonicalise but the control plane's
	// address parser may take (an inet_aton form, a zone, a non-contiguous mask). It is sent as
	// written for the control plane to judge, and its read-back is compared by kind, not text.
	raw bool
}

// fwList is a whole rule-set: the ordered rules and the verdict for a connection none matches.
// A draft always names its default, so a publish always sends one.
type fwList struct {
	Default string   `json:"default"`
	Rules   []fwRule `json:"rules"`
	// address is the one the draft names beside its list, or empty.
	address string
}

type fwReadDoc struct {
	Schema  int    `json:"schema"`
	Address string `json:"address"`
	Layer   string `json:"layer"`
	// OwnerLayer is the control plane's owner_layer column on a read by an agent's own key:
	// "present" when the owner has also set a layer on this address, which is checked as well and
	// can deny what this layer allows; "absent" when not. Empty on an owner's read.
	OwnerLayer string `json:"owner_layer,omitempty"`
	// Default is the control plane's word, and empty when it named none.
	Default string   `json:"default"`
	Rules   []fwRule `json:"rules"`
	Limit   int      `json:"limit"`
}

type fwEffect struct {
	Available bool   `json:"available"`
	Says      string `json:"says"`
}

type fwPublishDoc struct {
	Schema          int    `json:"schema"`
	Address         string `json:"address"`
	Layer           string `json:"layer"`
	Accepted        bool   `json:"accepted"`
	Published       bool   `json:"published"`
	ReadbackMatches bool   `json:"readback_matches"`
	// Unconfirmed lists the rules sent in a spelling only the control plane's parser reads: what
	// was sent and what it stored. This client cannot say the stored value is what the sent one
	// means, so a publish with any of them is never reported as published.
	Unconfirmed []fwUnconfirmed `json:"unconfirmed,omitempty"`
	Sent        fwList          `json:"sent"`
	Readback    *fwReadDoc      `json:"readback,omitempty"`
	Effect      fwEffect        `json:"effect"`
	Error       *fwErrDoc       `json:"error,omitempty"`
}

type fwUnconfirmed struct {
	Rule   int    `json:"rule"`
	Match  string `json:"match"`
	Sent   string `json:"sent"`
	Stored string `json:"stored"`
}

type fwErrDoc struct {
	Code    string `json:"code"`
	Status  int    `json:"status,omitempty"`
	Scope   string `json:"scope,omitempty"`
	Message string `json:"message"`
	How     string `json:"how,omitempty"`
}

func newFirewallCmd() *cobra.Command {
	var agentFile, publish string
	cmd := &cobra.Command{
		Use:   "firewall [agent|address]",
		Short: "Read or publish an agent's egress firewall (op:firewall)",
		Long: "Read an agent's egress firewall, or publish a whole new list and read it back.\n\n" +
			"Rules are ordered allow or deny on an ip, a cidr, a host (that name and every name\n" +
			"under it) or a port. The first rule that matches decides; a connection no rule\n" +
			"matches is allowed unless the default is deny. At most 1000 rules, or 256 when an\n" +
			"agent's own key writes its own layer.\n\n" +
			"--publish takes a file (or - for stdin) holding {\"default\":\"deny\",\"rules\":[...]}.\n" +
			"The default is deny or allow and is always named. Each rule is {action, match, value,\n" +
			"port?}; match may be left out and is then read from the value. The list replaces the\n" +
			"current one in one step, and is reported as published only when a separate read-back\n" +
			"says the same thing. {\"default\":\"allow\",\"rules\":[]} clears the list. A list that names\n" +
			"an address is published for that address only.\n" +
			"What --json prints can be published as it is, unless a rule in it is on a network (asn)\n" +
			"or an organization (org). A key that is not part of a list is refused; a budget, the\n" +
			"kill switch and a containment are calls of their own.\n\n" +
			"With no argument it is this computer's agent.\n\n" +
			"  whisper firewall\n" +
			"  whisper firewall {address} --publish rules.json --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var draft *fwList
			if cmd.Flags().Changed("publish") {
				d, err := readFirewallDraft(publish)
				if err != nil {
					return firewallFail(nil, err)
				}
				draft = &d
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return firewallFail(nil, err)
			}
			target := ""
			if len(args) == 1 {
				target = strings.TrimSpace(args[0])
			}
			addr, err := selectedIdentityAddr(c, target, agentFile, "whisper firewall {address}")
			if err != nil {
				return firewallFail(nil, err)
			}
			if draft == nil {
				doc, err := readFirewall(c, addr)
				if err != nil {
					return firewallFail(nil, err)
				}
				if g.jsonOut {
					emitJSONValue(doc)
					return nil
				}
				renderFirewall(cmd.OutOrStdout(), doc)
				return nil
			}
			if err := fwDraftIsFor(draft.address, addr); err != nil {
				return firewallFail(nil, err)
			}
			return publishFirewall(cmd.OutOrStdout(), c, addr, *draft)
		},
	}
	cmd.Flags().StringVar(&publish, "publish", "", "publish the list in this file (- for stdin), then read it back")
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	return cmd
}

// publishFirewall writes the whole list once, then reads it back with a separate call and
// compares. A read-back that differs is a failure even though the write was accepted.
func publishFirewall(out io.Writer, c *client.Client, addr netip.Addr, draft fwList) error {
	doc := fwPublishDoc{Schema: firewallDocSchema, Address: addr.String(), Sent: draft,
		Effect: fwEffect{Available: false, Says: firewallEffectUnavailable}}
	if len(draft.Rules) > firewallMaxAgentRules {
		// Over the agent layer's cap: learn which layer this key writes before sending, so an
		// agent's key hears the 256 limit counted against its list rather than a bare refusal.
		cur, err := readFirewall(c, addr)
		if err != nil {
			return firewallFail(&doc, err)
		}
		doc.Layer = cur.Layer
		if cur.Layer == "agent" {
			return firewallFail(&doc, usageErr("this key is the agent's own, and an agent's own firewall layer holds at most %d rules; the list has %d",
				firewallMaxAgentRules, len(draft.Rules)))
		}
	}
	wargs := map[string]any{"address": addr.String(), "default": draft.Default, "rules": fwRulesArg(draft.Rules)}
	cx, cancel := ctx()
	env, err := c.Agents(cx, "firewall", wargs)
	cancel()
	if err == nil {
		err = envelopeError(env)
	}
	if err != nil {
		return firewallFail(&doc, err)
	}
	// Accepted is not published: published waits for a read-back that says the same thing.
	doc.Accepted = true
	rb, err := readFirewall(c, addr)
	if err != nil {
		return firewallFail(&doc, fmt.Errorf("the list was accepted, but reading it back failed (%s); read it again with: whisper firewall %s",
			strings.TrimRight(friendly(err), "."), addr))
	}
	doc.Readback = rb
	doc.Layer = rb.Layer
	shapeMatches, unconfirmed := compareFirewall(draft, fwList{Default: rb.Default, Rules: rb.Rules})
	doc.Unconfirmed = unconfirmed
	// An unconfirmed rule is not a matching read-back: readback_matches and published agree.
	doc.ReadbackMatches = shapeMatches && len(unconfirmed) == 0
	doc.Published = doc.ReadbackMatches
	if shapeMatches && len(unconfirmed) > 0 {
		said := make([]string, len(doc.Unconfirmed))
		for i, u := range doc.Unconfirmed {
			said[i] = fmt.Sprintf("rule %d: sent %s, stored %s", u.Rule, u.Sent, u.Stored)
		}
		return firewallFail(&doc, &client.ProblemError{Status: 502, Title: "READBACK_UNCONFIRMED", Type: localActionable,
			Detail: "the control plane accepted the list, but " + strings.Join(said, "; ") +
				", and this client cannot confirm the stored value is what was sent; not reporting that as published." +
				" Check it, or write the address in the stored spelling and publish again. Read it with: whisper firewall " + addr.String()})
	}
	if !doc.Published {
		return firewallFail(&doc, &client.ProblemError{Status: 502, Title: "READBACK_MISMATCH", Type: localActionable,
			Detail: "the control plane accepted the list, but its read-back is not the list that was sent; " +
				"not reporting that as published. Read it with: whisper firewall " + addr.String()})
	}
	if g.jsonOut {
		emitJSONValue(doc)
		return nil
	}
	fmt.Fprintf(out, "Published %d rule(s) for %s; the read-back matches.\n", len(rb.Rules), addr)
	fmt.Fprintf(out, "%s.\n\n", firewallEffectUnavailable)
	renderFirewall(out, rb)
	return nil
}

// readFirewall reads the list the control plane holds for addr: op:firewall with no rule-set.
func readFirewall(c *client.Client, addr netip.Addr) (*fwReadDoc, error) {
	cx, cancel := ctx()
	defer cancel()
	env, err := c.Agents(cx, "firewall", map[string]any{"address": addr.String()})
	if err != nil {
		return nil, err
	}
	if err := envelopeError(env); err != nil {
		return nil, err
	}
	return parseFirewallReadback(addr.String(), env.Result)
}

// parseFirewallReadback reads the control plane's rows: [action, match, value, agent, ...], the
// first of a block being ["default", allow|deny, ...]. A reply from an agent's key carries an
// owner_layer column; a port-qualified rule carries its port in a trailing port column.
func parseFirewallReadback(addr string, res *client.Result) (*fwReadDoc, error) {
	if res == nil {
		return nil, &client.ProblemError{Status: 502, Detail: "the control plane answered the firewall read without a listing"}
	}
	doc := &fwReadDoc{Schema: firewallDocSchema, Address: addr, Layer: "owner",
		Rules: []fwRule{}, Limit: firewallMaxRules}
	for _, col := range res.Columns {
		if col == "owner_layer" {
			doc.Layer = "agent"
			doc.Limit = firewallMaxAgentRules
		}
	}
	sawDefault := false
	for _, r := range res.Records() {
		action := strings.ToLower(field(r, "action"))
		if action == "default" {
			if sawDefault {
				break // a second block belongs to another layer; this read names one
			}
			sawDefault = true
			if m := strings.ToLower(field(r, "match")); m == "deny" || m == "allow" {
				doc.Default = m
			}
			if doc.Layer == "agent" {
				doc.OwnerLayer = strings.ToLower(field(r, "owner_layer"))
			}
			continue
		}
		rule := fwRule{Action: action, Match: strings.ToLower(field(r, "match")), Value: field(r, "value")}
		if p, ok := r["port"]; ok && p != nil {
			if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(p))); err == nil {
				rule.Port = &n
			} else if f, ok := p.(float64); ok {
				n := int(f)
				rule.Port = &n
			}
		}
		doc.Rules = append(doc.Rules, rule)
	}
	return doc, nil
}

func renderFirewall(out io.Writer, doc *fwReadDoc) {
	fmt.Fprintf(out, "Egress firewall for %s (%s layer). First match wins.\n", doc.Address, doc.Layer)
	rows := make([][]string, 0, len(doc.Rules))
	for i, r := range doc.Rules {
		port := ""
		if r.Port != nil {
			port = strconv.Itoa(*r.Port)
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), r.Action, r.Match, r.Value, port})
	}
	if len(rows) > 0 {
		printTable([]string{"#", "ACTION", "MATCH", "VALUE", "PORT"}, rows)
	}
	word := "allowed"
	if doc.Default == "" {
		word = "unknown (the answer names no default)"
	} else if doc.Default == "deny" {
		word = "denied"
	}
	if doc.Layer == "agent" && doc.OwnerLayer != "absent" {
		// The owner's layer is checked as well, and this read does not show it. Never let "allowed"
		// read as the whole answer when an owner layer may deny.
		owner := "The owner's layer on this address may also apply, and it can deny what this layer allows."
		if doc.OwnerLayer == "present" {
			owner = "The owner has also set a layer on this address; it is checked as well and can deny what this layer allows."
		}
		fmt.Fprintf(out, "Anything this layer does not list: %s by this layer. %s %d of %d rules.\n", word, owner, len(doc.Rules), doc.Limit)
		return
	}
	fmt.Fprintf(out, "Anything not listed: %s. %d of %d rules.\n", word, len(doc.Rules), doc.Limit)
}

// firewallFail returns err, first writing the --json document with its error object so the app
// reads one document on stdout whatever happened. A missing scope becomes a sentence that names
// the scope and how to get it.
func firewallFail(doc *fwPublishDoc, err error) error {
	ed := firewallErrDoc(err)
	if ed.Code == "FORBIDDEN_SCOPE" {
		err = &client.ProblemError{Status: ed.Status, Title: "FORBIDDEN_SCOPE", Type: localActionable,
			Detail: ed.Message + ". " + ed.How}
	}
	if g.jsonOut {
		if doc == nil {
			emitJSONValue(map[string]any{"schema": firewallDocSchema, "error": ed})
		} else {
			doc.Error = &ed
			emitJSONValue(doc)
		}
	}
	return err
}

var missingScopeRe = regexp.MustCompile(`(?i)missing required scope:\s*([A-Za-z0-9:._-]+)`)

// firewallErrDoc maps an error to the document's error object.
func firewallErrDoc(err error) fwErrDoc {
	ed := fwErrDoc{Code: "FAILED", Message: strings.TrimRight(friendly(err), ".")}
	var ue *usageError
	if errors.As(err, &ue) {
		ed.Code = "BAD_INPUT"
		return ed
	}
	pe, ok := client.AsProblem(err)
	if !ok {
		return ed
	}
	ed.Status = pe.Status
	if code := strings.TrimSpace(pe.Title); code != "" && strings.ToUpper(code) == code && !strings.Contains(code, " ") {
		ed.Code = code
	}
	if isScopeRefusal(pe) {
		ed.Code = "FORBIDDEN_SCOPE"
		ed.Scope, ed.Message, ed.How = scopeSentence(pe.Error())
	}
	return ed
}

// scopeSentence splits the control plane's "Missing required scope: S - why" into the scope, a
// sentence naming it, and how to obtain it. The control plane's own reason wins when it gives
// one; otherwise the way is the console, and the sentence says nothing will ask for it by itself.
func scopeSentence(text string) (scope, message, how string) {
	scope = "the scope this needs"
	if m := missingScopeRe.FindStringSubmatch(text); m != nil {
		scope = m[1]
	}
	message = "This key does not hold " + scope + ", which reading and publishing an egress firewall needs"
	if i := strings.Index(text, " - "); i >= 0 {
		if why := strings.TrimSpace(text[i+3:]); why != "" {
			how = strings.TrimRight(upperFirst(why), ".") + "."
		}
	}
	if how == "" {
		how = "Sign in with your account's own key, or ask an account administrator to grant " + scope +
			" to this key in the Whisper console (" + consoleURL() + ")."
		if keyFromOperator() {
			how = "Ask the operator of this installation for a key with " + scope + "."
		}
	}
	how += " Whisper never adds a scope to a key by itself."
	return scope, message, how
}

func consoleURL() string {
	if u := strings.TrimSpace(g.consoleURL); u != "" {
		return u
	}
	return client.DefaultConsoleURL
}

// --- the draft ---------------------------------------------------------------------------

// readFirewallDraft reads and validates a draft from a file or stdin ("-"): the {default, rules}
// object. Liberal in spelling: "block" for deny; a missing match read from the value; a port as a
// number or a string; a host or address glued to its port.
func readFirewallDraft(path string) (fwList, error) {
	var raw []byte
	var err error
	if strings.TrimSpace(path) == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	} else if strings.TrimSpace(path) == "" {
		return fwList{}, usageErr("--publish needs a file holding the list, or - to read it from stdin")
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return fwList{}, usageErr("cannot read the list from %s: %v", showPath(path), err)
	}
	return parseFirewallDraft(raw)
}

func parseFirewallDraft(raw []byte) (fwList, error) {
	type rawRule struct {
		Action string          `json:"action"`
		Match  string          `json:"match"`
		Value  string          `json:"value"`
		Port   json.RawMessage `json:"port"`
	}
	var doc struct {
		Default       string    `json:"default"`
		DefaultAction string    `json:"defaultAction"`
		Rules         []rawRule `json:"rules"`
		// What may stand beside a list, as in the output of a read, which can be published as it is.
		Schema     json.RawMessage `json:"schema"`
		Address    string          `json:"address"`
		Agent      json.RawMessage `json:"agent"`
		Layer      json.RawMessage `json:"layer"`
		OwnerLayer json.RawMessage `json:"owner_layer"`
		Limit      json.RawMessage `json:"limit"`
	}
	trimmed := strings.TrimSpace(string(raw))
	switch {
	case strings.HasPrefix(trimmed, "["):
		return fwList{}, fwNamesNoDefault()
	case !strings.HasPrefix(trimmed, "{"):
		return fwList{}, usageErr("the list must be JSON: {\"default\":\"deny\",\"rules\":[...]}")
	}
	// Every key must be one this command reads, in the list and in each rule.
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return fwList{}, fwDraftErr(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fwList{}, usageErr("the list is not valid JSON: the file goes on after the end of the list")
	}
	if doc.Rules == nil {
		return fwList{}, usageErr("the file names no rules, and a publish replaces the whole list; nothing was published. " +
			"For a default with no rules, write \"rules\":[] beside it")
	}
	def := firstNonBlank(doc.Default, doc.DefaultAction)
	if def == "" {
		return fwList{}, fwNamesNoDefault()
	}
	d, ok := fwAction(def)
	if !ok {
		return fwList{}, usageErr("default must be allow or deny (got %q)", def)
	}
	out := fwList{Default: d, Rules: make([]fwRule, 0, len(doc.Rules)), address: strings.TrimSpace(doc.Address)}
	if len(doc.Rules) > firewallMaxRules {
		return fwList{}, usageErr("the list has %d rules; at most %d are allowed", len(doc.Rules), firewallMaxRules)
	}
	for i, rr := range doc.Rules {
		var port *int
		if len(rr.Port) > 0 && string(rr.Port) != "null" {
			p, err := fwPortField(rr.Port)
			if err != nil {
				return fwList{}, usageErr("rule %d: %v", i+1, err)
			}
			port = p
		}
		r, err := normalizeFirewallRule(rr.Action, rr.Match, rr.Value, port)
		if err != nil {
			return fwList{}, usageErr("rule %d: %v", i+1, err)
		}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

// fwNamesNoDefault refuses a draft without a default: a publish replaces the agent's default too.
func fwNamesNoDefault() error {
	return usageErr("the list names no default, and a publish replaces the agent's; nothing was published. " +
		"Read the present one with: whisper firewall {agent}. Then write \"default\":\"deny\" or " +
		"\"default\":\"allow\" beside the rules: {\"default\":\"deny\",\"rules\":[...]}")
}

// fwDraftIsFor refuses a draft that names an address other than the one of this call.
func fwDraftIsFor(named string, addr netip.Addr) error {
	if a, ok := fwParseAddr(named); named == "" || ok && a == addr {
		return nil
	}
	return usageErr("the file is the list of %s, and this call is for %s; nothing was published. "+
		"To publish it all the same, take \"address\" out of the file", named, addr)
}

// fwDirectRules is the call that writes the rules this command does not send.
const fwDirectRules = "CALL whisper.agents({op:'firewall', args:{address:'{address}', default:'deny', rules:[...]}})" +
	", with default:'allow' where that is the agent's"

// fwDraftErr says why a draft was not read. A key that is not part of a list is named, and for a
// budget, the kill switch and a containment the call that does it is given.
func fwDraftErr(err error) error {
	key, unknown := strings.CutPrefix(err.Error(), "json: unknown field ")
	if !unknown {
		return usageErr("the list is not valid JSON: %v", err)
	}
	says := "A list is {\"default\":\"deny\",\"rules\":[...]}, and a rule holds action, match, value and port"
	switch strings.ToLower(strings.Trim(key, "\"")) {
	case "budget", "kill":
		says = "A budget is a call of its own, and the kill switch is part of it. To press the kill switch: " +
			"whisper query \"CALL whisper.agents({op:'firewall', args:{address:'{address}', budget:{kill:true}}})\""
	case "onunknown":
		says = "It belongs to a rule on a network or an organization, which the control plane takes by the direct call: " + fwDirectRules
	case "contain":
		says = "A containment is a call of its own: " +
			"whisper query \"CALL whisper.agents({op:'firewall', args:{address:'{address}', contain:{layer:'all', action:'deny'}}})\""
	}
	return usageErr("the file holds %s, which is not part of a list; nothing was published. %s", key, says)
}

// fwPortField reads a rule's port field as the service does: a whole
// JSON number or a string of digits is the port; absent, blank, 0, "*" and "any" mean any port.
// The range is checked here too, because the control plane answers 400 outside 1 to 65535.
func fwPortField(raw json.RawMessage) (*int, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		text = strings.TrimSpace(text)
		if text == "" || text == "*" || strings.EqualFold(text, "any") {
			return nil, nil
		}
		digits := strings.TrimPrefix(text, "-")
		if !isDigits(digits) || len(digits) > 6 {
			return nil, fmt.Errorf("port %q is not a port number (1 to 65535)", text)
		}
		n, _ := strconv.Atoi(text)
		return fwPortRange(n, text)
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
	if err != nil || f != float64(int64(f)) || f > 1e6 || f < -1e6 {
		return nil, fmt.Errorf("port %s is not a whole port number (1 to 65535)", strings.TrimSpace(string(raw)))
	}
	return fwPortRange(int(f), strconv.Itoa(int(f)))
}

// fwPortRange is the core rule-builder's check: 0 is any port, otherwise 1 to 65535.
func fwPortRange(n int, said string) (*int, error) {
	if n == 0 {
		return nil, nil
	}
	if n < 1 || n > 65535 {
		return nil, fmt.Errorf("port %s is not a port number (1 to 65535, or 0 for any port)", said)
	}
	return &n, nil
}

func fwAction(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow":
		return "allow", true
	case "deny", "block":
		return "deny", true
	}
	return "", false
}

// normalizeFirewallRule validates one rule the way the service validates a rule-set write, and
// returns it in one spelling: addresses and prefixes canonical, a
// glued port split out (0 there meaning any port), block read as deny. It refuses only what the
// control plane would refuse; an address spelling this client cannot canonicalise is sent as
// written for the control plane to judge.
func normalizeFirewallRule(action, match, value string, port *int) (fwRule, error) {
	act, ok := fwAction(action)
	if !ok {
		return fwRule{}, fmt.Errorf("action must be allow or deny (got %q)", action)
	}
	v := strings.TrimSpace(value)
	if v == "" {
		return fwRule{}, errors.New("value is empty")
	}
	m := strings.ToLower(strings.TrimSpace(match))
	if m != "port" {
		if dest, ps, ok := gluedPort(v); ok && !isDigits(dest) && gluedPortApplies(m, dest) {
			gp, err := fwGluedPortValue(v, ps)
			if err != nil {
				return fwRule{}, err
			}
			if port != nil && (gp == nil || *gp != *port) {
				return fwRule{}, fmt.Errorf("value %q names port %s but its port field says %d; give one of them", v, ps, *port)
			}
			v, port = strings.TrimSpace(dest), gp
		}
	}
	if n := utf16Len(v); n > firewallMaxValue {
		return fwRule{}, fmt.Errorf("value is %d characters long; at most %d are allowed", n, firewallMaxValue)
	}
	if m == "" {
		m = classifyFirewallValue(v)
	}
	r := fwRule{Action: act, Match: m}
	switch m {
	case "ip":
		canon, raw, err := fwAddrValue(v)
		if err != nil {
			return fwRule{}, err
		}
		r.Value, r.raw = canon, raw
	case "cidr":
		canon, raw, err := fwPrefixValue(v)
		if err != nil {
			return fwRule{}, err
		}
		r.Value, r.raw = canon, raw
	case "host":
		if strings.Contains(v, "://") || strings.ContainsAny(v, " \t/") {
			return fwRule{}, fmt.Errorf("host %q is not a host name: give just the name, like api.example.com", v)
		}
		if strings.TrimSuffix(v, ".") == "" {
			return fwRule{}, errors.New("host is empty")
		}
		r.Value = v
	case "port":
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return fwRule{}, fmt.Errorf("port %q is not a port number (1 to 65535)", v)
		}
		r.Value = strconv.Itoa(n)
		if port != nil && *port != n {
			return fwRule{}, fmt.Errorf("a port rule already names port %d, so port %d could never match", n, *port)
		}
		port = nil
	case "asn", "org":
		return fwRule{}, fmt.Errorf("match %q is not one this command sends; nothing was published. "+
			"The control plane takes it by the direct call: %s", m, fwDirectRules)
	default:
		return fwRule{}, fmt.Errorf("match must be ip, cidr, host or port (got %q)", match)
	}
	r.Port = port
	return r, nil
}

// gluedPortApplies is the control plane's condition for reading a glued port on a rule with an
// explicit match: always on a host rule, and on an ip or cidr rule when the destination is that
// kind (a slash is a cidr, an address an ip). No match given: the destination decides.
func gluedPortApplies(match, dest string) bool {
	switch match {
	case "", "host":
		return true
	case "cidr":
		return strings.Contains(dest, "/")
	case "ip":
		return !strings.Contains(dest, "/") && (fwIsAddr(dest) || fwAddressish(dest))
	}
	return false
}

// fwGluedPortValue reads the digits after a glued colon as the control plane does: 0 is any port
// (the rule is stored with no port), and anything over 65535 is refused, as the control plane
// answers 400 for it.
func fwGluedPortValue(v, digits string) (*int, error) {
	n, err := strconv.Atoi(digits)
	if err != nil || len(digits) > 6 {
		return nil, fmt.Errorf("value %q names port %s, which is not a port number (1 to 65535, or 0 for any port)", v, digits)
	}
	p, err := fwPortRange(n, digits)
	if err != nil {
		return nil, fmt.Errorf("value %q names port %s, which is not a port number (1 to 65535, or 0 for any port)", v, digits)
	}
	return p, nil
}

func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

// classifyFirewallValue reads a match from the value, as the control plane's shorthand does:
// a slash is a cidr, all digits a port, an address an ip, anything else a host.
func classifyFirewallValue(v string) string {
	switch {
	case strings.Contains(v, "://"):
		return "host" // a URL: the host rule's message says to give just the name
	case strings.Contains(v, "/"):
		return "cidr"
	case isDigits(v):
		return "port"
	case fwIsAddr(v):
		return "ip"
	}
	return "host"
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// gluedPort reads a destination glued to its port as the service does: "dest:port" with exactly one colon, or
// "[v6]:port". An unbracketed IPv6 literal is never split (RFC 5952 section 6). The port is
// returned as its digits; what they mean is fwGluedPortValue's to say.
func gluedPort(s string) (string, string, bool) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end > 1 && len(s) > end+2 && s[end+1] == ':' && isDigits(s[end+2:]) {
			return s[1:end], s[end+2:], true
		}
		return "", "", false
	}
	colon := strings.LastIndex(s, ":")
	if colon > 0 && colon < len(s)-1 && strings.Index(s, ":") == colon && isDigits(s[colon+1:]) {
		return s[:colon], s[colon+1:], true
	}
	return "", "", false
}

// fwIsAddr reports whether v is an address this client can read: strict, or IPv4 with
// zero-padded octets.
func fwIsAddr(v string) bool {
	_, ok := fwParseAddr(v)
	return ok
}

// fwParseAddr reads an address the way the control plane's parser does for the forms a person
// writes: Go's strict form, and dotted-quad IPv4 whose octets carry leading zeros
// (203.000.113.005, which the service reads as decimal). A zone is not read here, and a
// v4-mapped address stays mapped; callers that want one spelling unmap it.
func fwParseAddr(v string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Zone() != "" {
			return netip.Addr{}, false
		}
		return a, true
	}
	parts := strings.Split(v, ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	for i, p := range parts {
		if !isDigits(p) || len(p) > 8 {
			return netip.Addr{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 {
			return netip.Addr{}, false
		}
		b[i] = byte(n)
	}
	return netip.AddrFrom4(b), true
}

// fwAddressish reports whether v could be an address in some spelling the control plane's
// parser takes and this client does not (inet_aton forms, wildcards, a zone, a
// bracketed literal). Such a value is sent for the control plane to judge, never refused here.
func fwAddressish(v string) bool {
	if v == "" || strings.Contains(v, "://") {
		return false
	}
	for i, c := range v {
		if c == '%' {
			return !strings.ContainsFunc(v[i:], unicode.IsSpace)
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF.:/[]*-xX", c) {
			return false
		}
	}
	return true
}

// fwAddrValue reads an ip rule's value: canonical when this client can read it, sent as written
// (raw) when only the control plane can, refused when it is no address at all.
func fwAddrValue(v string) (string, bool, error) {
	if strings.Contains(v, "/") {
		return "", false, fmt.Errorf("ip %q is not a plain IP address (a range goes in a cidr rule)", v)
	}
	if a, ok := fwParseAddr(v); ok {
		return a.Unmap().String(), false, nil
	}
	if fwAddressish(v) {
		return v, true, nil
	}
	return "", false, fmt.Errorf("ip %q is not a plain IP address (a range goes in a cidr rule)", v)
}

// fwPrefixValue reads a cidr rule's value as the control plane does: an address with no length
// is the one address, host bits are cleared, a v4-mapped prefix folds to v4, and an IPv4 mask
// (10.0.0.0/255.0.0.0) is its length. A spelling only the control plane reads is sent as written.
func fwPrefixValue(v string) (string, bool, error) {
	bad := fmt.Errorf("cidr %q is not a valid prefix, like 10.0.0.0/8 or 2001:db8::/32", v)
	addrText, lenText, hasLen := strings.Cut(v, "/")
	a, ok := fwParseAddr(addrText)
	if !ok {
		if fwAddressish(v) {
			return v, true, nil
		}
		return "", false, bad
	}
	bits := a.BitLen()
	if hasLen {
		switch {
		case isDigits(lenText):
			n, err := strconv.Atoi(lenText)
			if err != nil || n > a.BitLen() {
				return "", false, bad
			}
			bits = n
		case a.Is4():
			mask, mok := fwParseAddr(lenText)
			n, contiguous := fwMaskBits(mask)
			if !mok || !mask.Is4() {
				return "", false, bad
			}
			if !contiguous {
				return v, true, nil // the control plane decides what a non-contiguous mask means
			}
			bits = n
		default:
			if fwAddressish(v) {
				return v, true, nil
			}
			return "", false, bad
		}
	}
	p := netip.PrefixFrom(a, bits)
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked().String(), false, nil
}

// fwMaskBits reads a dotted IPv4 mask as a prefix length, and whether it is contiguous.
func fwMaskBits(m netip.Addr) (int, bool) {
	if !m.Is4() {
		return 0, false
	}
	b := m.As4()
	x := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n := 0
	for n < 32 && x&(1<<(31-n)) != 0 {
		n++
	}
	if n < 32 && x<<n != 0 {
		return 0, false
	}
	return n, true
}

// parseFirewallPrefix reads a cidr this client can canonicalise, for comparing a read-back.
func parseFirewallPrefix(v string) (netip.Prefix, error) {
	canon, raw, err := fwPrefixValue(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	if raw {
		return netip.Prefix{}, fmt.Errorf("cidr %q is not in a form this client reads", v)
	}
	return netip.ParsePrefix(canon)
}

func fwRulesArg(rules []fwRule) []any {
	out := make([]any, len(rules))
	for i, r := range rules {
		m := map[string]any{"action": r.Action, "match": r.Match, "value": r.Value}
		if r.Port != nil {
			m["port"] = *r.Port
		}
		out[i] = m
	}
	return out
}

// compareFirewall compares the draft a with the read-back b: the same default,
// and the same rules in the same order, each compared by meaning (an address in any spelling, a host in any case or
// with a trailing dot). ok is false on any difference this client can see. A draft value sent
// raw, which only the control plane's parser can canonicalise, is confirmed only when the service
// stored it verbatim apart from case. Otherwise, when the rest of its rule matches and the stored value is an
// address or prefix of that kind, it is returned as unconfirmed (sent X, stored Y), never as a
// match.
func compareFirewall(a, b fwList) (ok bool, unconfirmed []fwUnconfirmed) {
	if a.Default != b.Default || len(a.Rules) != len(b.Rules) {
		return false, nil
	}
	for i := range a.Rules {
		if a.Rules[i].raw {
			if !fwRawShapeMatches(a.Rules[i], b.Rules[i]) {
				return false, nil
			}
			if strings.EqualFold(strings.TrimSpace(b.Rules[i].Value), a.Rules[i].Value) {
				continue // stored verbatim apart from case: what the service made of it is what was sent
			}
			unconfirmed = append(unconfirmed, fwUnconfirmed{Rule: i + 1, Match: a.Rules[i].Match,
				Sent: a.Rules[i].Value, Stored: strings.TrimSpace(b.Rules[i].Value)})
			continue
		}
		if fwRuleKey(a.Rules[i]) != fwRuleKey(b.Rules[i]) {
			return false, nil
		}
	}
	return true, unconfirmed
}

// fwRawShapeMatches: the same action, match and port, and a stored value of the right kind. The
// service stores a cidr that covers one address as the bare address, with no slash, so a cidr's
// stored value may be an address or a prefix.
func fwRawShapeMatches(sent, rb fwRule) bool {
	blank := func(r fwRule) fwRule { r.Value, r.raw = "", false; return r }
	if fwRuleKey(blank(sent)) != fwRuleKey(blank(rb)) {
		return false
	}
	v := strings.TrimSpace(rb.Value)
	_, addrErr := netip.ParseAddr(v)
	switch sent.Match {
	case "ip":
		return addrErr == nil
	case "cidr":
		_, prefixErr := netip.ParsePrefix(v)
		return addrErr == nil || prefixErr == nil
	}
	return false
}

func fwRuleKey(r fwRule) string {
	v := strings.TrimSpace(r.Value)
	switch r.Match {
	case "ip":
		if a, ok := fwParseAddr(v); ok {
			v = a.Unmap().String()
		}
	case "cidr":
		if p, err := parseFirewallPrefix(v); err == nil {
			v = p.String()
		}
	case "host":
		v = strings.TrimSuffix(strings.ToLower(v), ".")
	case "port":
		if n, err := strconv.Atoi(v); err == nil {
			v = strconv.Itoa(n)
		}
	}
	port := ""
	if r.Port != nil {
		port = strconv.Itoa(*r.Port)
	}
	act, _ := fwAction(r.Action)
	return act + "|" + r.Match + "|" + v + "|" + port
}
