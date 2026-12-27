// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// The kill switch: withdraw an identity in one guarded step,
// and take it back. Both verbs are op:revoke on the control plane, the reversible own-identity
// path: withdraw tears down the /128's forward and reverse records, its egress
// tokens and its RDAP answer; restore re-publishes them from the snapshot the withdraw kept.
//
// What guards the step is the caller's business. In a terminal it is the typed confirmation; in
// the app it is the presence check (Touch ID or the account password), run BEFORE the app spawns
// this command with --yes. The role gate is the plane's: op:revoke takes admin:dns, so a key
// without it is refused there, with the scope named.

// identityWithdrawal is the one document both verbs print with --json, and what --plan prints
// before anything is changed: the consequence first, then the act.
type identityWithdrawal struct {
	Action  string `json:"action"` // withdraw | restore
	Address string `json:"address,omitempty"`
	// Agent is the selector a restore was given when it was not an address (an id or a label).
	Agent string `json:"agent,omitempty"`
	// Status: planned | withdrawn | restored | already_live | nothing_to_withdraw | nothing_to_restore |
	// pending_approval | failed
	Status string `json:"status"`
	// Request and ExpiresAt are set when the account asks for two people: the act waits under this
	// id for a second key, and nothing has changed.
	Request   string `json:"request,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	// Reversible says whether a withdraw can be taken back with restore: true for this account's
	// own identity, false for an agent minted by op:register, null when the account listing did
	// not answer and nobody can say. A register agent's revoke is permanent by design.
	Reversible *bool    `json:"reversible"`
	Stops      []string `json:"stops,omitempty"`
	Stays      []string `json:"stays,omitempty"`
	FQDN       string   `json:"fqdn,omitempty"`
	// Next is what the plane says is still to do after a withdraw, in its own words. Most answers
	// have none.
	Next string `json:"next,omitempty"`
	// Code and Message carry the plane's refusal when Status is failed, so the app, which reads
	// only stdout, can say it in words (a missing scope, a reallocated address).
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// withdrawStops and withdrawStays are the consequence, said before the act: the user reads what
// stops and what stays before confirming a withdrawal. They live here, once, and the app shows them
// as the CLI printed them.
var withdrawStops = []string{
	"its address stops resolving: the name, the reverse name and the published keys are withdrawn",
	"RDAP answers 404 for the address, so a check of this identity fails",
	"traffic from the address no longer carries the identity, and its egress tokens are withdrawn",
}

func withdrawStays(reversible *bool) []string {
	stays := []string{
		"your account and its key keep working",
		"this computer keeps its own network connection and its own address",
	}
	switch {
	case reversible == nil:
		stays = append(stays, "whether Restore can bring it back could not be read just now; treat it as permanent")
	case *reversible:
		stays = append(stays, "Restore brings back the same address, name and keys for 90 days, though signatures made "+
			"before the withdraw may not check again")
	default:
		stays = append(stays, "nothing: this is an agent made by register, and its withdraw is permanent")
	}
	return stays
}

func newIdentityWithdrawCmd() *cobra.Command {
	var (
		agentFile       string
		yes, plan, perm bool
	)
	cmd := &cobra.Command{
		Use:   "withdraw [agent|address]",
		Short: "Withdraw an identity (the kill switch): its address, names and RDAP record stop answering",
		Long: "Withdraw an identity in one step: its /128 stops resolving, its reverse name and published\n" +
			"keys are withdrawn, RDAP answers 404 and its egress tokens are cut (op:revoke, admin:dns).\n" +
			"Your account and its key keep working. With no argument it is this computer's agent.\n\n" +
			"This account's own identity can be taken back with 'whisper identity restore'. An agent made\n" +
			"by 'whisper create' (op:register) cannot: its withdraw is permanent, and is refused here\n" +
			"unless --permanent says you mean it.\n\n" +
			"--plan prints what would stop and what stays, and changes nothing. Otherwise it confirms\n" +
			"unless --yes; a non-interactive run needs --yes.\n\n" +
			"  whisper identity withdraw --plan --json\n" +
			"  whisper identity withdraw {address} --yes",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := ""
			if len(args) == 1 {
				target = strings.TrimSpace(args[0])
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			addr, err := selectedIdentityAddr(c, target, agentFile, "whisper identity withdraw {address}")
			if err != nil {
				return failWithdrawalCode(identityWithdrawal{Action: "withdraw", Agent: target},
					withdrawCodeNoIdentity, err)
			}
			doc := identityWithdrawal{Action: "withdraw", Address: addr.String(), Status: "planned"}
			doc.Reversible = withdrawReversible(c, addr)
			doc.Stops = withdrawStops
			doc.Stays = withdrawStays(doc.Reversible)
			if plan {
				return printWithdrawal(cmd, doc)
			}
			if doc.Reversible != nil && !*doc.Reversible && !perm {
				return failWithdrawalCode(doc, withdrawCodePermanentUnconfirmed, &exitCodeError{code: 1, msg: fmt.Sprintf(
					"whisper: %s is an agent made by register, and its withdraw cannot be taken back. Nothing was "+
						"withdrawn. Pass --permanent if that is what you mean (or --plan to see what stops)", addr)})
			}
			// A destructive act never runs on a guess. When the listing did not answer, nobody can say
			// whether restore could take this back, so a run that cannot be asked (--yes, or no
			// terminal) is refused unless --permanent accepts the worst case. The terminal path below
			// asks: it prints "treat it as permanent" first, and the typed address is that consent.
			if doc.Reversible == nil && !perm && (yes || !isInteractive()) {
				return failWithdrawalCode(doc, withdrawCodeReversibilityUnknown, &exitCodeError{code: 1, msg: fmt.Sprintf(
					"whisper: could not read whether a withdraw of %s can be taken back (the account listing did "+
						"not answer). Nothing was withdrawn. Pass --permanent to withdraw it anyway, treating it as "+
						"permanent (or --plan to see what stops)", addr)})
			}
			if !yes {
				if !isInteractive() {
					return failWithdrawalCode(doc, withdrawCodeConfirmationRequired, fmt.Errorf(
						"refusing to withdraw %s without confirmation in a non-interactive run - pass --yes", addr))
				}
				printWithdrawalTerminal(os.Stderr, doc)
				fmt.Fprintf(os.Stderr, "whisper: type the address to withdraw it: ")
				if !confirm(addr.String()) {
					fmt.Fprintln(os.Stderr, "whisper: aborted - nothing withdrawn")
					return nil
				}
			}
			cx, cancel := ctx()
			defer cancel()
			env, err := c.Agents(cx, "revoke", map[string]any{"address": addr.String()})
			if client.RevokeMatchedNothing(env, err) {
				doc.Status = "nothing_to_withdraw"
				if g.jsonOut {
					emitJSONValue(doc)
				}
				return &exitCodeError{code: killExitNothingMatched, msg: fmt.Sprintf("whisper: nothing was withdrawn: "+
					"%s is not a live identity of this account (it was withdrawn already, or belongs to another)", addr)}
			}
			if r, held := client.PendingApproval(env); held && err == nil {
				return heldWithdrawal(doc, r)
			}
			if err == nil {
				err = envelopeError(env)
			}
			if err != nil {
				return failWithdrawal(doc, withdrawScopeHint(err))
			}
			doc.Status = "withdrawn"
			if recs := env.Result.Records(); len(recs) > 0 {
				doc.Next = client.NextStep(recs[0])
			}
			return printWithdrawal(cmd, doc)
		},
	}
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip the confirmation prompt")
	cmd.Flags().BoolVar(&plan, "plan", false, "print what would stop and what stays; change nothing")
	cmd.Flags().BoolVar(&perm, "permanent", false, "allow a withdraw that cannot be taken back (an agent made by register)")
	return cmd
}

func newIdentityRestoreCmd() *cobra.Command {
	var (
		agentFile string
		yes       bool
	)
	cmd := &cobra.Command{
		Use:   "restore [agent|address]",
		Short: "Take back a withdraw: the identity's address, names and RDAP record answer again",
		Long: "Reverse this account's withdraw of an identity (op:revoke reverse, admin:dns): the same /128,\n" +
			"name, reverse name and published keys are re-published from what the withdraw kept. It\n" +
			"works for 90 days after the withdraw, and never for an agent made by register. With no\n" +
			"argument it is this computer's agent. Confirms unless --yes; a non-interactive run needs --yes.\n\n" +
			"  whisper identity restore {address} --yes --json",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sel := ""
			if len(args) == 1 {
				sel = strings.TrimSpace(args[0])
			}
			if sel == "" {
				// A withdrawn identity is gone from the account listing, so nothing is looked up:
				// the agent file's address (or id) goes to the plane as written.
				sel = strings.TrimSpace(client.ReadAgentFile(agentFile))
			}
			doc := identityWithdrawal{Action: "restore", Status: "planned"}
			if sel == "" {
				return failWithdrawalCode(doc, withdrawCodeNoIdentity, usageErr(
					"no agent is selected on this computer - name the identity to restore: whisper identity restore {address}"))
			}
			a := map[string]any{"reverse": true}
			if addr, perr := netip.ParseAddr(sel); perr == nil && addr.Is6() {
				doc.Address = addr.String()
				a["address"] = addr.String()
			} else {
				doc.Agent = sel
				a["agent"] = sel
			}
			if !yes {
				if !isInteractive() {
					return failWithdrawalCode(doc, withdrawCodeConfirmationRequired, fmt.Errorf(
						"refusing to restore %s without confirmation in a non-interactive run - pass --yes", sel))
				}
				fmt.Fprintf(os.Stderr, "whisper: restore %s? its address, names and RDAP record answer again - type it to confirm: ", sel)
				if !confirm(sel) {
					fmt.Fprintln(os.Stderr, "whisper: aborted - nothing restored")
					return nil
				}
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			cx, cancel := ctx()
			defer cancel()
			env, err := c.Agents(cx, "revoke", a)
			if r, held := client.PendingApproval(env); held && err == nil {
				return heldWithdrawal(doc, r)
			}
			if err == nil {
				err = envelopeError(env)
			}
			if err != nil {
				pe, ok := client.AsProblem(err)
				code := ""
				if ok {
					code = strings.ToUpper(strings.TrimSpace(pe.Title))
				}
				switch code {
				case "ALREADY_REVERSED", "ALREADY_LIVE":
					// The state asked for holds: the identity answers. A verdict, never a fault.
					doc.Status = "already_live"
					return printWithdrawal(cmd, doc)
				case "NOTHING_TO_REVERSE":
					doc.Status = "nothing_to_restore"
					if g.jsonOut {
						emitJSONValue(doc)
					}
					return &exitCodeError{code: killExitNothingMatched, msg: "whisper: " + pe.Error()}
				}
				return failWithdrawal(doc, withdrawScopeHint(err))
			}
			doc.Status = "restored"
			if recs := env.Result.Records(); len(recs) > 0 {
				if v := field(recs[0], "address"); v != "" {
					doc.Address = v
				}
				doc.FQDN = trimDot(field(recs[0], "fqdn"))
			}
			t := true
			doc.Reversible = &t
			return printWithdrawal(cmd, doc)
		},
	}
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip the confirmation prompt")
	return cmd
}

// withdrawReversible predicts which op:revoke branch the plane will take for addr, the way
// the service decides it: the /128 is first resolved to an agent of this account, and when
// that agent is one made by register the revoke is permanent, whether or not the /128 is also
// filed among the account's own identities, as an older register agent's still is. Only an
// own identity that no register agent holds is revoked on the reversible path. So an address
// absent from kind:identities is revoked for good, and one present there is reversible unless
// a register row of kind:agents carries the same address. It returns nil when either listing
// did not answer.
func withdrawReversible(c *client.Client, addr netip.Addr) *bool {
	yes, no := true, false
	own, ok := listingHolds(c, "identities", addr, func(map[string]any) bool { return true })
	if !ok {
		return nil
	}
	if !own {
		return &no
	}
	registered, ok := listingHolds(c, "agents", addr, isRegisterAgentRow)
	if !ok {
		return nil
	}
	if registered {
		return &no
	}
	return &yes
}

// listingHolds reports whether a row of op:list {kind} that passes keep names addr (as its
// address or among its addresses). ok is false when the listing did not answer.
func listingHolds(c *client.Client, kind string, addr netip.Addr, keep func(map[string]any) bool) (held, ok bool) {
	cx, cancel := ctx()
	defer cancel()
	env, err := c.Agents(cx, "list", map[string]any{"kind": kind})
	if err != nil || env == nil || !env.Ok {
		return false, false
	}
	for _, rec := range env.Result.Records() {
		item := rec
		if m, isMap := rec["item"].(map[string]any); isMap {
			item = m
		}
		if !keep(item) {
			continue
		}
		cands := []string{field(item, "address", "addr128")}
		if list, isList := item["addresses"].([]any); isList {
			for _, v := range list {
				if s, isStr := v.(string); isStr {
					cands = append(cands, s)
				}
			}
		}
		for _, s := range cands {
			if a, perr := netip.ParseAddr(strings.TrimSpace(s)); perr == nil && a == addr {
				return true, true
			}
		}
	}
	return false, true
}

// isRegisterAgentRow tells a kind:agents row from the register roster apart from one of the
// account's own identities. The addresses list decides it: the plane gives it to a roster row
// only. The id cannot: a roster id is agent-a plus 16 hex, an own identity's is a plus the
// same 16, and a listing read with an agent's key spells its own rows agent-a as well.
func isRegisterAgentRow(item map[string]any) bool {
	_, roster := item["addresses"]
	return roster
}

// The codes a refusal made here, before anything is sent, carries under --json. The app reads
// stdout only, so every refusal is a document with a code, never only a line on stderr.
const (
	withdrawCodeNoIdentity           = "NO_IDENTITY"
	withdrawCodePermanentUnconfirmed = "PERMANENT_NOT_CONFIRMED"
	withdrawCodeReversibilityUnknown = "REVERSIBILITY_UNKNOWN"
	withdrawCodeConfirmationRequired = "CONFIRMATION_REQUIRED"
)

// heldWithdrawal reports an act that waits for a second key. It is a verdict and nothing has changed, so
// the exit code is the one a run that changed nothing gives, never 0.
func heldWithdrawal(doc identityWithdrawal, r client.ApprovalRequest) error {
	pe := client.PendingApprovalError(r)
	doc.Status, doc.Request, doc.ExpiresAt = client.StatusPendingApproval, r.Request, r.ExpiresAt
	doc.Message = pe.Detail
	if g.jsonOut {
		emitJSONValue(doc)
	}
	return &exitCodeError{code: killExitNothingMatched, msg: "whisper: " + pe.Detail}
}

// failWithdrawal prints the document with the plane's code and words when --json is on, and
// returns err either way, so the run still exits non-zero.
func failWithdrawal(doc identityWithdrawal, err error) error {
	return failWithdrawalCode(doc, "", err)
}

// failWithdrawalCode is failWithdrawal with the code to use when err is not the plane's
// problem (a refusal made here, before the act): the plane's own code wins when there is one.
func failWithdrawalCode(doc identityWithdrawal, code string, err error) error {
	if g.jsonOut {
		doc.Status = "failed"
		doc.Message = strings.TrimPrefix(err.Error(), "whisper: ")
		doc.Code = code
		if pe, ok := client.AsProblem(err); ok && strings.TrimSpace(pe.Title) != "" {
			doc.Code = strings.TrimSpace(pe.Title)
		}
		emitJSONValue(doc)
	}
	return err
}

// withdrawScopeHint names the scope when the plane refused for want of it: op:revoke takes
// admin:dns, which an owner key holds and an agent or device key does not.
func withdrawScopeHint(err error) error {
	pe, ok := client.AsProblem(err)
	if !ok || pe.Status != 403 || isApprovalRefusal(pe) {
		return err
	}
	return &client.ProblemError{Status: 403, Title: pe.Title, Detail: pe.Error() + " (withdraw and restore take the " +
		"admin:dns scope, which your account's own key holds; an agent's or a device's key does not)"}
}

func printWithdrawal(cmd *cobra.Command, doc identityWithdrawal) error {
	if g.jsonOut {
		emitJSONValue(doc)
		return nil
	}
	out := cmd.OutOrStdout()
	switch doc.Status {
	case "planned":
		printWithdrawalTerminal(out, doc)
	case "withdrawn":
		fmt.Fprintf(out, "whisper: %s withdrawn\n", doc.Address)
		if doc.Reversible != nil && *doc.Reversible {
			fmt.Fprintf(out, "whisper: to take it back: whisper identity restore %s\n", doc.Address)
		}
		if doc.Next != "" {
			fmt.Fprintf(out, "whisper: %s\n", doc.Next)
		}
	case "restored":
		fmt.Fprintf(out, "whisper: %s restored\n", firstNonBlank(doc.Address, doc.Agent))
	case "already_live":
		fmt.Fprintf(out, "whisper: %s already answers; nothing was changed\n", firstNonBlank(doc.Address, doc.Agent))
	}
	return nil
}

func printWithdrawalTerminal(out io.Writer, doc identityWithdrawal) {
	fmt.Fprintf(out, "Withdrawing %s:\n", doc.Address)
	fmt.Fprintln(out, "  stops:")
	for _, s := range doc.Stops {
		fmt.Fprintf(out, "    - %s\n", s)
	}
	fmt.Fprintln(out, "  stays:")
	for _, s := range doc.Stays {
		fmt.Fprintf(out, "    - %s\n", s)
	}
}
