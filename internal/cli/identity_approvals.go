// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// An account can ask for two people before an identity is taken down (the settings.approval.withdraw
// policy). The act then waits as a request until another key of the account approves it; any key of
// the account may cancel it. The plane holds the rule: it refuses an approval by the key that asked.

// approvalResult is the document approve and cancel print with --json.
type approvalResult struct {
	Action  string `json:"action"` // approve | cancel
	Request string `json:"request"`
	// Kind is the act the request was for, empty when it could not be read first.
	Kind  string `json:"kind,omitempty"`
	Agent string `json:"agent,omitempty"`
	// Address is set when the request named the agent by its address as well.
	Address string `json:"address,omitempty"`
	// RequestedBy and RequestedAt say which key asked, and when.
	RequestedBy string `json:"requested_by,omitempty"`
	RequestedAt string `json:"requested_at,omitempty"`
	// Status: approved (the act was made) | cancelled (nothing was changed) | failed
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// approvalActs says what approving each kind does, in the words the approver reads first.
var approvalActs = map[string]string{
	"withdraw":       "withdraw %s: its address, names and RDAP record stop answering",
	"restore":        "restore %s: its address, names and RDAP record answer again",
	"release":        "release %s for good: its address goes back and cannot be restored",
	"identity_erase": "release %s for good and erase what is stored about it",
	"status_revoke":  "mark %s revoked in the published status list",
	"erase":          "erase this whole account: every identity and its policy, for good",
	"approval_off":   "turn two-person approval off for this account",
}

func approvalAct(r client.ApprovalRequest) string {
	agent := "the identity"
	if r.Agent != "" {
		agent = client.Quoted(r.Agent)
		if r.Address != "" && r.Address != r.Agent {
			agent += " (address " + client.Quoted(r.Address) + ")"
		}
	}
	act, ok := approvalActs[r.Kind]
	if !ok {
		if r.Agent == "" {
			return fmt.Sprintf("do %s, an act this version does not know, and the list names no identity for it", client.Quoted(r.Kind))
		}
		return fmt.Sprintf("do %s on %s, an act this version does not know", client.Quoted(r.Kind), agent)
	}
	if strings.Contains(act, "%s") {
		return fmt.Sprintf(act, agent)
	}
	return act
}

// approvalAsked says who asked for a request and when.
func approvalAsked(r client.ApprovalRequest) string {
	key := "a key the list does not name"
	if r.RequestedBy != "" {
		key = "key " + client.Shown(r.RequestedBy)
	}
	at := "at a time the list does not give"
	if r.RequestedAt != "" {
		at = client.Shown(r.RequestedAt)
	}
	line := "asked " + at + " by " + key
	if r.ExpiresAt != "" {
		line += ", expires " + client.Shown(r.ExpiresAt)
	}
	return line
}

func newIdentityApprovalsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "List the acts waiting for a second key of this account, and approve or cancel one",
		Long: "When an account asks for two people before an identity is taken down, a withdraw, a restore,\n" +
			"a release or an erase waits as a request until another key of the account approves it. The\n" +
			"key that asked cannot approve its own request. A request nobody approves in a day expires,\n" +
			"and nothing has changed (admin:dns).\n\n" +
			"Approve first reads what the request would do and which key asked. When it cannot read that,\n" +
			"it approves nothing, with --yes too. An act this version does not know is approved only at the\n" +
			"question, never with --yes.\n\n" +
			"  whisper identity approvals                    the requests waiting\n" +
			"  whisper identity approvals approve {request}  make the act; it runs once\n" +
			"  whisper identity approvals cancel {request}   drop it; nothing is changed",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			reqs, err := pendingApprovals(c)
			if err != nil {
				return withdrawScopeHint(err)
			}
			if g.jsonOut {
				if reqs == nil {
					reqs = []client.ApprovalRequest{}
				}
				emitJSONValue(map[string]any{"approvals": reqs})
				return nil
			}
			out := cmd.OutOrStdout()
			if len(reqs) == 0 {
				fmt.Fprintln(out, "whisper: nothing is waiting for a second key")
				return nil
			}
			for _, r := range reqs {
				id := r.Request
				if !client.IsApprovalRequestID(id) {
					id = client.Quoted(id) + " (not a request id this version reads)"
				}
				fmt.Fprintf(out, "%s  %s\n    %s\n", id, approvalAct(r), approvalAsked(r))
			}
			return nil
		},
	}
	cmd.AddCommand(newApprovalDecideCmd("approve"), newApprovalDecideCmd("cancel"))
	return cmd
}

// pendingApprovals reads the requests waiting on the account.
func pendingApprovals(c *client.Client) ([]client.ApprovalRequest, error) {
	cx, cancel := ctx()
	defer cancel()
	env, err := c.Agents(cx, "revoke", map[string]any{"pending": true})
	if err != nil {
		return nil, err
	}
	if env == nil || !env.Ok {
		return nil, envelopeError(env) // a listing's rows are pending by nature, so only a failure is read here
	}
	// A row that cannot be read is not the same as no row, so the list is whole or it is an error.
	listing, err := env.Listing()
	if err != nil {
		return nil, err
	}
	reqs := client.ApprovalRequests(env)
	if len(reqs) != len(listing.Rows) {
		return nil, fmt.Errorf("the list of waiting requests came back in a form this version does not read")
	}
	return reqs, nil
}

// The codes of an approval refused here: the id is not one, or what it would do could not be read.
const (
	approvalCodeBadID     = "BAD_REQUEST_ID"
	approvalCodeUnread    = "APPROVALS_UNREAD"
	approvalCodeNotListed = "REQUEST_NOT_WAITING"
	approvalCodeAmbiguous = "REQUEST_AMBIGUOUS"
	approvalCodeUnknown   = "ACT_UNKNOWN"
)

// readApproval finds the one waiting request with this id. Its errors are the refusal of an approval:
// each says that nothing was approved and how to see the list.
func readApproval(c *client.Client, id string) (client.ApprovalRequest, error) {
	refuse := func(status int, code, format string, a ...any) error {
		return &client.ProblemError{Status: status, Type: localActionable, Title: code,
			Detail: "nothing was approved: " + fmt.Sprintf(format, a...) + ". To see what is waiting: whisper identity approvals"}
	}
	reqs, err := pendingApprovals(c)
	if err != nil {
		status, code := 503, approvalCodeUnread
		if pe, ok := client.AsProblem(err); ok {
			status, code = pe.Status, firstNonBlank(strings.TrimSpace(pe.Title), code)
		}
		return client.ApprovalRequest{}, refuse(status, code, "what %s would do could not be read (%s)", id, friendly(withdrawScopeHint(err)))
	}
	var found []client.ApprovalRequest
	for _, r := range reqs {
		if r.Request == id {
			found = append(found, r)
		}
	}
	switch {
	case len(found) == 0:
		return client.ApprovalRequest{}, refuse(404, approvalCodeNotListed, "%s is not among the requests waiting on this account", id)
	case len(found) > 1:
		return client.ApprovalRequest{}, refuse(409, approvalCodeAmbiguous, "%s is listed %d times, so which act it stands for is not clear", id, len(found))
	case found[0].Kind == "", found[0].Agent == "" && strings.Contains(approvalActs[found[0].Kind], "%s"):
		return client.ApprovalRequest{}, refuse(503, approvalCodeUnread, "the list does not say what %s would do, or to which identity", id)
	}
	return found[0], nil
}

func newApprovalDecideCmd(verb string) *cobra.Command {
	var yes bool
	short := "Approve a waiting request with this key: the act it names is made, once"
	if verb == "cancel" {
		short = "Cancel a waiting request: nothing is changed"
	}
	cmd := &cobra.Command{
		Use:   verb + " {request}",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc := approvalResult{Action: verb, Request: strings.ToLower(strings.TrimSpace(args[0]))}
			if !client.IsApprovalRequestID(doc.Request) {
				return failApproval(approvalResult{Action: verb}, approvalCodeBadID, usageErr(
					"%s takes a request id, wa_ and 20 hex digits; to see the ones waiting: whisper identity approvals", verb))
			}
			c, err := resolveClient(true, false)
			if err != nil {
				return err
			}
			// What is about to be decided, read first so a person approves the act and not an id. An approval
			// that cannot be read is refused here; a cancel changes nothing, so it goes on without it.
			r, rerr := readApproval(c, doc.Request)
			if rerr == nil {
				doc.Kind, doc.Agent, doc.Address, doc.RequestedBy, doc.RequestedAt = r.Kind, r.Agent, r.Address, r.RequestedBy, r.RequestedAt
			} else if verb == "approve" {
				return failApproval(doc, "", rerr)
			}
			if _, known := approvalActs[r.Kind]; verb == "approve" && !known && (yes || !isInteractive()) {
				return failApproval(doc, "", &client.ProblemError{Status: 409, Type: localActionable, Title: approvalCodeUnknown,
					Detail: fmt.Sprintf("nothing was approved: this version does not know the act %s, so it takes a person at the question. "+
						"Run this in a terminal without --yes, or update whisper first. To see what is waiting: whisper identity approvals",
						client.Quoted(r.Kind))})
			}
			if verb == "approve" && !yes {
				if !isInteractive() {
					return failApproval(doc, withdrawCodeConfirmationRequired, fmt.Errorf(
						"refusing to approve %s without confirmation in a non-interactive run - pass --yes", doc.Request))
				}
				fmt.Fprintf(os.Stderr, "whisper: approving %s will %s\nwhisper: %s\nwhisper: type the request to approve it: ",
					doc.Request, approvalAct(r), approvalAsked(r))
				if !confirm(doc.Request) {
					fmt.Fprintln(os.Stderr, "whisper: aborted - nothing approved, the request still waits")
					return nil
				}
			}
			cx, stop := ctx()
			defer stop()
			env, err := c.Agents(cx, "revoke", map[string]any{verb: doc.Request})
			if err == nil {
				err = envelopeError(env)
			}
			if err != nil {
				return failApproval(doc, "", withdrawScopeHint(err))
			}
			doc.Status = "approved"
			if verb == "cancel" {
				doc.Status = "cancelled"
			}
			if g.jsonOut {
				emitJSONValue(doc)
				return nil
			}
			out := cmd.OutOrStdout()
			switch {
			case verb == "cancel":
				fmt.Fprintf(out, "whisper: %s cancelled; nothing was changed\n", doc.Request)
			default:
				fmt.Fprintf(out, "whisper: %s approved: %s\n", doc.Request, approvalAct(r))
			}
			return nil
		},
	}
	if verb == "approve" {
		cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip the confirmation prompt")
	}
	return cmd
}

// failApproval prints the document with the plane's code and words under --json, and returns err.
func failApproval(doc approvalResult, code string, err error) error {
	if g.jsonOut {
		doc.Status, doc.Code = "failed", code
		doc.Message = strings.TrimPrefix(err.Error(), "whisper: ")
		if pe, ok := client.AsProblem(err); ok && strings.TrimSpace(pe.Title) != "" {
			doc.Code = strings.TrimSpace(pe.Title)
		}
		emitJSONValue(doc)
	}
	return err
}
