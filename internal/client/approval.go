// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ApprovalRequest is one act an account with two-person approval on has asked for and not yet
// made: it waits for a second key of the account.
type ApprovalRequest struct {
	Request string `json:"request"`
	// Kind is the act: withdraw, restore, release, identity_erase, status_revoke, erase or approval_off.
	Kind  string `json:"kind"`
	Agent string `json:"agent,omitempty"`
	// Address is set when the request named the agent by its address as well.
	Address     string `json:"address,omitempty"`
	Status      string `json:"status"`
	RequestedBy string `json:"requested_by,omitempty"`
	RequestedAt string `json:"requested_at,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	// Others is how many more requests the same reply carried, set by PendingApproval.
	Others int `json:"-"`
}

// StatusPendingApproval is what the plane calls a request nobody has decided yet.
const StatusPendingApproval = "pending_approval"

// CodePendingApproval is the title PendingApprovalError carries.
const CodePendingApproval = "PENDING_APPROVAL"

// ApprovalRequests reads the request rows of a reply. A row without a request id is not one.
func ApprovalRequests(env *Envelope) []ApprovalRequest {
	if env == nil || !env.Ok || env.Result == nil {
		return nil
	}
	var out []ApprovalRequest
	for _, row := range env.Result.Records() {
		get := func(k string) string {
			s, _ := row[k].(string)
			return strings.TrimSpace(s)
		}
		if get("request") == "" {
			continue
		}
		out = append(out, ApprovalRequest{Request: get("request"), Kind: get("action"), Agent: get("agent"), Address: get("address"),
			Status: strings.ToLower(get("status")), RequestedBy: get("requested_by"),
			RequestedAt: get("requested_at"), ExpiresAt: get("expires_at")})
	}
	return out
}

// PendingApproval reports whether the plane held an act for a second key instead of making it. The
// reply says ok, because the request was taken, so a caller that checks ok alone would report a
// change that has not happened. One waiting row is enough, whatever else the reply lists: the first is
// returned, and Others counts the rest.
func PendingApproval(env *Envelope) (ApprovalRequest, bool) {
	reqs := ApprovalRequests(env)
	for _, r := range reqs {
		if r.Status == StatusPendingApproval {
			r.Others = len(reqs) - 1
			return r, true
		}
	}
	return ApprovalRequest{}, false
}

// PendingApprovalError says so in words, as the problem every surface already knows how to show. A
// command is spelled out only for a request id of the form this version knows.
func PendingApprovalError(r ApprovalRequest) *ProblemError {
	until := ""
	if r.ExpiresAt != "" {
		until = " It expires at " + Shown(r.ExpiresAt) + "."
	}
	pe := &ProblemError{Status: 202, Title: CodePendingApproval}
	if !IsApprovalRequestID(r.Request) {
		pe.Detail = "nothing has changed yet: this account asks for two people, so this act waits for a second key. " +
			"Its request id is not in a form this version reads." + until + " To see what is waiting: whisper identity approvals"
		return pe
	}
	pe.Detail = fmt.Sprintf(
		"nothing has changed yet: this account asks for two people, so request %s waits for a second key. Someone "+
			"holding another key of the account runs: whisper identity approvals approve %s.%s To take it back: "+
			"whisper identity approvals cancel %s", r.Request, r.Request, until, r.Request)
	if r.Others > 0 {
		pe.Detail += fmt.Sprintf(". The answer names %d more; to see what is waiting: whisper identity approvals", r.Others)
	}
	return pe
}

var approvalRequestID = regexp.MustCompile(`^wa_[0-9a-f]{20}$`)

// IsApprovalRequestID reports whether s has the form of a request id: wa_ and 20 hex digits.
func IsApprovalRequestID(s string) bool { return approvalRequestID.MatchString(s) }

// Quoted writes a value from a reply in quotes, on one line, with every character that does not print
// spelled out. It is never cut: two long labels can differ only at their end.
func Quoted(s string) string { return strconv.Quote(s) }

// Shown is Quoted for a value that is normally one plain word, a time or a key id: such a word stays as
// it is, and anything else is quoted.
func Shown(s string) string {
	if s == "" {
		return Quoted(s)
	}
	for _, c := range s {
		if c < '!' || c > '~' || c == '"' || c == '\\' {
			return Quoted(s)
		}
	}
	return s
}
