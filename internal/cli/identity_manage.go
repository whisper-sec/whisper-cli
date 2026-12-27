// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/idkey"
	"github.com/whisper-sec/whisper-cli/internal/kel"
)

// identity_manage.go is Identity, Manage: mint, rename, release, a new
// identity and key rotation for THIS host's identity, each as one call the app runs, and each
// followed by a read of the control plane that says whether the account now shows what was asked.
//
// The app shows the consequence first and runs the verb only after the person agreed, so a verb
// that cannot be undone (release, new) refuses to act without --yes rather than asking on a
// terminal nobody sees. Every verb answers one document (schema 1) on stdout under --json, on
// failure as well, so the app reads the refusal in the service's own words instead of a bare exit
// status. Without --json the same facts are one line on stderr.

// manageSchema is the document's schema. A reader refuses a newer one rather than half read it.
const manageSchema = 1

// manageResult is the document every manage verb answers with.
type manageResult struct {
	Schema int    `json:"schema"`
	Action string `json:"action"` // mint, rename, release, new or rotate
	// Status: done (the change was made and the read-back shows it), unconfirmed (the write was
	// accepted but the read-back does not show it, or could not be made), unchanged (it was
	// already so, nothing was written) or refused (nothing was changed; code and message say why).
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Address string `json:"address,omitempty"`
	Name    string `json:"name,omitempty"`
	Agent   string `json:"agent,omitempty"`
	// Previous is the identity a new identity or a rename replaced: its address and name.
	PreviousAddress string `json:"previous_address,omitempty"`
	PreviousName    string `json:"previous_name,omitempty"`
	// Rotation is set for a rotation that was made.
	Rotation *manageRotation `json:"rotation,omitempty"`
	// ReadBack is the control plane read after the action, and Agrees whether it shows the action.
	ReadBack *manageReadBack `json:"read_back,omitempty"`
	Agrees   bool            `json:"agrees"`
	// PinCleared: a release removed this host's saved agent, because it named the released
	// identity, so nothing goes on presenting an address the account no longer holds.
	PinCleared bool `json:"pin_cleared,omitempty"`
}

// manageRotation is what a rotation moved, by key digest (TLSA 3 1 1 data).
type manageRotation struct {
	FromKey       string `json:"from_key"`
	ToKey         string `json:"to_key"`
	ServeNewAfter string `json:"serve_new_after,omitempty"`
}

// manageReadBack is what the control plane says about one identity, read after an action.
type manageReadBack struct {
	// Checked: the account answered. Not checked is never read as "absent".
	Checked bool   `json:"checked"`
	Present bool   `json:"present"`
	Address string `json:"address"`
	Agent   string `json:"agent,omitempty"`
	Label   string `json:"label,omitempty"`
	FQDN    string `json:"fqdn,omitempty"`
	// The key chain, for an identity that is present: hosted (Whisper holds the key, it never
	// rotates), committed or sealed, with the chain's last event.
	KeyChain string      `json:"key_chain,omitempty"`
	Head     *manageHead `json:"head,omitempty"`
	// History is the key history checked on this host against DNSSEC and the transparency log,
	// for a rotation: the same check `whisper identity verify` makes.
	History *historyVerdict `json:"history,omitempty"`
	Errors  []string        `json:"errors,omitempty"`
}

// manageHead is the chain's last event, as the history read back reports it.
type manageHead struct {
	Seq       int64  `json:"seq"`
	Kind      string `json:"kind"`
	KeyDigest string `json:"key_digest"`
	Proven    bool   `json:"proven"`
	Time      string `json:"time,omitempty"`
}

// Seams for tests: the bind enroll makes, and the DNSSEC check of a key history.
var (
	manageEnroll        = runEnroll
	manageVerifyHistory = verifyHistory
	// manageSessions is this host's live sessions, as a seam of its own so the manage verbs do
	// not lean on the background-service code's seam, which only the full tree carries.
	manageSessions = liveStatusSessions
)

func newIdentityMintCmd() *cobra.Command {
	var name string
	cmd := &cobra.Command{
		Use:   "mint",
		Short: "Give this host its Whisper identity, or say which one it already has",
		Long: "Gives this host a routable /128 identity and records it, as `whisper enroll` does, then reads\n" +
			"the account back to show it there. A host that already has an identity the account still\n" +
			"holds keeps it (status unchanged). One whose recorded identity the account no longer holds\n" +
			"gets a new one. --name is the name it is registered under; the default is this host's name.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return finishManage(runMint(strings.TrimSpace(name)))
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "the name to register the identity under (default: this host's name)")
	return cmd
}

func newIdentityRenameCmd() *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use:   "rename <new-name>",
		Short: "Give this host's identity a new name (its label, as RDAP and the account show it)",
		Long: "Changes the identity's label in the account, which RDAP and `whisper list` read, then reads\n" +
			"the account back to show the new name. The address and the keys do not change. Renaming to\n" +
			"the current name changes nothing. --agent names another of your identities.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return finishManage(runRename(target, args[0]))
		},
	}
	cmd.Flags().StringVar(&target, "agent", "", "the identity to rename: its address, id or name (default: this host's)")
	return cmd
}

func newIdentityReleaseCmd() *cobra.Command {
	var target string
	var yes bool
	cmd := &cobra.Command{
		Use:   "release",
		Short: "Give this host's identity back (IRREVERSIBLE): its address, name and records go",
		Long: "Releases the identity's /128: its address, its name and every record published for it are\n" +
			"withdrawn, and it cannot be taken back. The API key is not touched. It acts only with --yes,\n" +
			"because the consequence is meant to be read first. When this host's saved agent names the\n" +
			"released identity, the saved agent is removed. --agent names another of your identities.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return finishManage(runRelease(target, yes))
		},
	}
	cmd.Flags().StringVar(&target, "agent", "", "the identity to release: its address, id or name (default: this host's)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "release it; without this nothing is changed")
	return cmd
}

func newIdentityNewCmd() *cobra.Command {
	var name, target string
	var yes bool
	cmd := &cobra.Command{
		Use:   "new",
		Short: "Give this host a new identity under a new name; the old one stays until you release it",
		Long: "Mints a new identity for this host under --name and records it, so this host answers as the\n" +
			"new address from now on. The old identity is not released: it stays in the account, and\n" +
			"`whisper identity release --agent <old>` gives it back. It acts only with --yes. A key that\n" +
			"can hold only one identity answers unchanged, naming the release it needs first. A name\n" +
			"another of your identities already holds is refused: a new identity is never an existing one.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return finishManage(runNewIdentity(target, strings.TrimSpace(name), yes))
		},
	}
	cmd.Flags().StringVar(&target, "agent", "", "the identity this host answers as now, which the new one follows "+
		"(default: this host's; needed when this host answers as more than one)")
	cmd.Flags().StringVar(&name, "name", "", "the new identity's name (required)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "make the new identity; without this nothing is changed")
	return cmd
}

// hostCandidate is one record of which identity this host answers as, and where it was read.
type hostCandidate struct {
	source string // "live session", "saved agent" or "recorded bind"
	sel    string
}

// thisHostCandidates is every record of the identity this host answers as: each live session's
// address and the saved agent, else the recorded bind. More than one of them is not a choice
// this code makes on the person's behalf: thisHostIdentity refuses unless they all name one.
func thisHostCandidates() []hostCandidate {
	var out []hostCandidate
	for _, s := range manageSessions() {
		if a := strings.TrimSpace(s.Address); a != "" {
			out = append(out, hostCandidate{source: "live session", sel: a})
		}
	}
	if a := strings.TrimSpace(client.ReadAgentFile("")); a != "" {
		out = append(out, hostCandidate{source: "saved agent", sel: a})
	}
	if len(out) == 0 {
		if b, ok := client.ReadBoundFile(client.DefaultBoundFile()); ok && b.Addr.IsValid() {
			out = append(out, hostCandidate{source: "recorded bind", sel: b.Addr.String()})
		}
	}
	return out
}

// thisHostIdentity is the live identity this host answers as, resolved against the account's
// listing. found is false when this host records no identity at all. When the records name more
// than one identity (two live sessions, or a session and a saved agent that disagree) it
// refuses and lists the choices, because acting on the first one found could release or rotate
// an identity the person never meant.
func thisHostIdentity(live []liveAgent, verb string) (m liveAgent, found bool, err error) {
	cands := thisHostCandidates()
	if len(cands) == 0 {
		return liveAgent{}, false, nil
	}
	type pick struct {
		key, sel string
		m        liveAgent
		ok       bool
		sources  []string
	}
	var picks []*pick
	for _, c := range cands {
		key := c.sel
		hit, ok := matchLive(live, c.sel)
		if ok {
			key = hit.addr
		}
		if a, perr := netip.ParseAddr(key); perr == nil {
			key = a.String()
		}
		var p *pick
		for _, q := range picks {
			if q.key == key {
				p = q
			}
		}
		if p == nil {
			p = &pick{key: key, sel: c.sel, m: hit, ok: ok}
			picks = append(picks, p)
		}
		p.sources = append(p.sources, c.source)
	}
	if len(picks) > 1 {
		var choices []string
		for _, p := range picks {
			choices = append(choices, fmt.Sprintf("%s (%s)", agentFlagFor(verb, p.key), strings.Join(p.sources, ", ")))
		}
		return liveAgent{}, true, &client.ProblemError{Status: 409, Title: "AMBIGUOUS_IDENTITY",
			Detail: "this host answers as more than one identity, so nothing was changed; name the one you mean: " +
				strings.Join(choices, " or ")}
	}
	p := picks[0]
	if !p.ok {
		return liveAgent{}, true, &client.ProblemError{Status: 404, Title: "NOT_FOUND",
			Detail: fmt.Sprintf("this host's %s names %q, which your account no longer holds as a live identity; "+
				"`whisper list` shows the ones it does", p.sources[0], p.sel)}
	}
	return p.m, true, nil
}

// agentFlagFor is how a verb takes an explicit identity: rotate as its argument, the rest as --agent.
func agentFlagFor(verb, sel string) string {
	sel = pasteName(sel, "agent")
	if verb == "rotate" {
		return "whisper identity rotate " + sel
	}
	return "whisper identity " + verb + " --agent " + sel
}

// manageListing reads the account's live identities through the one call seam.
func manageListing(cx context.Context, c *client.Client) ([]liveAgent, error) {
	env, err := agentsCall(cx, c, "list", map[string]any{"kind": "agents"})
	if err != nil {
		return nil, err
	}
	res, err := env.Listing()
	if err != nil {
		return nil, err
	}
	return liveAgentsIn(res), nil
}

// matchLive is the live identity sel names: its address (in any spelling), its id or its label.
// An address or id wins over a label, and a label that names two identities names none.
func matchLive(live []liveAgent, sel string) (liveAgent, bool) {
	sel = strings.TrimSpace(sel)
	if sel == "" {
		return liveAgent{}, false
	}
	if a, err := netip.ParseAddr(sel); err == nil {
		for _, m := range live {
			if b, err := netip.ParseAddr(m.addr); err == nil && a == b {
				return m, true
			}
		}
		return liveAgent{}, false
	}
	bare := strings.TrimPrefix(strings.ToLower(sel), "agent-")
	for _, m := range live {
		if m.agent != "" && strings.TrimPrefix(strings.ToLower(m.agent), "agent-") == bare {
			return m, true
		}
	}
	var hit liveAgent
	n := 0
	for _, m := range live {
		if m.label != "" && strings.EqualFold(m.label, sel) {
			hit, n = m, n+1
		}
	}
	return hit, n == 1
}

// readBack reads the account (and, when asked, the key history) for addr after an action.
func readBack(cx context.Context, c *client.Client, addr string, withHistory bool) *manageReadBack {
	rb := &manageReadBack{Address: addr}
	live, err := manageListing(cx, c)
	if err != nil {
		rb.Errors = append(rb.Errors, "could not read the account: "+friendly(err))
		return rb
	}
	rb.Checked = true
	m, ok := matchLive(live, addr)
	if !ok {
		return rb
	}
	rb.Present, rb.Agent, rb.Label, rb.FQDN = true, m.agent, m.label, m.fqdn
	a, perr := netip.ParseAddr(m.addr)
	if perr != nil {
		return rb
	}
	pages, _, h, herr := readHistory(cx, c, a)
	if herr != nil {
		rb.Errors = append(rb.Errors, "could not read the key history: "+friendly(herr))
		return rb
	}
	rb.KeyChain = h.Chain
	if e, proven := lastProvenEvent(pages); e != nil {
		rb.Head = &manageHead{Seq: e.Sequence, Kind: string(e.Kind), KeyDigest: e.NewKey, Proven: proven}
		if e.EpochMillis > 0 {
			rb.Head.Time = time.UnixMilli(e.EpochMillis).UTC().Format(time.RFC3339)
		}
	}
	if withHistory && h.Chain != "hosted" && len(pages) > 0 {
		rb.History = manageVerifyHistory(cx, pages, a.String(), "")
	}
	return rb
}

// lastProvenEvent is the history's last event and whether its inclusion in the log is proven.
func lastProvenEvent(pages []*kel.Page) (*kel.Event, bool) {
	for i := len(pages) - 1; i >= 0; i-- {
		if n := len(pages[i].Events); n > 0 {
			be := pages[i].Events[n-1]
			return be.Event, be.Proven
		}
	}
	return nil, false
}

// refusedResult is a result for an action that changed nothing, in the service's own words.
func refusedResult(action string, err error) manageResult {
	r := manageResult{Schema: manageSchema, Action: action, Status: "refused", Message: friendly(err)}
	if pe, ok := client.AsProblem(err); ok {
		r.Code = problemCode(pe)
	}
	var ue *usageError
	if errors.As(err, &ue) && r.Code == "" {
		r.Code = "USAGE"
	}
	return r
}

// finishManage renders a result and returns the exit it asks for: 0 for done or unchanged with
// a read-back that agrees, non-zero otherwise, so a script and the app read the same verdict.
func finishManage(r manageResult, err error) error {
	if err != nil && r.Status == "" {
		r = refusedResult(r.Action, err)
	}
	if g.jsonOut {
		emitJSONValue(r)
	} else if !g.quiet {
		fmt.Fprintln(os.Stderr, manageLine(r))
	} else if r.Address != "" {
		fmt.Println(r.Address)
	}
	switch {
	case r.Status == "refused":
		if err == nil {
			err = errors.New(r.Message)
		}
		if isUsageError(err) {
			return err
		}
		return &exitCodeError{code: 1, msg: firstNonBlank(r.Message, err.Error())}
	case !r.Agrees:
		return &exitCodeError{code: 1, msg: "the account does not show the " + r.Action + " yet: " + readBackWords(r)}
	}
	return nil
}

// manageLine is the one human line for a result.
func manageLine(r manageResult) string {
	if r.Status == "refused" {
		return "whisper: " + r.Action + " refused: " + r.Message
	}
	status := r.Status
	if status == "unconfirmed" {
		status = "sent, not confirmed"
	}
	line := fmt.Sprintf("whisper: %s %s", r.Action, status)
	if r.Address != "" {
		line += " - " + r.Address
	}
	if r.Name != "" {
		line += " (" + r.Name + ")"
	}
	if r.Rotation != nil {
		line += ", key " + shortDigest(r.Rotation.ToKey)
	}
	if r.Message != "" {
		line += "; " + r.Message
	}
	return line + "; the account " + readBackWords(r)
}

func shortDigest(d string) string {
	if len(d) > 16 {
		return d[:16]
	}
	return d
}

// readBackWords says what the read-back showed.
func readBackWords(r manageResult) string {
	rb := r.ReadBack
	switch {
	case rb == nil:
		return "was not read"
	case !rb.Checked:
		return "could not be read: " + strings.Join(rb.Errors, "; ")
	case r.Agrees:
		return "shows it"
	case !rb.Present:
		return "does not hold " + rb.Address
	default:
		return "holds " + rb.Address + " as " + firstNonBlank(rb.Label, rb.Agent, "an unnamed identity")
	}
}

// --- mint ------------------------------------------------------------------------------------------

func runMint(name string) (manageResult, error) {
	r := manageResult{Schema: manageSchema, Action: "mint"}
	res, err := manageEnroll(name, false)
	if err != nil {
		return r, err
	}
	c, cerr := resolveClient(true, false)
	if cerr != nil {
		return r, cerr
	}
	cx, cancel := ctx()
	defer cancel()
	if res.already {
		// A recorded bind the account still holds is this host's identity; one it no longer holds
		// (released, revoked) is replaced, which is enroll --force's own rule.
		rb := readBack(cx, c, res.addr, false)
		if !rb.Checked {
			r.Status, r.Address, r.Name, r.Agent, r.ReadBack = "unchanged", res.addr, res.name, res.agent, rb
			return r, nil
		}
		if rb.Present {
			r.Status, r.Address, r.Name, r.Agent, r.ReadBack, r.Agrees = "unchanged", res.addr,
				firstNonBlank(rb.Label, res.name), firstNonBlank(rb.Agent, res.agent), rb, true
			return r, nil
		}
		r.PreviousAddress, r.PreviousName = res.addr, res.name
		if res, err = manageEnroll(name, true); err != nil {
			return r, err
		}
	}
	r.Status, r.Address, r.Name, r.Agent = "done", res.addr, res.name, res.agent
	r.ReadBack = readBack(cx, c, res.addr, false)
	r.Agrees = r.ReadBack.Present
	if r.ReadBack.Label != "" {
		r.Name = r.ReadBack.Label
	}
	unconfirmedIfNotShown(&r)
	return r, nil
}

// --- rename ----------------------------------------------------------------------------------------

func runRename(target, newName string) (manageResult, error) {
	r := manageResult{Schema: manageSchema, Action: "rename"}
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return r, usageErr("name the new name: whisper identity rename {new-name}")
	}
	c, err := resolveClient(true, false)
	if err != nil {
		return r, err
	}
	cx, cancel := ctx()
	defer cancel()
	cur, err := manageTarget(cx, c, target, "rename")
	if err != nil {
		return r, err
	}
	r.Address, r.Agent, r.PreviousName = cur.addr, cur.agent, cur.label
	env, err := agentsCall(cx, c, "rename", map[string]any{"address": cur.addr, "label": newName})
	if err == nil {
		err = envelopeError(env)
	}
	if err != nil {
		return refusedFor(r, err), nil
	}
	r.Status, r.Name = "done", newName
	if recs := env.Result.Records(); len(recs) > 0 && strings.EqualFold(field(recs[0], "status"), "unchanged") {
		r.Status = "unchanged"
	}
	r.ReadBack = readBack(cx, c, cur.addr, false)
	r.Agrees = r.ReadBack.Present && r.ReadBack.Label == newName
	unconfirmedIfNotShown(&r)
	return r, nil
}

// manageTarget is the live identity an action is about: the one named, or this host's. With
// none named, this host's records must agree on one identity (thisHostIdentity).
func manageTarget(cx context.Context, c *client.Client, target, verb string) (liveAgent, error) {
	sel := strings.TrimSpace(target)
	if sel == "" && len(thisHostCandidates()) == 0 {
		return liveAgent{}, &client.ProblemError{Status: 404, Title: "NO_IDENTITY",
			Detail: "this host has no identity yet; make one with: whisper identity mint"}
	}
	live, err := manageListing(cx, c)
	if err != nil {
		return liveAgent{}, &accountReadError{cause: err}
	}
	if sel == "" {
		m, _, herr := thisHostIdentity(live, verb)
		return m, herr
	}
	m, ok := matchLive(live, sel)
	if !ok {
		return liveAgent{}, &client.ProblemError{Status: 404, Title: "NOT_FOUND",
			Detail: fmt.Sprintf("your account holds no live identity %q; `whisper list` shows the ones it does", sel)}
	}
	return m, nil
}

// unconfirmedIfNotShown marks an accepted write the read-back does not show: it was sent, and
// it is not confirmed, which is never reported as done.
func unconfirmedIfNotShown(r *manageResult) {
	if r.Status == "done" && !r.Agrees {
		r.Status = "unconfirmed"
	}
}

// refusedFor keeps what is known about the target in a refusal.
func refusedFor(r manageResult, err error) manageResult {
	out := refusedResult(r.Action, err)
	out.Address, out.Agent, out.PreviousName = r.Address, r.Agent, r.PreviousName
	return out
}

// --- release ---------------------------------------------------------------------------------------

func runRelease(target string, yes bool) (manageResult, error) {
	r := manageResult{Schema: manageSchema, Action: "release"}
	if !yes {
		return r, usageErr("release is irreversible: nothing was changed. Run it again with --yes once you have read what it does")
	}
	c, err := resolveClient(true, false)
	if err != nil {
		return r, err
	}
	cx, cancel := ctx()
	defer cancel()
	cur, err := manageTarget(cx, c, target, "release")
	if err != nil {
		return r, err
	}
	r.Address, r.Agent, r.Name = cur.addr, cur.agent, cur.label
	env, err := agentsCall(cx, c, "identity", map[string]any{"release": true, "address": cur.addr})
	if err == nil {
		err = envelopeError(env)
	}
	if err != nil {
		return refusedFor(r, err), nil
	}
	r.Status = "done"
	r.ReadBack = readBack(cx, c, cur.addr, false)
	r.Agrees = r.ReadBack.Checked && !r.ReadBack.Present
	if r.Agrees {
		r.PinCleared = clearPinNaming(cur)
	}
	unconfirmedIfNotShown(&r)
	return r, nil
}

// clearPinNaming removes this host's saved agent when it names m, so nothing presents an
// address the account no longer holds. A pin that names another identity is a person's choice
// and stays.
func clearPinNaming(m liveAgent) bool {
	pin, err := client.ReadAgentFileChecked("")
	if err != nil || pin == "" {
		return false
	}
	if _, ok := matchLive([]liveAgent{m}, pin); !ok {
		return false
	}
	return client.SaveAgent("", "") == nil
}

// --- new identity (re-mint) -------------------------------------------------------------------------

func runNewIdentity(target, name string, yes bool) (manageResult, error) {
	r := manageResult{Schema: manageSchema, Action: "new"}
	if name == "" {
		return r, usageErr("a new identity needs a new name: whisper identity new --name {name} --yes")
	}
	if !yes {
		return r, usageErr("nothing was changed. Run it again with --yes once you have read what a new identity does")
	}
	c, err := resolveClient(true, false)
	if err != nil {
		return r, err
	}
	cx, cancel := ctx()
	defer cancel()
	live, lerr := manageListing(cx, c)
	if lerr != nil {
		return r, &accountReadError{cause: lerr}
	}
	var cur liveAgent
	var have bool
	if sel := strings.TrimSpace(target); sel != "" {
		if cur, have = matchLive(live, sel); !have {
			return r, &client.ProblemError{Status: 404, Title: "NOT_FOUND",
				Detail: fmt.Sprintf("your account holds no live identity %q; `whisper list` shows the ones it does", sel)}
		}
	} else if m, found, herr := thisHostIdentity(live, "new"); herr != nil {
		if pe, ok := client.AsProblem(herr); ok && pe.Title == "NOT_FOUND" {
			// a recorded identity the account no longer holds is no reason to refuse a new one
		} else {
			return refusedResult("new", herr), nil
		}
	} else if found {
		cur, have = m, true
	}
	if have {
		r.PreviousAddress, r.PreviousName = cur.addr, cur.label
		if strings.EqualFold(cur.label, name) {
			return refusedFor(r, &client.ProblemError{Status: 409, Title: "SAME_NAME", Detail: "this host's " +
				"identity is already called " + name + "; a new identity needs a name of its own"}), nil
		}
	}
	// A name another identity of the account already holds would be taken, not made: the bind
	// reuses an identity registered under its label, and this host would answer as it.
	// The predicate is the bind's own (registeredUnder): label, agent handle or the fqdn's first
	// label, so a renamed identity whose fqdn still carries the name is caught too.
	for _, m := range live {
		if registeredUnder(m, name) {
			return refusedFor(r, &client.ProblemError{Status: 409, Title: "NAME_TAKEN", Detail: fmt.Sprintf(
				"your account already has an identity called %s (%s), and a new identity is never an existing one; "+
					"choose a different name. To make this host answer as %s instead, release this host's identity "+
					"and run: whisper identity mint --name %s", name, m.addr, name, pasteName(name, "name"))}), nil
		}
	}
	res, err := manageEnroll(name, true)
	if err != nil {
		return r, err
	}
	r.Address, r.Name, r.Agent = res.addr, res.name, res.agent
	r.Status = "done"
	if same(res.addr, r.PreviousAddress) {
		// a key that holds one identity answers with the one it has
		r.Status = "unchanged"
		r.Message = "this key holds one identity, and this is it; release it first, then make the new one"
	} else if res.reused {
		r.Message = "an identity already registered under " + name + " was taken, not a fresh one"
	}
	r.ReadBack = readBack(cx, c, res.addr, false)
	r.Agrees = r.ReadBack.Present
	if r.ReadBack.Label != "" {
		r.Name = r.ReadBack.Label
	}
	unconfirmedIfNotShown(&r)
	return r, nil
}

func same(a, b string) bool {
	x, e1 := netip.ParseAddr(strings.TrimSpace(a))
	y, e2 := netip.ParseAddr(strings.TrimSpace(b))
	return e1 == nil && e2 == nil && x == y
}

// --- rotate, with its read-back ------------------------------------------------------------------

// runRotateReadBack makes one rotation of the identity at addr and reads it back: the account's
// key history must end in the rotation, naming the new key, and the history is checked on this
// host against DNSSEC and the transparency log. The chain before the rotation is kept by
// idkey (chain.go): the old key's move record and the next key's file are written once and
// never rewritten.
func runRotateReadBack(cx context.Context, c *client.Client, addr netip.Addr) manageResult {
	r := manageResult{Schema: manageSchema, Action: "rotate", Address: addr.String()}
	var from string
	if cur, err := idkey.Load(addr.String()); err == nil {
		from = cur.Digest()
	}
	res, next, err := rotateIdentity(cx, c, addr)
	if err != nil {
		return refusedFor(r, err)
	}
	r.Status = "done"
	if recs := res.Records(); len(recs) > 0 && strings.EqualFold(field(recs[0], "status"), "unchanged") {
		r.Status = "unchanged"
	}
	r.Rotation = &manageRotation{FromKey: from, ToKey: next.Digest()}
	if recs := res.Records(); len(recs) > 0 {
		if n, perr := strconv.ParseInt(field(recs[0], "serve_new_after"), 10, 64); perr == nil && n > 0 {
			r.Rotation.ServeNewAfter = time.UnixMilli(n).UTC().Format(time.RFC3339)
		}
	}
	r.ReadBack = readBack(cx, c, addr.String(), true)
	h := r.ReadBack.Head
	inHistory := h != nil && h.Kind == string(kel.ROT) && h.KeyDigest == next.Digest()
	// The account's word alone is not the proof a rotation asks for: the history must also check
	// out on this host against DNSSEC and the log before the rotation counts as confirmed.
	v := r.ReadBack.History
	r.Agrees = inHistory && v != nil && v.Verified
	if inHistory && !r.Agrees {
		why := "it was not checked"
		if v != nil {
			why = firstNonBlank(v.Reason, v.Failure, "it did not verify")
		}
		r.Message = "the key history ends in the rotation, but it is unverified on this host: " + why
	}
	unconfirmedIfNotShown(&r)
	return r
}
