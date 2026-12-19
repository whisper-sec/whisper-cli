// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/whale"
)

// panel_whalenet.go is the Whalenet half of the panel's machine surface: the read view the app
// draws under Rules, The network, and the question bar's one question.
//
// `whisper panel whalenet` is one JSON document: the policy in force (op:policy, the whale.acl.*
// cells), the fleet's nodes (op:list kind:'whale'), and the peers and ssh views of one node
// (op:list kind:'whale' view:'peers' and view:'ssh'). Every row is the op:list item exactly as
// the plane sent it, so the app's lists are the plane's reads and not a second rendering of
// them. The node defaults to this Mac's own; --node names another one of the fleet.
//
// `whisper panel whalenet ask <src> <dst>` is the question bar: "can A reach B on port P",
// answered by op:list view:'acltest', which is the compiled artifact the CONNECT path enforces.
// The app predicts nothing itself. It exits 0 for a deny as for an allow, because here a deny is
// an answer and not a failure; `whisper whale acl test` is the one that gates a deploy.
//
// Like `panel status`, both are JSON always and never fail on a leg: a read that could not be
// made lands in `errors` with the plane's own status and sentence, so the app can tell "no
// nodes" from "could not ask" and can say which permission a key is missing.

// panelWhalenetSchema is the document's version. The app refuses a schema it does not know
// rather than half reading it.
const panelWhalenetSchema = 1

type panelWhaleDoc struct {
	Schema      int    `json:"schema"`
	GeneratedAt string `json:"generated_at"`
	// Node is the /128 (or the name given with --node) the peers and ssh views were read for, and
	// NodeSource says where it came from: "this-mac", "flag", or "" when there is none.
	Node       string              `json:"node"`
	NodeSource string              `json:"node_source"`
	Policy     *whale.ACLSummary   `json:"policy"`
	Nodes      panelWhaleView      `json:"nodes"`
	Peers      panelWhaleView      `json:"peers"`
	SSH        panelWhaleView      `json:"ssh"`
	Errors     []panelWhaleReadErr `json:"errors"`
}

// panelWhaleView is one op:list whale read. Read is true only when the plane answered; State and
// Note come from the view's header row where it has one (peers and ssh do, nodes does not), and
// Header is that row whole. Rows are the remaining items, verbatim.
type panelWhaleView struct {
	Read   bool             `json:"read"`
	State  string           `json:"state,omitempty"`
	Note   string           `json:"note,omitempty"`
	Header map[string]any   `json:"header,omitempty"`
	Rows   []map[string]any `json:"rows"`
}

// panelWhaleReadErr is one read that could not be made: which leg, the status the plane gave (0
// when nothing answered at all), and its sentence.
type panelWhaleReadErr struct {
	Leg    string `json:"leg"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

type panelWhaleAsk struct {
	Schema      int                `json:"schema"`
	GeneratedAt string             `json:"generated_at"`
	Asked       panelWhaleAsked    `json:"asked"`
	Read        bool               `json:"read"`
	State       string             `json:"state,omitempty"`
	Note        string             `json:"note,omitempty"`
	Verdicts    []map[string]any   `json:"verdicts"`
	Error       *panelWhaleReadErr `json:"error,omitempty"`
}

type panelWhaleAsked struct {
	Src  string `json:"src"`
	Dst  string `json:"dst"`
	User string `json:"user,omitempty"`
}

// panelWhalenetSelf is this host's own node address: the live session first, then the agent
// file, exactly as `panel status` reads it. A package var so a test does not read the real home.
var panelWhalenetSelf = func() string {
	if live := liveStatusSessions(); len(live) > 0 && live[0].Address != "" {
		return live[0].Address
	}
	return client.ReadAgentFile("")
}

func newPanelWhalenetCmd() *cobra.Command {
	var node string
	cmd := &cobra.Command{
		Use:   "whalenet",
		Short: "One JSON document: the Whalenet policy, nodes, and one node's peers and ssh view",
		Long: "The Whalenet read view the app draws, read once and emitted as one JSON document\n" +
			"(schema 1): the ACL document in force, the fleet's nodes, and the peers and ssh\n" +
			"views of one node, each row exactly as op:list sent it.\n\n" +
			"  whisper panel whalenet                    the views, for this Mac's own node\n" +
			"  whisper panel whalenet --node db-01       the peers and ssh views of another node\n" +
			"  whisper panel whalenet ask studio-01 db-02:5432\n" +
			"                                            can one reach the other, and which grant decides\n\n" +
			"Always JSON, and it never fails on a leg: a read that could not be made is in\n" +
			"`errors` with the control plane's own status and sentence, so a missing permission\n" +
			"reads as one and never as an empty fleet.",
		Args: cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cx, cancel := ctx()
			defer cancel()
			emitJSONValue(buildPanelWhalenet(cx, node))
			return nil
		},
	}
	cmd.Flags().StringVar(&node, "node", "", "the node whose peers and ssh views to read (default: this Mac's)")
	cmd.AddCommand(newPanelWhalenetAskCmd())
	return cmd
}

func newPanelWhalenetAskCmd() *cobra.Command {
	var user string
	cmd := &cobra.Command{
		Use:   "ask <src> <dst>",
		Short: "Can one node reach another: the enforced answer and the grant that decides",
		Long: "Ask the compiled WhaleACL whether a source may reach a target, as one JSON\n" +
			"document. Both are in the document's own grammar: a node's name or /128, a tag or\n" +
			"a group for the source; the same with a port for the target.\n\n" +
			"  whisper panel whalenet ask studio-01 db-02:5432\n" +
			"  whisper panel whalenet ask tag:web '[2a04:2a01::5]:443'\n" +
			"  whisper panel whalenet ask group:sre tag:prod:22 --user root\n\n" +
			"The answer is the artifact the CONNECT path reads, asked a question; nothing is\n" +
			"changed. A deny exits 0 here, because it is an answer: `whisper whale acl test`\n" +
			"is the verb that exits 1 on a deny to gate a deploy.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			src, dst := strings.TrimSpace(args[0]), strings.TrimSpace(args[1])
			if src == "" || dst == "" {
				return usageErr("both a source and a target are needed, e.g. " +
					"`whisper panel whalenet ask studio-01 db-02:5432`")
			}
			cx, cancel := ctx()
			defer cancel()
			emitJSONValue(askPanelWhalenet(cx, src, dst, strings.TrimSpace(user)))
			return nil
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "ask about an ssh login as this local account too")
	return cmd
}

// panelWhaleClient builds the keyed client both documents read through. A host with no key gets
// a reason instead, worded for the app: every Whalenet read is your fleet's, so none is keyless.
func panelWhaleClient() (*client.Client, *panelWhaleReadErr) {
	c, err := resolveClient(false, false)
	if err != nil {
		return nil, readErrFrom("key", err)
	}
	if c == nil || c.Credential().IsZero() {
		return nil, &panelWhaleReadErr{Leg: "key", Status: 401,
			Detail: "this Mac is not signed in, and Whalenet is your fleet's: sign in to read it"}
	}
	return c, nil
}

func buildPanelWhalenet(cx context.Context, nodeFlag string) panelWhaleDoc {
	doc := panelWhaleDoc{
		Schema:      panelWhalenetSchema,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Nodes:       panelWhaleView{Rows: []map[string]any{}},
		Peers:       panelWhaleView{Rows: []map[string]any{}},
		SSH:         panelWhaleView{Rows: []map[string]any{}},
		Errors:      []panelWhaleReadErr{},
	}
	if n := strings.TrimSpace(nodeFlag); n != "" {
		doc.Node, doc.NodeSource = n, "flag"
	} else if self := strings.TrimSpace(panelWhalenetSelf()); self != "" {
		doc.Node, doc.NodeSource = self, "this-mac"
	}

	c, kerr := panelWhaleClient()
	if kerr != nil {
		doc.Errors = append(doc.Errors, *kerr)
		return doc
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	fail := func(e *panelWhaleReadErr) {
		if e != nil {
			mu.Lock()
			doc.Errors = append(doc.Errors, *e)
			mu.Unlock()
		}
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		// readWhaleACL refuses a reply with no listing, so "no policy published" is only ever
		// said on a read that happened.
		s, _, err := readWhaleACL(cx, c)
		if err != nil {
			fail(readErrFrom("policy", err))
			return
		}
		doc.Policy = &s
	}()
	go func() {
		defer wg.Done()
		v, e := readWhaleView(cx, c, "nodes", map[string]any{"kind": "whale"}, nil)
		doc.Nodes = v
		fail(e)
	}()
	if doc.Node == "" {
		// No node to read for is a state, not a fault: a Mac that has not joined has no peers.
		why := "this Mac holds no Whalenet node yet, so it has no peers or ssh view of its own; " +
			"pick one of your nodes to read its views"
		doc.Peers.State, doc.Peers.Note = "no_node", why
		doc.SSH.State, doc.SSH.Note = "no_node", why
	} else {
		wg.Add(2)
		go func() {
			defer wg.Done()
			v, e := readWhaleView(cx, c, "peers",
				map[string]any{"kind": "whale", "view": "peers", "node": doc.Node}, isPeersHeader)
			doc.Peers = v
			fail(e)
		}()
		go func() {
			defer wg.Done()
			v, e := readWhaleView(cx, c, "ssh",
				map[string]any{"kind": "whale", "view": "ssh", "node": doc.Node}, isStateHeader)
			doc.SSH = v
			fail(e)
		}()
	}
	wg.Wait()
	// The legs finish in any order; the app shows errors in a fixed one.
	order := map[string]int{"key": 0, "policy": 1, "nodes": 2, "peers": 3, "ssh": 4}
	for i := 1; i < len(doc.Errors); i++ {
		for j := i; j > 0 && order[doc.Errors[j].Leg] < order[doc.Errors[j-1].Leg]; j-- {
			doc.Errors[j], doc.Errors[j-1] = doc.Errors[j-1], doc.Errors[j]
		}
	}
	return doc
}

func askPanelWhalenet(cx context.Context, src, dst, user string) panelWhaleAsk {
	out := panelWhaleAsk{
		Schema:      panelWhalenetSchema,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Asked:       panelWhaleAsked{Src: src, Dst: dst, User: user},
		Verdicts:    []map[string]any{},
	}
	c, kerr := panelWhaleClient()
	if kerr != nil {
		out.Error = kerr
		return out
	}
	q := map[string]any{"kind": "whale", "view": "acltest", "src": src, "dst": dst}
	if user != "" {
		q["user"] = user
	}
	v, e := readWhaleView(cx, c, "ask", q, isStateHeader)
	out.Read, out.State, out.Note, out.Verdicts, out.Error = v.Read, v.State, v.Note, v.Rows, e
	return out
}

// isPeersHeader is the peer map's header: the one row with self:true.
func isPeersHeader(item map[string]any) bool {
	b, ok := item["self"].(bool)
	return ok && b
}

// isStateHeader is the header of the ssh and acltest views: the row that carries a string state.
// No data row of either view has one.
func isStateHeader(item map[string]any) bool {
	_, ok := item["state"].(string)
	return ok
}

// readWhaleView makes one op:list read and splits it into its header and its rows. The items are
// passed on as decoded, never re-keyed or re-typed: the app's lists are this read.
func readWhaleView(cx context.Context, c *client.Client, leg string, args map[string]any,
	isHeader func(map[string]any) bool) (panelWhaleView, *panelWhaleReadErr) {
	v := panelWhaleView{Rows: []map[string]any{}}
	env, err := c.Agents(cx, "list", args)
	if err != nil {
		return v, readErrFrom(leg, err)
	}
	// Listing is the one door for a failed envelope: an ok:false inside a 200 reply, and a reply
	// with no listing at all, are both "could not read", never an empty fleet.
	res, err := env.Listing()
	if err != nil {
		return v, readErrFrom(leg, err)
	}
	v.Read = true
	for _, rec := range res.Records() {
		item := rec
		if m, ok := rec["item"].(map[string]any); ok {
			item = m
		}
		if isHeader != nil && v.Header == nil && isHeader(item) {
			v.Header = item
			v.State = cellString(item["state"])
			v.Note = cellString(item["note"])
			continue
		}
		v.Rows = append(v.Rows, item)
	}
	return v, nil
}

// readErrFrom keeps the plane's own status and sentence. friendly() is for a terminal, and its
// rewrites would cost the app the words that name a missing grant.
func readErrFrom(leg string, err error) *panelWhaleReadErr {
	if pe, ok := client.AsProblem(err); ok {
		detail := strings.TrimSpace(pe.Detail)
		if detail == "" {
			detail = strings.TrimSpace(pe.Title)
		}
		if detail == "" {
			detail = pe.Error()
		}
		return &panelWhaleReadErr{Leg: leg, Status: pe.Status, Detail: terminalSafe(detail)}
	}
	if errors.Is(err, client.ErrNoListing) {
		return &panelWhaleReadErr{Leg: leg, Status: 502,
			Detail: "the control plane answered without a listing, so this view could not be read"}
	}
	return &panelWhaleReadErr{Leg: leg, Detail: terminalSafe(friendly(err))}
}
