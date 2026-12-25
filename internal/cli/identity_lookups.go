// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// lookupsNotRecorded is the statement the Who checked view carries beside the feed: what this
// feed cannot tell anyone, so nobody reads more into it than it holds.
var lookupsNotRecorded = []string{
	"full source addresses: every source is cut to its /48 (IPv6) or /24 (IPv4) before it is stored",
	"who is behind a resolver: a lookup names the resolver that asked, not the person or program that asked it",
	"lookups answered from a cache: a resolver that already holds the record does not ask Whisper again",
	"where a web check came from: a check through the verify service, a token check, and a read of the registration record or identity document say what was checked and when, never from where",
	"checks made without Whisper: anyone can validate the published records from the DNS root on their own machine, and that never reaches Whisper",
}

// whoChecked is the grouped feed: one group per masked source, newest lookup first, and the same
// lookups rolled up by network.
type whoChecked struct {
	Address     string              `json:"address"`
	Since       string              `json:"since,omitempty"`
	Groups      []whoCheckedGroup   `json:"groups"`
	Networks    []whoCheckedNetwork `json:"networks"`
	NotRecorded []string            `json:"not_recorded"`
}

type whoCheckedGroup struct {
	Source string `json:"source"`
	sourceNetwork
	Lookups []whoCheckedLine `json:"lookups"`
}

// sourceNetwork is the network a source belongs to: its origin AS number and country. A part that
// is not known is absent from the JSON, never empty or zero.
type sourceNetwork struct {
	SrcASN client.ASNumber `json:"src_asn,omitempty"`
	SrcCC  string          `json:"src_cc,omitempty"`
}

// whoCheckedNetwork is one AS number and country: the sources in it and how many lookups they
// made. The entry with neither key holds the sources whose network is not known.
type whoCheckedNetwork struct {
	sourceNetwork
	Sources []string `json:"sources"`
	Lookups int      `json:"lookups"`
}

func networkOf(r client.IdentityLookup) sourceNetwork {
	return sourceNetwork{SrcASN: r.SrcASN, SrcCC: strings.ToUpper(strings.TrimSpace(r.SrcCC))}
}

type whoCheckedLine struct {
	Time       string `json:"time"`
	RecordType string `json:"record_type"`
	Via        string `json:"via"`
	Says       string `json:"says"`
}

func newIdentityLookupsCmd() *cobra.Command {
	var (
		agentFile string
		since     string
		follow    bool
	)
	cmd := &cobra.Command{
		Use:   "lookups [agent|address]",
		Short: "Who looked this identity up: resolvers that asked for its records, and RDAP reads",
		Long: "Read the public lookups feed for an identity: each time a resolver asked Whisper for one of\n" +
			"its records (the reverse name, the address, the key record) or someone read its RDAP\n" +
			"record, with the time and the source cut to its /48 or /24. With no argument it is this\n" +
			"computer's agent. The feed is keyless; a name or agent id needs a key to look up its address.\n" +
			"Checks through the verify service, token checks and identity document reads are rows too, with\n" +
			"no recorded source.\n\n" +
			"With --json each source carries its network's src_asn and src_cc where they are known, and\n" +
			"\"networks\" rolls the lookups up by them.\n\n" +
			"--follow keeps watching and prints each new check as it happens: from the live stream when\n" +
			"there is a key, else by reading the public feed every few seconds. With --json it writes one\n" +
			"JSON object per line: the snapshot, then a row per check.\n\n" +
			"  whisper identity lookups\n" +
			"  whisper identity lookups {address} --since -7d --json\n" +
			"  whisper identity lookups --follow",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := resolveClient(false, false)
			if err != nil {
				return err
			}
			target := ""
			if len(args) == 1 {
				target = strings.TrimSpace(args[0])
			}
			addr, err := selectedIdentityAddr(c, target, agentFile, "whisper identity lookups {address}")
			if err != nil {
				return err
			}
			cx, cancel := ctx()
			defer cancel()
			feed, err := c.IdentityLookups(cx, addr, since)
			if err != nil {
				return err
			}
			view := groupLookups(addr, since, feed.Lookups)
			if follow {
				return runLookupsFollow(cmd, c, addr, &view, feed.Lookups)
			}
			if g.jsonOut {
				emitJSONValue(view)
				return nil
			}
			printWhoChecked(cmd.OutOrStdout(), &view)
			return nil
		},
	}
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "override the agent file (default ~/.config/whisper/agent)")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "keep watching and show each new check within seconds (Ctrl-C to stop)")
	cmd.Flags().StringVar(&since, "since", "", "only lookups since then: -1h, -7d, an RFC 3339 time or epoch ms (default: the whole retained feed)")
	return cmd
}

// printWhoChecked is the human view: the groups, then what the feed does not record.
func printWhoChecked(out io.Writer, view *whoChecked) {
	if len(view.Groups) == 0 {
		fmt.Fprintf(out, "Nobody has looked up %s in the feed's window.\n", view.Address)
	}
	for _, grp := range view.Groups {
		fmt.Fprintf(out, "%s\n", grp.Source)
		for _, l := range grp.Lookups {
			fmt.Fprintf(out, "  %s  %s\n", l.Time, l.Says)
		}
	}
	fmt.Fprintln(out, "\nNot recorded:")
	for _, n := range view.NotRecorded {
		fmt.Fprintf(out, "  - %s\n", n)
	}
}

// selectedIdentityAddr is the address a no-argument identity verb works on: the selector given, or
// this computer's agent from the agent file. usage is the line to suggest when there is none.
func selectedIdentityAddr(c *client.Client, target, agentFile, usage string) (netip.Addr, error) {
	if target != "" {
		return identityAddress(c, target)
	}
	raw := strings.TrimSpace(client.ReadAgentFile(agentFile))
	if raw == "" {
		return netip.Addr{}, usageErr("no agent is selected on this computer, so there is no identity yet - run: whisper connect (or name one: %s)", usage)
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		return a, nil
	}
	// The agent file may hold a name or id: look it up like any selector.
	return identityAddress(c, raw)
}

// groupLookups groups the feed by masked source, groups ordered by their newest lookup and
// lookups newest first, each line worded as what happened rather than as a count. The networks
// are the groups rolled up by AS number and country, in the same order.
func groupLookups(addr netip.Addr, since string, rows []client.IdentityLookup) whoChecked {
	view := whoChecked{Address: addr.String(), Since: strings.TrimSpace(since), Groups: []whoCheckedGroup{},
		Networks: []whoCheckedNetwork{}, NotRecorded: lookupsNotRecorded}
	sorted := append([]client.IdentityLookup(nil), rows...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].TS > sorted[j].TS })
	index := map[string]int{}
	for _, r := range sorted {
		src := strings.TrimSpace(r.ClientSrc)
		if src == "" {
			src = noSource
		}
		i, ok := index[src]
		if !ok {
			i = len(view.Groups)
			index[src] = i
			view.Groups = append(view.Groups, whoCheckedGroup{Source: src, Lookups: []whoCheckedLine{}})
		}
		// One source is one network, so its newest row that names it names it for the group.
		if grp := &view.Groups[i]; src != noSource && grp.sourceNetwork == (sourceNetwork{}) {
			grp.sourceNetwork = networkOf(r)
		}
		view.Groups[i].Lookups = append(view.Groups[i].Lookups, lookupLine(src, r))
	}
	byNetwork := map[sourceNetwork]int{}
	for _, grp := range view.Groups {
		i, ok := byNetwork[grp.sourceNetwork]
		if !ok {
			i = len(view.Networks)
			byNetwork[grp.sourceNetwork] = i
			view.Networks = append(view.Networks, whoCheckedNetwork{sourceNetwork: grp.sourceNetwork})
		}
		view.Networks[i].Sources = append(view.Networks[i].Sources, grp.Source)
		view.Networks[i].Lookups += len(grp.Lookups)
	}
	return view
}

// noSource is the group a row with no recorded source falls in: every web check.
const noSource = "an unrecorded source"

// lookupVia is the surface a row arrived on, from its source token (and, for an older
// server's RDAP row, its type): dns, rdap, document, verify or token.
func lookupVia(r client.IdentityLookup) string {
	qt := strings.ToUpper(strings.TrimSpace(r.QType))
	switch strings.ToLower(strings.TrimSpace(r.Source)) {
	case "verify":
		return "verify"
	case "token-verify":
		return "token"
	case "rdap":
		if qt == "WELL-KNOWN" || qt == "DID" {
			return "document"
		}
		return "rdap"
	}
	if qt == "RDAP" {
		return "rdap"
	}
	return "dns"
}

// lookupLine words one lookup: "a resolver at X looked up this identity's key record". A
// web check has no recorded source, and the sentence says so rather than inventing one.
func lookupLine(src string, r client.IdentityLookup) whoCheckedLine {
	qt := strings.ToUpper(strings.TrimSpace(r.QType))
	via := lookupVia(r)
	line := whoCheckedLine{RecordType: qt, Via: via}
	if r.TS > 0 {
		line.Time = time.UnixMilli(r.TS).UTC().Format(time.RFC3339)
	}
	who := "a client at " + src
	where := ""
	if src == noSource {
		who, where = "a client", "; where from is not recorded"
	}
	switch via {
	case "rdap":
		line.Says = who + " read this identity's registration record (RDAP)" + where
		return line
	case "document":
		doc := "signed identity document"
		if qt == "DID" {
			doc = "did:web document"
		}
		line.Says = who + " fetched this identity's " + doc + where
		return line
	case "verify":
		line.Says = who + " checked this identity through the verify service" + where
		return line
	case "token":
		line.Says = who + " checked a workload token issued to this identity (" + tokenOutcome(r.RCode) + ")" + where
		return line
	}
	what := map[string]string{
		"PTR":  "reverse name (PTR)",
		"AAAA": "address (AAAA)",
		"A":    "address (A)",
		"TLSA": "key record (TLSA)",
	}[qt]
	if what == "" {
		what = qt + " record"
		if qt == "" {
			what = "records"
		}
	}
	line.Says = "a resolver at " + src + " looked up this identity's " + what
	return line
}

// tokenOutcome words a token check's outcome token: VALID, or the refusal reason.
func tokenOutcome(code string) string {
	switch c := strings.ToUpper(strings.TrimSpace(code)); c {
	case "VALID":
		return "it was valid"
	case "EXPIRED":
		return "it had expired"
	case "REVOKED":
		return "it was revoked"
	case "NOT_YET_VALID":
		return "it was not yet valid"
	case "":
		return "outcome not recorded"
	default:
		return "refused: " + strings.ToLower(strings.ReplaceAll(c, "_", " "))
	}
}
