// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// IdentityLookups is the public, keyless inbound feed for one address: who looked this agent
// up (GET <rdap>/ip/<addr>/lookups). Every source is already masked by the server to its /48
// (IPv6) or /24 (IPv4); the CLI never sees a full source address, so it can never show one.
type IdentityLookups struct {
	Object  string           `json:"object"`
	Address string           `json:"address"`
	Count   int              `json:"count"`
	Lookups []IdentityLookup `json:"lookups"`
}

// IdentityLookup is one row: when, which record type, the masked source, and which surface
// (the authoritative zone or RDAP) answered. Unknown columns are ignored; a missing one is "".
type IdentityLookup struct {
	TS        int64  `json:"ts"`
	QName     string `json:"qname"`
	QType     string `json:"qtype"`
	RCode     string `json:"rcode"`
	Source    string `json:"source"`
	ClientSrc string `json:"client_src"`
	// SrcASN and SrcCC are the network the masked source belongs to: its origin AS number and
	// two-letter country code. The server leaves out what it does not know: 0 and "".
	SrcASN ASNumber `json:"src_asn"`
	SrcCC  string   `json:"src_cc"`
}

// ASNumber is an AS number as the feed gives it. It reads 64500, "64500" and "AS64500"; anything
// else is 0, unknown, because a detail nobody can read must not cost the caller the whole feed.
type ASNumber uint32

// UnmarshalJSON implements json.Unmarshaler. It never fails.
func (a *ASNumber) UnmarshalJSON(b []byte) error {
	s := strings.ToUpper(strings.TrimSpace(strings.Trim(string(b), `"`)))
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "AS"), 10, 32)
	if err != nil {
		n = 0
	}
	*a = ASNumber(n)
	return nil
}

// IdentityLookups reads the feed for addr. since is passed through as the server takes it
// (epoch ms, RFC 3339, or relative like -7d); "" is the full retained feed. A 400 is the
// server refusing the address and comes back as a ProblemError with its own words.
func (c *Client) IdentityLookups(ctx context.Context, addr netip.Addr, since string) (*IdentityLookups, error) {
	base := strings.TrimRight(c.rdapURL, "/")
	u := base + "/ip/" + url.PathEscape(addr.String()) + "/lookups"
	if s := strings.TrimSpace(since); s != "" {
		u += "?since=" + url.QueryEscape(s)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	// Keyless: deliberately NO auth header (the feed is public, address-keyed only).
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the lookups feed is unreachable at %s: %w", base, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("reading the lookups feed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		detail := strings.TrimSpace(string(raw))
		if len(detail) > 300 {
			detail = detail[:300]
		}
		return nil, &ProblemError{Status: resp.StatusCode, Title: "lookups feed refused",
			Detail: fmt.Sprintf("the lookups feed answered HTTP %d: %s", resp.StatusCode, detail)}
	}
	var out IdentityLookups
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("the lookups feed returned a non-JSON body (HTTP %d) from %s", resp.StatusCode, base)
	}
	if out.Lookups == nil {
		out.Lookups = []IdentityLookup{}
	}
	return &out, nil
}
