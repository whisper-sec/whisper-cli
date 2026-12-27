// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/resolverprofile"
)

// tier2_envelope.go - the Tier-2 slice of the op:register / op:identity result envelope.
//
// The server appends two ADDITIVE columns to the register (agent + device) and identity results
// so Tier-2 (keep your own address, use Whisper DNS) can be wired without guessing:
//
//	doh_url - the keyed tenant DoH URL. Present only where the raw key rides the SAME
//	              envelope (the agent register mint; the device mint). op:identity honestly
//	              omits it ("") - the CLI already holds the caller's key and derives the URL
//	              itself when it needs one.
//	resolver_ip - the caller-tenant's dedicated :53 resolver /128 (the per-tenant op:resolver
//	              slot) when allocated, else "".
//	resolver_ips - when the server offers it, the full resolver address list, primary first
//	              (the primary and its failover). Absent from older servers; the CLI then
//	              uses resolver_ip alone, exactly as before.
//
// Both are FAIL-SOFT by contract: absent, empty, or malformed reads as "not available" and the
// consumer treats it as "not offered" (the resolver verb then fails soft or falls back) - never an
// error, never a fake value applied.

// tier2Endpoints is the decoded Tier-2 endpoint pair. The zero value means "nothing offered".
type tier2Endpoints struct {
	// DoHURL is the keyed tenant DoH URL ("" when the server could not honestly derive one).
	// It embeds a credential - treat it like the key itself (never log it).
	DoHURL string
	// ResolverIP is the dedicated per-tenant :53 resolver IP literal ("" when none allocated).
	ResolverIP string
	// ResolverIPs is the resolver address list, primary first, when the server sent
	// resolver_ips; otherwise just ResolverIP (or nil when there is none).
	ResolverIPs []string
}

// empty reports whether the server offered no Tier-2 endpoint at all (the fallback signal).
func (t tier2Endpoints) empty() bool { return t.DoHURL == "" && t.ResolverIP == "" }

// tier2FromRecord reads the Tier-2 fields from one column-keyed record of an op:register or
// op:identity result. Liberal in what it accepts (a missing column, a null cell, surrounding
// whitespace) and conservative in what it hands on: a doh_url that is not an https URL or a
// resolver_ip that is not a plain IP literal (resolverprofile.CheckValues) is dropped to ""
// (fail-soft to the DoH fallback) rather than propagated into an OS resolver profile. A nil record yields the zero value.
func tier2FromRecord(rec map[string]any) tier2Endpoints {
	if rec == nil {
		return tier2Endpoints{}
	}
	var out tier2Endpoints
	// DoH is HTTPS by definition (RFC 8484); anything else must never reach an OS DoH template.
	if v := strings.TrimSpace(field(rec, "doh_url")); v != "" {
		if u := substituteDoHKey(v, rec); resolverprofile.CheckValues([]string{u}, nil, nil) == nil {
			out.DoHURL = u
		}
	}
	// Only a parseable IP literal may become a nameserver line; canonical or not, pass the
	// server's own literal through unchanged (the server emits the canonical form).
	if v := strings.TrimSpace(field(rec, "resolver_ip")); v != "" {
		if resolverprofile.CheckValues(nil, []string{v}, nil) == nil {
			out.ResolverIP = v
		}
	}
	out.ResolverIPs = resolverIPList(rec, "resolver_ips", out.ResolverIP)
	if out.ResolverIP == "" && len(out.ResolverIPs) > 0 {
		out.ResolverIP = out.ResolverIPs[0]
	}
	return out
}

// resolverIPList reads a list-of-addresses column (resolver_ips, addresses): every
// entry must be a plain IP literal, blanks and repeats are dropped, order is kept. When
// the column is absent, empty or holds nothing usable, the single fallback address
// stands alone, so an older server that sends only the one address keeps working.
// A list whose first entry differs from a non-empty fallback is put back in the
// fallback's order: the single-address column names the primary.
func resolverIPList(rec map[string]any, col, fallback string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		if resolverprofile.CheckValues(nil, []string{s}, nil) != nil {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	if fallback != "" {
		add(fallback)
	}
	if raw, ok := rec[col].([]any); ok {
		for _, v := range raw {
			if s, ok := v.(string); ok {
				add(s)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// tier2FromResult reads the Tier-2 fields from the FIRST record of a result (the register and
// identity results are single-row). Nil result / no rows yields the zero value - never a panic.
func tier2FromResult(res *client.Result) tier2Endpoints {
	recs := res.Records()
	if len(recs) == 0 {
		return tier2Endpoints{}
	}
	return tier2FromRecord(recs[0])
}

// tier2FromEnvelope reads the Tier-2 fields from a full control-plane envelope, tolerating a
// nil / failed / resultless envelope (all yield the zero value). This is the one-call form a
// verb uses straight off client.Agents(cx, "register"|"identity", ...).
func tier2FromEnvelope(env *client.Envelope) tier2Endpoints {
	if env == nil || !env.Ok || env.Result == nil {
		return tier2Endpoints{}
	}
	return tier2FromResult(env.Result)
}

// dohKeyPlaceholder is what the control plane now emits where it used to interpolate the raw
// credential. The server stopped returning the secret twice under two names, only one of which
// announced itself; the URL still needs the key to work, so the substitution happens here,
// against the credential that rides in the SAME record.
const dohKeyPlaceholder = "{api_key}"

// substituteDoHKey fills the placeholder from the credential in the same record. The column is
// api_key on an agent mint and token on a device mint, so both are tried.
//
// If neither is present the placeholder is LEFT IN PLACE rather than papered over: a URL that
// visibly says {api_key} tells its reader what is missing, and one silently missing its key
// would be written into an OS resolver profile and fail later, somewhere with no explanation.
// A URL without the placeholder is returned untouched, so an older server keeps working.
func substituteDoHKey(url string, rec map[string]any) string {
	if !strings.Contains(url, dohKeyPlaceholder) {
		return url
	}
	for _, col := range []string{"api_key", "token"} {
		if k := strings.TrimSpace(field(rec, col)); k != "" {
			return strings.ReplaceAll(url, dohKeyPlaceholder, k)
		}
	}
	return url
}
