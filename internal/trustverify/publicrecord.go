// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// The public record of an identity: what anyone can check about a
// name, each part with the state this machine computed for it. Nothing here is taken from the
// service on trust: every DNS record is validated from the IANA root in process, the RDAP
// object is compared with what DNSSEC proved, the transparency feed and the checkpoint are
// verified with stock crypto, and the ledger's claim and its witness count are the live
// /checkpoint reply's own, never a sentence written here.

// PublicRecordSchema is the version of the PublicRecord document. A reader refuses a newer one.
const PublicRecordSchema = 1

// The states one part of the record can be in.
const (
	// RecordValidated: present, and proven here (DNSSEC from the root, or a verified signature).
	RecordValidated = "validated"
	// RecordAbsent: DNSSEC proves nothing of this kind is published (a signed denial).
	RecordAbsent = "absent"
	// RecordFailed: an answer came back and did not prove out. A fraud signal, or a broken zone.
	RecordFailed = "failed"
	// RecordUnchecked: could not be asked (network, no proven name). Neither proof nor fraud.
	RecordUnchecked = "unchecked"
	// RecordUnanchored: the checkpoint only. Its signature verified, but under the key the same
	// server publishes at /checkpoint/key, because DNSSEC anchored no ledger key. That shows the
	// note is intact, not that it is the ledger's, so it is never reported as validated.
	RecordUnanchored = "unanchored"
)

// SMIMELocalPart is the mailbox local-part the service publishes an identity's SMIMEA under:
// agent@<fqdn>.
const SMIMELocalPart = "agent"

// CheckpointClaimHeader is the response header in which the ledger states its own claim about
// the note it serves.
const CheckpointClaimHeader = "X-Whisper-Ledger-Claim"

// PublicRecord is the document `whisper identity record --json` prints.
type PublicRecord struct {
	Schema    int    `json:"schema"`
	Target    string `json:"target"`
	Address   string `json:"address"`
	FQDN      string `json:"fqdn"`
	CheckedAt string `json:"checked_at"`
	// Resolver is the resolver the records were fetched through. Validation is local; the
	// resolver is only the transport, named so a reader can repeat the lookup through it.
	Resolver     string             `json:"resolver"`
	Name         NameProof          `json:"name"`
	Records      []PublishedRecord  `json:"records"`
	RDAP         RDAPRecord         `json:"rdap"`
	Transparency TransparencyRecord `json:"transparency"`
	Checkpoint   CheckpointRead     `json:"checkpoint"`
}

// NameProof is the address and name proven to name each other (PTR and AAAA, both validated).
type NameProof struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// PublishedRecord is one published key record and the validation state computed for it.
type PublishedRecord struct {
	// Kind is one of dane, smime, openpgp, ssh, agent_key.
	Kind  string `json:"kind"`
	Owner string `json:"owner"`
	Type  string `json:"type"`
	State string `json:"state"`
	// Values is the RDATA of each record, in presentation form, sorted. Hex is lowercase and
	// base64 carries no spaces, so a reader comparing with another tool's output strips the
	// whitespace that tool inserts and compares hex without regard to case.
	Values []string `json:"values"`
	// TTLSeconds is the original TTL the zone signed (for an absence, how long it may be cached).
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
	Detail     string `json:"detail"`
}

// RDAPRecord is the RDAP object of the address and of the name, compared with what DNSSEC proved.
type RDAPRecord struct {
	URL        string   `json:"url"`
	DomainURL  string   `json:"domain_url,omitempty"`
	State      string   `json:"state"`
	Handle     string   `json:"handle,omitempty"`
	Name       string   `json:"name,omitempty"`
	Status     []string `json:"status,omitempty"`
	Registered string   `json:"registered,omitempty"`
	Detail     string   `json:"detail"`
}

// TransparencyEvent is one entry of the identity's issuance and revocation chain.
type TransparencyEvent struct {
	Action string `json:"action"`
	Time   string `json:"time"`
	Agent  string `json:"agent,omitempty"`
	// FromAtLeastLogStart marks an issuance older than the log: the log began after it.
	FromAtLeastLogStart bool `json:"from_at_least_log_start,omitempty"`
}

// TransparencyRecord is the identity's chain in the transparency feed and its inclusion in the
// ledger. Events are listed only from a feed whose hash chain and root signature verified.
type TransparencyRecord struct {
	URL    string              `json:"url"`
	State  string              `json:"state"`
	Detail string              `json:"detail"`
	Events []TransparencyEvent `json:"events"`
	// Inclusion is the state of the RFC 6962 proofs of this identity's leaves in the ledger.
	Inclusion       string `json:"inclusion"`
	IncludedLeaves  int    `json:"included_leaves"`
	TreeSize        uint64 `json:"tree_size,omitempty"`
	TrustLevel      string `json:"trust_level,omitempty"`
	SigningKeyFound string `json:"signing_key,omitempty"`
}

// CheckpointRead is the live /checkpoint reply: the note, its signature verified here, the
// claim the ledger states in its own words, and how many witnesses cosigned the note.
type CheckpointRead struct {
	URL       string `json:"url"`
	State     string `json:"state"`
	Origin    string `json:"origin,omitempty"`
	TreeSize  uint64 `json:"tree_size,omitempty"`
	Root      string `json:"root_sha256,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	KeyAnchor string `json:"key_anchor,omitempty"`
	// Claim is the X-Whisper-Ledger-Claim header of the reply, verbatim. Empty when the ledger
	// made no claim; a reader then shows none rather than one of its own.
	Claim string `json:"claim"`
	// Cosigners is the number of witness cosignature lines on the served note.
	Cosigners int `json:"cosigners"`
	// CosignersVerified is how many distinct independent witnesses of the published witness
	// policy have a fresh cosignature on the note that verified here.
	CosignersVerified int    `json:"cosigners_verified"`
	Detail            string `json:"detail"`
}

// HeaderFetcher is a Fetcher that also returns the response headers. The production fetcher is
// one; the checkpoint read needs it for the claim header.
type HeaderFetcher interface {
	GetHeaders(ctx context.Context, url string) (body []byte, status int, header http.Header, err error)
}

// ReadPublicRecord reads and checks the public record of target, an address or a name. It
// returns an error only for a caller-side problem; every outcome, failures included, is in the
// record.
func ReadPublicRecord(ctx context.Context, target string, opts Options) (*PublicRecord, error) {
	target = strings.TrimSuffix(strings.TrimSpace(target), ".")
	if target == "" {
		return nil, fmt.Errorf("trustverify: empty target (need a /128 address or an identity name)")
	}
	fillDefaults(&opts)
	res := &transportResolver{inner: opts.Resolver}
	v := NewValidator(res, opts.RootAnchors, opts.Now)
	rec := &PublicRecord{
		Schema:    PublicRecordSchema,
		Target:    target,
		CheckedAt: opts.Now.UTC().Format(time.RFC3339),
		Resolver:  resolverName(opts),
		Records:   []PublishedRecord{},
	}

	addr, fqdn, err := v.proveIdentity(ctx, target)
	if addr.IsValid() {
		rec.Address = addr.String()
	}
	rec.FQDN = trimDot(fqdn)
	if err != nil {
		// The state is the error's own: proveIdentity wraps with %w, so a lookup that brought
		// nothing back reaches stateOf as a fetchError. A lookup that failed elsewhere during the
		// proof says nothing about why this one did.
		rec.Name = NameProof{State: stateOf(err), Detail: err.Error()}
	} else {
		rec.Name = NameProof{State: RecordValidated, Detail: fmt.Sprintf(
			"the PTR of %s names %s and its AAAA holds the address again, both validated from the root",
			addr, trimDot(fqdn))}
	}

	if rec.FQDN != "" {
		rec.Records = readPublishedRecords(ctx, v, dns.Fqdn(rec.FQDN))
	}

	base := strings.TrimRight(opts.RDAPBase, "/")
	rec.RDAP = readRDAP(ctx, opts.Fetcher, base, rec.Address, rec.FQDN, err == nil)

	var dnsKeys *DNSAnchoredKeys
	var keysNote string
	dnsKeys, keysNote = fetchDNSAnchoredKeys(ctx, v, opts.KeyAnchorZone)
	var anchor ledgerAnchor
	if dnsKeys == nil || len(dnsKeys.Ledger) == 0 {
		anchor = readLedgerAnchor(ctx, v, opts.KeyAnchorZone)
	}
	rec.Transparency = readTransparencyRecord(ctx, opts, base, rec.Address, dnsKeys, keysNote, anchor)
	rec.Checkpoint = readCheckpoint(ctx, opts.Fetcher, base, dnsKeys, anchor, opts.Now)
	return rec, nil
}

// resolverName names the resolver the lookups went through, for the reader to repeat them.
func resolverName(opts Options) string {
	if s := strings.TrimSpace(opts.ResolverAddr); s != "" {
		return s
	}
	if nr, ok := opts.Resolver.(*netResolver); ok && len(nr.servers) > 0 {
		return strings.Join(nr.servers, " ")
	}
	return "system"
}

// fetchError is a lookup that brought back nothing to validate: the resolver could not be
// reached, timed out, or answered SERVFAIL, REFUSED, FORMERR or NOTIMP. The queries go out with
// CD=1, so a validating upstream hands over even the records it holds bogus and the validator
// here judges them; only an upstream that ignores CD turns a bogus answer into a SERVFAIL, and
// then there is nothing here to judge. FORMERR and NOTIMP say the resolver could not take or
// serve the query: a statement about the resolver, not about the name, which a different
// resolver could still prove, so they are unchecked and never failed.
//
// An NXDOMAIN is not one: it is an answer about the name. Where a record must be present
// (ValidateRRSet, the name proof's PTR and AAAA) it reads as no record and the proof fails; the
// NSEC or NSEC3 that would prove the absence is not checked there, so that failure says the
// record was not proven, not that its absence was. Where an absence is a valid outcome
// (validateOrDeny, the published records) it counts only once a signed denial proves it.
type fetchError struct{ err error }

func (e *fetchError) Error() string { return e.err.Error() }
func (e *fetchError) Unwrap() error { return e.err }

// transportResolver marks every lookup that brought nothing back as a fetchError, so a state is
// decided by the error's type and not by its wording or by how many lookups failed.
type transportResolver struct {
	inner Resolver
}

func (r *transportResolver) Query(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	msg, err := r.inner.Query(ctx, name, qtype)
	switch {
	case err != nil:
		return nil, &fetchError{err: err}
	case msg == nil:
		return nil, &fetchError{err: fmt.Errorf("no response")}
	case msg.Rcode == dns.RcodeServerFailure || msg.Rcode == dns.RcodeRefused ||
		msg.Rcode == dns.RcodeFormatError || msg.Rcode == dns.RcodeNotImplemented:
		return nil, &fetchError{err: fmt.Errorf("the resolver answered %s, with nothing to validate",
			dns.RcodeToString[msg.Rcode])}
	}
	return msg, nil
}

// stateOf maps a validation error to a state: a lookup that brought nothing back is unchecked;
// an answer that arrived and did not prove out is failed.
func stateOf(err error) string {
	if err == nil {
		return RecordValidated
	}
	var fe *fetchError
	if errors.As(err, &fe) {
		return RecordUnchecked
	}
	return RecordFailed
}

// recordKinds is every key record an identity publishes, in the order the card lists them.
func recordKinds(fqdn string) []struct {
	kind  string
	owner string
	qtype uint16
} {
	smimea, _ := SMIMEAOwner(SMIMELocalPart + "@" + fqdn)
	return []struct {
		kind  string
		owner string
		qtype uint16
	}{
		{"dane", tlsaPrefix + fqdn, dns.TypeTLSA},
		{"smime", smimea, dns.TypeSMIMEA},
		{"openpgp", openpgpPrefix + fqdn, dns.TypeOPENPGPKEY},
		{"ssh", fqdn, dns.TypeSSHFP},
		{"agent_key", AgentKeyLabel + "." + fqdn, dns.TypeTXT},
	}
}

func readPublishedRecords(ctx context.Context, v *Validator, fqdn string) []PublishedRecord {
	var out []PublishedRecord
	for _, k := range recordKinds(fqdn) {
		r := PublishedRecord{Kind: k.kind, Owner: trimDot(k.owner), Type: dns.TypeToString[k.qtype], Values: []string{}}
		p, err := v.validateOrDeny(ctx, v.res.Query, k.owner, k.qtype)
		switch {
		case err != nil:
			r.State, r.Detail = stateOf(err), err.Error()
		case p.absent:
			r.State = RecordAbsent
			r.TTLSeconds = int(p.ttl / time.Second)
			r.Detail = fmt.Sprintf("no %s is published at %s; a signed denial proves it", r.Type, r.Owner)
		case len(p.rrs) > maxServedPerKind:
			r.State = RecordFailed
			r.Detail = fmt.Sprintf("%s %s holds %d records, more than %d", r.Type, r.Owner, len(p.rrs), maxServedPerKind)
		default:
			r.State = RecordValidated
			r.TTLSeconds = int(p.ttl / time.Second)
			for _, rr := range p.rrs {
				r.Values = append(r.Values, rdataText(rr))
			}
			sort.Strings(r.Values)
			signer := ""
			if p.sig != nil {
				signer = trimDot(p.sig.SignerName)
			}
			r.Detail = fmt.Sprintf("%d %s record(s) at %s, validated from the root (signed by %s)",
				len(p.rrs), r.Type, r.Owner, signer)
		}
		out = append(out, r)
	}
	return out
}

// rdataText is the RDATA of rr in presentation form: the record's text after its header, with
// hex in lowercase and base64 in one piece.
func rdataText(rr dns.RR) string {
	switch r := rr.(type) {
	case *dns.TLSA:
		return fmt.Sprintf("%d %d %d %s", r.Usage, r.Selector, r.MatchingType, strings.ToLower(r.Certificate))
	case *dns.SMIMEA:
		return fmt.Sprintf("%d %d %d %s", r.Usage, r.Selector, r.MatchingType, strings.ToLower(r.Certificate))
	case *dns.SSHFP:
		return fmt.Sprintf("%d %d %s", r.Algorithm, r.Type, strings.ToLower(r.FingerPrint))
	case *dns.OPENPGPKEY:
		return strings.Join(strings.Fields(r.PublicKey), "")
	}
	full := rr.String()
	head := rr.Header().String()
	return strings.TrimSpace(strings.TrimPrefix(full, head))
}

// SMIMEAOwner is the RFC 8162 section 3 owner of a mailbox's SMIMEA: the lowercase hex of the
// leftmost 28 octets of SHA-256 of the local-part, then _smimecert, then the domain. The
// service lowercases the local-part when it publishes, so it is lowercased here too.
func SMIMEAOwner(mailbox string) (string, error) {
	at := strings.LastIndex(mailbox, "@")
	if at <= 0 || at == len(mailbox)-1 {
		return "", fmt.Errorf("not a mailbox addr-spec: %q", mailbox)
	}
	local := strings.ToLower(mailbox[:at])
	domain := strings.TrimSuffix(mailbox[at+1:], ".")
	sum := sha256.Sum256([]byte(local))
	return hex.EncodeToString(sum[:28]) + "._smimecert." + domain + ".", nil
}

// rdapObject is the part of an RFC 9083 ip network or domain object read here.
type rdapObject struct {
	ObjectClassName string   `json:"objectClassName"`
	Handle          string   `json:"handle"`
	Name            string   `json:"name"`
	LDHName         string   `json:"ldhName"`
	StartAddress    string   `json:"startAddress"`
	EndAddress      string   `json:"endAddress"`
	Status          []string `json:"status"`
	Events          []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Links []struct {
		Rel  string `json:"rel"`
		Href string `json:"href"`
	} `json:"links"`
}

func getRDAP(ctx context.Context, f Fetcher, u string) (*rdapObject, int, error) {
	body, status, err := f.Get(ctx, u)
	if err != nil {
		return nil, 0, err
	}
	if status != http.StatusOK {
		return nil, status, nil
	}
	var obj rdapObject
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, status, fmt.Errorf("%s did not answer RDAP JSON: %v", u, err)
	}
	return &obj, status, nil
}

// readRDAP reads the RDAP objects of the address and of the name and holds them against what
// DNSSEC proved: the ip object must cover exactly the /128, and the domain object must carry
// the proven name and the same handle. A disagreement is a failure; an object that cannot be
// fetched is unchecked.
func readRDAP(ctx context.Context, f Fetcher, base, addr, fqdn string, nameProven bool) RDAPRecord {
	out := RDAPRecord{State: RecordUnchecked}
	if addr == "" {
		out.Detail = "no address was proven, so there is no RDAP object to read"
		return out
	}
	out.URL = base + "/ip/" + addr
	ip, status, err := getRDAP(ctx, f, out.URL)
	switch {
	case err != nil && status == 0:
		out.Detail = "the RDAP object could not be fetched: " + err.Error()
		return out
	case err != nil:
		out.State, out.Detail = RecordFailed, err.Error()
		return out
	case status == http.StatusNotFound:
		out.State = RecordFailed
		out.Detail = "RDAP has no object for " + addr + " (an identity that was withdrawn answers 404)"
		return out
	case ip == nil:
		out.Detail = fmt.Sprintf("RDAP answered HTTP %d", status)
		return out
	}
	out.Handle, out.Name, out.Status = ip.Handle, ip.Name, ip.Status
	for _, e := range ip.Events {
		if e.Action == "registration" {
			out.Registered = e.Date
		}
	}
	var problems []string
	if ip.ObjectClassName != "ip network" {
		problems = append(problems, fmt.Sprintf("the object is a %q, not an ip network", ip.ObjectClassName))
	}
	if !sameAddr(ip.StartAddress, addr) || !sameAddr(ip.EndAddress, addr) {
		problems = append(problems, fmt.Sprintf("it covers %s to %s, not exactly %s", ip.StartAddress, ip.EndAddress, addr))
	}
	if !containsFold(ip.Status, "active") {
		problems = append(problems, fmt.Sprintf("its status is %v, not active", ip.Status))
	}
	if nameProven && fqdn != "" {
		out.DomainURL = base + "/domain/" + fqdn
		dom, dstatus, derr := getRDAP(ctx, f, out.DomainURL)
		switch {
		case derr != nil && dstatus == 0:
			out.Detail = "the RDAP domain object could not be fetched: " + derr.Error()
			if len(problems) == 0 {
				return out
			}
		case derr != nil:
			problems = append(problems, derr.Error())
		case dom == nil:
			problems = append(problems, fmt.Sprintf("RDAP has no domain object for %s (HTTP %d)", fqdn, dstatus))
		default:
			if !strings.EqualFold(trimDot(dom.LDHName), fqdn) {
				problems = append(problems, fmt.Sprintf("the domain object names %q, not %q", dom.LDHName, fqdn))
			}
			if ip.Handle != "" && dom.Handle != ip.Handle {
				problems = append(problems, fmt.Sprintf("the domain object's handle %q is not the address's %q",
					dom.Handle, ip.Handle))
			}
		}
	}
	if len(problems) > 0 {
		out.State = RecordFailed
		out.Detail = "RDAP disagrees with DNSSEC: " + strings.Join(problems, "; ")
		return out
	}
	out.State = RecordValidated
	if nameProven {
		out.Detail = fmt.Sprintf("RDAP holds %s as an active /128 and %s with the same handle, as DNSSEC proved them",
			addr, fqdn)
	} else {
		out.Detail = fmt.Sprintf("RDAP holds %s as an active /128; the name was not proven, so it was not compared", addr)
	}
	return out
}

func sameAddr(a, b string) bool {
	pa, errA := netip.ParseAddr(strings.TrimSpace(a))
	pb, errB := netip.ParseAddr(strings.TrimSpace(b))
	return errA == nil && errB == nil && pa.Unmap() == pb.Unmap()
}

func containsFold(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), want) {
			return true
		}
	}
	return false
}

// readTransparencyRecord fetches the identity's transparency feed once, verifies it, and lists
// its events only when its chain verified.
//
// A feed or an inclusion proof that verifies only under keys DNSSEC did not anchor (the ledger
// key the service publishes at /checkpoint/key, or a root key read over HTTPS) is unanchored,
// never validated, for the same reason as the checkpoint: the only trust is the
// server's own key. anchor says why the ledger key was not anchored, in the checkpoint's words.
func readTransparencyRecord(ctx context.Context, opts Options, base, addr string, dnsKeys *DNSAnchoredKeys,
	keysNote string, anchor ledgerAnchor) TransparencyRecord {
	out := TransparencyRecord{State: RecordUnchecked, Inclusion: RecordUnchecked, Events: []TransparencyEvent{}}
	if addr == "" {
		out.Detail = "no address was proven, so there is no transparency feed to read"
		return out
	}
	out.URL = base + "/ip/" + url.PathEscape(addr) + "/transparency"
	body, status, err := opts.Fetcher.Get(ctx, out.URL)
	if err != nil {
		out.Detail = "the transparency feed could not be fetched: " + err.Error()
		return out
	}
	if status != http.StatusOK {
		out.Detail = fmt.Sprintf("the transparency feed answered HTTP %d", status)
		return out
	}
	tr := verifyTransparencyBody(ctx, opts.Fetcher, base, addr, body, opts.JWKSURLs, opts.PinTransparencyKID,
		opts.PinLedgerKeyID, dnsKeys)
	out.Detail = tr.detail
	if dnsKeys == nil && keysNote != "" {
		out.Detail += "; the DNSSEC key anchor was not available (" + keysNote + ")"
	}
	switch tr.status {
	case StatusPass:
		out.State = RecordValidated
	case StatusFail:
		out.State = RecordFailed
	}
	if tr.anchoredTrustless() {
		out.TrustLevel = string(TrustDNSSECRoot)
	} else if tr.rootVerified || tr.ledgerVerified {
		out.TrustLevel = string(TrustOnPin)
	}
	out.SigningKeyFound = transparencyAnchor(tr)
	if tr.ledgerVerified {
		out.TreeSize = tr.treeSize
		out.IncludedLeaves = tr.leafCount
		switch {
		case !tr.ledgerAnchored:
			// Neither an inclusion nor an absence is proven by a key the server vouches for itself.
			out.Inclusion = RecordUnanchored
		case tr.leafCount > 0:
			out.Inclusion = RecordValidated
		default:
			out.Inclusion = RecordAbsent
		}
	} else if tr.status == StatusFail {
		out.Inclusion = RecordFailed
	}
	if out.State == RecordValidated && !tr.anchoredTrustless() {
		out.State = RecordUnanchored
	}
	if tr.status == StatusPass && tr.ledgerVerified && !tr.ledgerAnchored {
		why := anchor.detail
		if why == "" {
			why = "DNSSEC anchored no ledger key"
		}
		out.Detail += "; the ledger key is not anchored (" + why + "), so the inclusion verifies only under the key" +
			" the service publishes at " + base + "/checkpoint/key and is not shown to be the ledger's"
	}
	// The events are shown only from a feed whose root signature and hash chain verified: a
	// list the chain does not back is not a record.
	if tr.rootVerified && tr.status == StatusPass {
		var obj transparencyObject
		if json.Unmarshal(body, &obj) == nil {
			for _, e := range obj.Events {
				var ev struct {
					Action    string `json:"action"`
					Agent     string `json:"agent"`
					Timestamp int64  `json:"timestamp"`
					FromStart bool   `json:"from_at_least_log_start"`
				}
				if json.Unmarshal(e.Event, &ev) != nil {
					continue
				}
				out.Events = append(out.Events, TransparencyEvent{
					Action:              ev.Action,
					Time:                time.UnixMilli(ev.Timestamp).UTC().Format(time.RFC3339),
					Agent:               ev.Agent,
					FromAtLeastLogStart: ev.FromStart,
				})
			}
		}
	}
	return out
}

// ledgerAnchor is what DNSSEC says about the ledger key's anchor when it anchored no key to
// hold the checkpoint to.
type ledgerAnchor struct {
	// state is RecordUnchecked (the anchor could not be read), RecordFailed (it did not
	// validate), RecordAbsent (a signed denial proves none is published) or RecordValidated (it
	// validated and holds no key this reader knows).
	state  string
	detail string
}

// readLedgerAnchor asks again for the ledger key's anchor, when fetchDNSAnchoredKeys found no key
// in it, to tell an anchor that could not be read from one that did not validate.
func readLedgerAnchor(ctx context.Context, v *Validator, zone string) ledgerAnchor {
	zone = strings.TrimSpace(zone)
	if zone == "" {
		zone = DefaultKeyAnchorZone
	}
	name := dns.Fqdn(ledgerAnchorLabel + "." + zone)
	p, err := v.validateOrDeny(ctx, v.res.Query, name, dns.TypeTXT)
	switch {
	case err != nil && stateOf(err) == RecordUnchecked:
		return ledgerAnchor{RecordUnchecked, "the ledger key's DNSSEC anchor at " + trimDot(name) +
			" could not be read: " + err.Error()}
	case err != nil:
		return ledgerAnchor{RecordFailed, "the ledger key's DNSSEC anchor at " + trimDot(name) +
			" did not validate: " + err.Error()}
	case p.absent:
		return ledgerAnchor{RecordAbsent, "a signed denial proves no ledger key is anchored at " + trimDot(name)}
	}
	return ledgerAnchor{RecordValidated, "the validated TXT at " + trimDot(name) +
		" holds no ed25519 ledger key this reader knows"}
}

// readCheckpoint reads the live /checkpoint reply and verifies it: the note's signature under
// the DNSSEC-anchored ledger key, the count of cosignature lines, and how many independent
// witnesses' cosignatures verify. The claim is the reply's own header, copied, never worded
// here.
//
// With no anchored ledger key the note is still checked against the key the same server
// publishes at /checkpoint/key, and a signature that verifies there is reported as unanchored,
// never validated: a server can sign anything with a key it publishes itself. An anchor
// that did not validate is a failure, and the published key is not consulted in its place.
func readCheckpoint(ctx context.Context, f Fetcher, base string, dnsKeys *DNSAnchoredKeys, anchor ledgerAnchor,
	now time.Time) CheckpointRead {
	out := CheckpointRead{URL: base + "/checkpoint", State: RecordUnchecked}
	var body []byte
	var status int
	var header http.Header
	var err error
	if hf, ok := f.(HeaderFetcher); ok {
		body, status, header, err = hf.GetHeaders(ctx, out.URL)
	} else {
		body, status, err = f.Get(ctx, out.URL)
	}
	if err != nil {
		out.Detail = "the checkpoint could not be fetched: " + err.Error()
		return out
	}
	if status != http.StatusOK {
		out.Detail = fmt.Sprintf("the checkpoint answered HTTP %d", status)
		return out
	}
	if header != nil {
		out.Claim = strings.TrimSpace(header.Get(CheckpointClaimHeader))
	}
	cp, err := client.ParseCheckpointNote(string(body))
	if err != nil {
		out.State, out.Detail = RecordFailed, "the checkpoint is not a signed note: "+err.Error()
		return out
	}
	out.Origin, out.TreeSize, out.Root = cp.Origin, cp.TreeSize, hex.EncodeToString(cp.Root)
	out.Cosigners = len(cp.Cosigs)
	if cp.Sig == nil {
		out.State, out.Detail = RecordFailed, "the checkpoint is not signed"
		return out
	}
	var key *client.LedgerKey
	anchored := dnsKeys != nil && len(dnsKeys.Ledger) > 0
	if anchored {
		key = dnsKeys.ledgerKeyByID(cp.KeyID)
		if key == nil {
			out.State = RecordFailed
			out.Detail = fmt.Sprintf("the checkpoint is signed by key %08x, which is not the DNSSEC-anchored ledger key (%s)",
				cp.KeyID, dnsKeys.LedgerName)
			return out
		}
		out.KeyAnchor = "dnssec " + dnsKeys.LedgerName
	} else {
		if anchor.state == RecordFailed {
			out.State = RecordFailed
			out.Detail = anchor.detail + "; the checkpoint was not held to the key the service publishes in its place"
			return out
		}
		kb, kstatus, kerr := f.Get(ctx, base+"/checkpoint/key")
		var served client.LedgerKey
		if kerr != nil || kstatus != http.StatusOK || json.Unmarshal(kb, &served) != nil {
			out.Detail = "the ledger key could not be read, so the checkpoint signature was not checked"
			return out
		}
		key = &served
		out.KeyAnchor = "published " + base + "/checkpoint/key"
	}
	out.KeyID = key.KeyID
	if err := cp.VerifySignature(key); err != nil {
		out.State, out.Detail = RecordFailed, "the checkpoint signature does not verify: "+err.Error()
		return out
	}
	out.State = RecordValidated
	if !anchored {
		out.State = RecordUnanchored
	}
	if pb, pstatus, perr := f.Get(ctx, base+"/witness/keys"); perr == nil && pstatus == http.StatusOK {
		var policy client.WitnessPolicy
		if json.Unmarshal(pb, &policy) == nil {
			out.CosignersVerified = cp.VerifyIndependentCosignatures(&policy, now.Unix())
		}
	}
	if anchored {
		out.Detail = fmt.Sprintf("a tree of %d leaves, signed by key %s and verified here; %d cosignature(s) on the note, %d from independent witnesses verified here",
			cp.TreeSize, key.KeyID, out.Cosigners, out.CosignersVerified)
	} else {
		why := anchor.detail
		if why == "" {
			why = "DNSSEC anchored no ledger key"
		}
		out.Detail = fmt.Sprintf("a tree of %d leaves, signed by key %s, which verifies only under the key the service publishes at %s/checkpoint/key: "+
			"the key is not anchored (%s), so the note is intact but not shown to be the ledger's; %d cosignature(s) on the note, %d from independent witnesses verified here",
			cp.TreeSize, key.KeyID, base, why, out.Cosigners, out.CosignersVerified)
	}
	if out.Claim == "" {
		out.Detail += "; the ledger stated no claim with this reply"
	}
	return out
}

// GetHeaders is Get with the response headers.
func (f *httpFetcher) GetHeaders(ctx context.Context, u string) ([]byte, int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, nil, err
	}
	req.Header.Set("User-Agent", "whisper-cli/trustverify")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("fetch %s: %w", u, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes))
	if err != nil {
		return nil, resp.StatusCode, resp.Header, fmt.Errorf("reading %s: %w", u, err)
	}
	return body, resp.StatusCode, resp.Header, nil
}
