// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// recordFetcher wraps the agent fixture's fetcher with the RDAP objects, the live checkpoint
// (with its claim header) and the witness policy, each replaceable per test.
type recordFetcher struct {
	inner   Fetcher
	ip      func() ([]byte, int, error)
	domain  func() ([]byte, int, error)
	note    string
	claim   string
	witness string
	feed    func([]byte) []byte
}

func (f *recordFetcher) Get(ctx context.Context, u string) ([]byte, int, error) {
	b, s, _, err := f.GetHeaders(ctx, u)
	return b, s, err
}

func (f *recordFetcher) GetPinned(ctx context.Context, hostport, sni, path string, pin TLSAPin) ([]byte, int, error) {
	return f.inner.GetPinned(ctx, hostport, sni, path, pin)
}

func (f *recordFetcher) GetHeaders(ctx context.Context, u string) ([]byte, int, http.Header, error) {
	h := http.Header{}
	switch {
	case strings.HasSuffix(u, "/transparency"):
		b, s, err := f.inner.Get(ctx, u)
		if f.feed != nil {
			b = f.feed(b)
		}
		return b, s, h, err
	case strings.HasSuffix(u, "/checkpoint"):
		if f.claim != "" {
			h.Set(CheckpointClaimHeader, f.claim)
		}
		return []byte(f.note), 200, h, nil
	case strings.HasSuffix(u, "/witness/keys"):
		if f.witness == "" {
			return nil, 404, h, nil
		}
		return []byte(f.witness), 200, h, nil
	case strings.Contains(u, "/ip/"):
		b, s, err := f.ip()
		return b, s, h, err
	case strings.Contains(u, "/domain/"):
		b, s, err := f.domain()
		return b, s, h, err
	}
	b, s, err := f.inner.Get(ctx, u)
	return b, s, h, err
}

const testRDAPHandle = "a0000000000000e08"

func rdapIP(addr, handle string) func() ([]byte, int, error) {
	return func() ([]byte, int, error) {
		return []byte(fmt.Sprintf(`{"rdapConformance":["rdap_level_0"],"objectClassName":"ip network",`+
			`"handle":%q,"startAddress":%q,"endAddress":%q,"ipVersion":"v6","name":"studio-01",`+
			`"type":"Whisper agent identity","status":["active"],`+
			`"events":[{"eventAction":"registration","eventDate":"2026-03-03T10:00:00Z"}]}`,
			handle, addr, addr)), 200, nil
	}
}

func rdapDomain(name, handle string) func() ([]byte, int, error) {
	return func() ([]byte, int, error) {
		return []byte(fmt.Sprintf(`{"objectClassName":"domain","handle":%q,"ldhName":%q,"status":["active"]}`,
			handle, name)), 200, nil
	}
}

// recordFixture is the agent fixture with all five key records published and the public
// surfaces served. It returns the fixture, the fetcher and the SMIMEA owner.
func recordFixture(t *testing.T) (agentFixture, *recordFetcher, string) {
	t.Helper()
	fx := buildAgentFixture(t, "", "")
	spki := newP256(t)
	publishPins(t, fx, fx.h.res, spki)
	smimea, err := SMIMEAOwner(SMIMELocalPart + "@" + agentFQDN)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := candidateOf(spki)
	fx.h.res.set(smimea, dns.TypeSMIMEA, signed(t, fx, &dns.SMIMEA{Hdr: hdr(smimea, dns.TypeSMIMEA),
		Usage: 3, Selector: 1, MatchingType: 1, Certificate: strings.ToUpper(c.digest)}))
	// The checkpoint the feed embeds is the one /checkpoint serves.
	feed, _, _ := fx.opts.Fetcher.Get(context.Background(), "https://rdap.example/ip/"+testAddr+"/transparency")
	var obj transparencyObject
	if err := json.Unmarshal(feed, &obj); err != nil || obj.Ledger == nil {
		t.Fatalf("fixture feed: %v", err)
	}
	f := &recordFetcher{
		inner:  fx.opts.Fetcher,
		ip:     rdapIP(testAddr, testRDAPHandle),
		domain: rdapDomain(trimDot(agentFQDN), testRDAPHandle),
		note:   obj.Ledger.Checkpoint,
		claim:  "tamper-evident, signed transparency log",
	}
	fx.opts.Fetcher = f
	return fx, f, smimea
}

func read(t *testing.T, fx agentFixture, target string) *PublicRecord {
	t.Helper()
	rec, err := ReadPublicRecord(context.Background(), target, fx.opts)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func recordOf(rec *PublicRecord, kind string) PublishedRecord {
	for _, r := range rec.Records {
		if r.Kind == kind {
			return r
		}
	}
	return PublishedRecord{}
}

func TestPublicRecordHappyPath(t *testing.T) {
	fx, _, smimea := recordFixture(t)
	rec := read(t, fx, testAddr)
	if rec.Schema != PublicRecordSchema || rec.Address != testAddr || rec.FQDN != trimDot(agentFQDN) {
		t.Fatalf("%+v", rec)
	}
	if rec.Name.State != RecordValidated {
		t.Fatalf("name: %+v", rec.Name)
	}
	var kinds []string
	for _, r := range rec.Records {
		kinds = append(kinds, r.Kind)
		if r.State != RecordValidated || len(r.Values) == 0 {
			t.Fatalf("%s: %+v", r.Kind, r)
		}
	}
	if strings.Join(kinds, ",") != "dane,smime,openpgp,ssh,agent_key" {
		t.Fatalf("kinds %v", kinds)
	}
	// The values are the records, in presentation form: TLSA keeps only what the zone holds,
	// sorted, hex lowercase; SMIMEA sits at the RFC 8162 owner of agent@<fqdn>.
	dane := recordOf(rec, "dane")
	if dane.Owner != "_443._tcp."+trimDot(agentFQDN) || dane.Type != "TLSA" || len(dane.Values) != 2 {
		t.Fatalf("%+v", dane)
	}
	for _, v := range dane.Values {
		if v != strings.ToLower(v) {
			t.Fatalf("hex is lowercase: %q", v)
		}
	}
	sm := recordOf(rec, "smime")
	if sm.Owner != trimDot(smimea) || !strings.HasPrefix(sm.Values[0], "3 1 1 ") || sm.Values[0] != strings.ToLower(sm.Values[0]) {
		t.Fatalf("%+v", sm)
	}
	if ak := recordOf(rec, "agent_key"); len(ak.Values) != 2 || !strings.HasPrefix(ak.Values[0], `"`) {
		t.Fatalf("TXT values keep their quotes, as a resolver prints them: %+v", ak)
	}
	if pgp := recordOf(rec, "openpgp"); strings.ContainsAny(pgp.Values[0], " \t") {
		t.Fatalf("base64 is one piece: %q", pgp.Values[0])
	}
	if rec.RDAP.State != RecordValidated || rec.RDAP.Handle != testRDAPHandle || rec.RDAP.Registered == "" {
		t.Fatalf("rdap: %+v", rec.RDAP)
	}
	tr := rec.Transparency
	if tr.State != RecordValidated || tr.Inclusion != RecordValidated || tr.IncludedLeaves != 1 || tr.TreeSize != 1 {
		t.Fatalf("transparency: %+v", tr)
	}
	if len(tr.Events) != 1 || tr.Events[0].Action != "issuance" || tr.Events[0].Time != "1970-01-01T00:00:00Z" {
		t.Fatalf("events: %+v", tr.Events)
	}
	if tr.TrustLevel != string(TrustDNSSECRoot) {
		t.Fatalf("both signatures verify under DNSSEC-anchored keys: %q", tr.TrustLevel)
	}
	cp := rec.Checkpoint
	if cp.State != RecordValidated || cp.Claim != "tamper-evident, signed transparency log" || cp.Cosigners != 0 ||
		!strings.HasPrefix(cp.KeyAnchor, "dnssec ") || cp.TreeSize != 1 {
		t.Fatalf("checkpoint: %+v", cp)
	}
	// A name target reads the same record.
	byName := read(t, fx, trimDot(agentFQDN)+".")
	if byName.Address != testAddr || byName.Name.State != RecordValidated || len(byName.Records) != 5 {
		t.Fatalf("%+v", byName)
	}
}

func TestPublicRecordProvenAbsenceIsNotAFailure(t *testing.T) {
	fx, _, smimea := recordFixture(t)
	fx.h.res.setMsg(smimea, dns.TypeSMIMEA, dns.RcodeNameError, nil, nsec3Chain(t, fx, zoneNames(), 0, 0))
	rec := read(t, fx, testAddr)
	sm := recordOf(rec, "smime")
	if sm.State != RecordAbsent || len(sm.Values) != 0 || !strings.Contains(sm.Detail, "signed denial") {
		t.Fatalf("%+v", sm)
	}
	if recordOf(rec, "dane").State != RecordValidated {
		t.Fatal("one absence leaves the others alone")
	}
}

func TestPublicRecordUnprovenAbsenceAndBadSignaturesFail(t *testing.T) {
	fx, _, smimea := recordFixture(t)
	// NXDOMAIN with no denial: an absence nobody proved.
	fx.h.res.setMsg(smimea, dns.TypeSMIMEA, dns.RcodeNameError, nil, nil)
	// A record whose RRSIG is over different data.
	fp := &dns.SSHFP{Hdr: hdr(agentFQDN, dns.TypeSSHFP), Algorithm: 3, Type: 2, FingerPrint: strings.Repeat("ab", 32)}
	other := &dns.SSHFP{Hdr: hdr(agentFQDN, dns.TypeSSHFP), Algorithm: 3, Type: 2, FingerPrint: strings.Repeat("cd", 32)}
	sig := signed(t, fx, other)[1]
	fx.h.res.set(agentFQDN, dns.TypeSSHFP, []dns.RR{fp, sig})
	rec := read(t, fx, testAddr)
	if s := recordOf(rec, "smime"); s.State != RecordFailed || len(s.Values) != 0 {
		t.Fatalf("%+v", s)
	}
	if s := recordOf(rec, "ssh"); s.State != RecordFailed || len(s.Values) != 0 {
		t.Fatalf("a record that does not validate shows no value: %+v", s)
	}
}

func TestPublicRecordUnreachableResolverIsUnchecked(t *testing.T) {
	// The state follows the error's type, not its wording.
	if got := stateOf(fmt.Errorf("dnssec: fetching TLSA x: %w", &fetchError{err: errors.New("i/o timeout")})); got != RecordUnchecked {
		t.Fatal(got)
	}
	// Words that once read as transport trouble do not, on their own, make an answer unchecked.
	for _, msg := range []string{"dnssec: TLSA x returned SERVFAIL, which proves neither an answer nor an absence",
		"dnssec: fetching TLSA x: i/o timeout", "dnssec: no RRSIG verified"} {
		if got := stateOf(errors.New(msg)); got != RecordFailed {
			t.Fatalf("%q: %s", msg, got)
		}
	}
	if stateOf(nil) != RecordValidated {
		t.Fatal("nil")
	}
}

// failingResolver answers like inner, except for the names in fail: an error, or an rcode.
type failingResolver struct {
	inner Resolver
	fail  map[string]int // canonical name -> rcode; -1 is a transport error
}

func (r *failingResolver) Query(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	if rc, ok := r.fail[dns.CanonicalName(name)]; ok {
		if rc < 0 {
			return nil, errors.New("dial udp 192.0.2.53:53: i/o timeout")
		}
		return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: rc}}, nil
	}
	return r.inner.Query(ctx, name, qtype)
}

func TestPublicRecordStatesFollowWhatArrived(t *testing.T) {
	fx, _, smimea := recordFixture(t)
	fx.opts.Resolver = &failingResolver{inner: fx.h.res, fail: map[string]int{
		dns.CanonicalName("_443._tcp." + agentFQDN):   -1,
		dns.CanonicalName(smimea):                     dns.RcodeServerFailure,
		dns.CanonicalName("_openpgpkey." + agentFQDN): dns.RcodeRefused,
	}}
	// A record whose RRSIG is over other data: it arrived (CD=1) and did not prove out.
	fp := &dns.SSHFP{Hdr: hdr(agentFQDN, dns.TypeSSHFP), Algorithm: 3, Type: 2, FingerPrint: strings.Repeat("ab", 32)}
	other := &dns.SSHFP{Hdr: hdr(agentFQDN, dns.TypeSSHFP), Algorithm: 3, Type: 2, FingerPrint: strings.Repeat("cd", 32)}
	fx.h.res.set(agentFQDN, dns.TypeSSHFP, []dns.RR{fp, signed(t, fx, other)[1]})
	rec := read(t, fx, testAddr)
	for kind, want := range map[string]string{"dane": RecordUnchecked, "smime": RecordUnchecked,
		"openpgp": RecordUnchecked, "ssh": RecordFailed, "agent_key": RecordValidated} {
		if got := recordOf(rec, kind); got.State != want {
			t.Fatalf("%s: want %s, got %+v", kind, want, got)
		}
	}
}

func TestPublicRecordNameUncheckedWhenItsLookupsBroughtNothing(t *testing.T) {
	fx, _, _ := recordFixture(t)
	rev, _ := dns.ReverseAddr(testAddr)
	fx.opts.Resolver = &failingResolver{inner: fx.h.res, fail: map[string]int{dns.CanonicalName(rev): -1}}
	if rec := read(t, fx, testAddr); rec.Name.State != RecordUnchecked {
		t.Fatalf("%+v", rec.Name)
	}
	// A PTR that arrived and did not prove out is a failure.
	fx2, _, _ := recordFixture(t)
	ptr := &dns.PTR{Hdr: hdr(rev, dns.TypePTR), Ptr: agentFQDN}
	other := &dns.PTR{Hdr: hdr(rev, dns.TypePTR), Ptr: "elsewhere." + agentZone}
	fx2.h.res.set(rev, dns.TypePTR, []dns.RR{ptr, signRRSet(t, fx2.h.childZSK, agentZone, []dns.RR{other}, fx2.h.now)})
	if rec := read(t, fx2, testAddr); rec.Name.State != RecordFailed {
		t.Fatalf("%+v", rec.Name)
	}
}

// The checkpoint is never validated by a key DNSSEC did not anchor.
func TestPublicRecordCheckpointUnderAnUnanchoredKeyIsNeverValidated(t *testing.T) {
	ledger := dns.CanonicalName("_whisper-ledger." + agentZone)

	// The anchor cannot be read: the note verifies under the published key, and says so.
	fx, _, _ := recordFixture(t)
	fx.opts.Resolver = &failingResolver{inner: fx.h.res, fail: map[string]int{ledger: -1}}
	rec := read(t, fx, testAddr)
	cp := rec.Checkpoint
	if cp.State != RecordUnanchored || !strings.HasPrefix(cp.KeyAnchor, "published ") ||
		!strings.Contains(cp.Detail, "could not be read") || !strings.Contains(cp.Detail, "not anchored") {
		t.Fatalf("unreadable anchor: %+v", cp)
	}
	// The inclusion proof rests on the same published key, so the card's "In the log" row is not
	// Passed either, and says why in the checkpoint's words.
	tr := rec.Transparency
	if tr.Inclusion != RecordUnanchored || tr.State != RecordUnanchored || tr.TrustLevel != string(TrustOnPin) ||
		!strings.Contains(tr.Detail, "ledger key is not anchored") || !strings.Contains(tr.Detail, "could not be read") {
		t.Fatalf("unreadable anchor, transparency: %+v", tr)
	}

	// A signed denial proves no ledger key is anchored: still not validated.
	fx, _, _ = recordFixture(t)
	fx.h.res.setMsg(ledger, dns.TypeTXT, dns.RcodeNameError, nil, nsec3Chain(t, fx, zoneNames(), 0, 0))
	rec = read(t, fx, testAddr)
	cp = rec.Checkpoint
	if cp.State != RecordUnanchored || !strings.Contains(cp.Detail, "signed denial") {
		t.Fatalf("denied anchor: %+v", cp)
	}
	if tr := rec.Transparency; tr.Inclusion != RecordUnanchored || tr.State != RecordUnanchored ||
		!strings.Contains(tr.Detail, "signed denial") {
		t.Fatalf("denied anchor, transparency: %+v", tr)
	}

	// An anchor whose signature does not verify is a failure, and the published key is not
	// taken in its place.
	fx, _, _ = recordFixture(t)
	txt := &dns.TXT{Hdr: hdr(ledger, dns.TypeTXT), Txt: []string{"v=whisper1; k=ed25519; p=AAAA"}}
	otherTxt := &dns.TXT{Hdr: hdr(ledger, dns.TypeTXT), Txt: []string{"something else"}}
	fx.h.res.set(ledger, dns.TypeTXT, []dns.RR{txt, signRRSet(t, fx.h.childZSK, agentZone, []dns.RR{otherTxt}, fx.h.now)})
	cp = read(t, fx, testAddr).Checkpoint
	if cp.State != RecordFailed || cp.KeyID != "" || !strings.Contains(cp.Detail, "did not validate") {
		t.Fatalf("bogus anchor: %+v", cp)
	}

	// A validated anchor that holds no key this reader knows: unanchored, with the reason.
	fx, _, _ = recordFixture(t)
	publishAnchorTXT(t, fx.h, ledger, []string{"v=whisper2; k=future"})
	cp = read(t, fx, testAddr).Checkpoint
	if cp.State != RecordUnanchored || !strings.Contains(cp.Detail, "holds no ed25519 ledger key") {
		t.Fatalf("unknown anchor: %+v", cp)
	}
}

func TestPublicRecordRDAPHeldAgainstDNSSEC(t *testing.T) {
	cases := []struct {
		name   string
		ip     func() ([]byte, int, error)
		domain func() ([]byte, int, error)
		state  string
		says   string
	}{
		{"withdrawn", func() ([]byte, int, error) { return nil, 404, nil }, nil, RecordFailed, "404"},
		{"unreachable", func() ([]byte, int, error) { return nil, 0, errors.New("dial tcp: refused") }, nil,
			RecordUnchecked, "could not be fetched"},
		{"wider block", func() ([]byte, int, error) {
			return []byte(`{"objectClassName":"ip network","handle":"x","startAddress":"2001:db8::","endAddress":"2001:db8::ffff","status":["active"]}`), 200, nil
		}, nil, RecordFailed, "not exactly"},
		{"inactive", func() ([]byte, int, error) {
			return []byte(fmt.Sprintf(`{"objectClassName":"ip network","handle":%q,"startAddress":%q,"endAddress":%q,"status":["inactive"]}`,
				testRDAPHandle, testAddr, testAddr)), 200, nil
		}, nil, RecordFailed, "not active"},
		{"other handle", nil, rdapDomain(trimDot(agentFQDN), "someone-else"), RecordFailed, "handle"},
		{"other name", nil, rdapDomain("x.example", testRDAPHandle), RecordFailed, "names"},
		{"no domain object", nil, func() ([]byte, int, error) { return nil, 404, nil }, RecordFailed, "no domain object"},
		{"not json", func() ([]byte, int, error) { return []byte("<html>"), 200, nil }, nil, RecordFailed, "RDAP JSON"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx, f, _ := recordFixture(t)
			if c.ip != nil {
				f.ip = c.ip
			}
			if c.domain != nil {
				f.domain = c.domain
			}
			rec := read(t, fx, testAddr)
			if rec.RDAP.State != c.state || !strings.Contains(rec.RDAP.Detail, c.says) {
				t.Fatalf("%+v", rec.RDAP)
			}
		})
	}
}

func TestPublicRecordEventsOnlyFromAVerifiedFeed(t *testing.T) {
	fx, f, _ := recordFixture(t)
	f.feed = func(b []byte) []byte {
		return []byte(strings.Replace(string(b), `"action":"issuance"`, `"action":"revocation"`, 1))
	}
	rec := read(t, fx, testAddr)
	if rec.Transparency.State != RecordFailed || len(rec.Transparency.Events) != 0 {
		t.Fatalf("an edited event breaks the chain and nothing is listed: %+v", rec.Transparency)
	}
}

func TestPublicRecordClaimAndWitnessesAreTheLedgersOwn(t *testing.T) {
	fx, f, _ := recordFixture(t)
	cp, err := client.ParseCheckpointNote(f.note)
	if err != nil {
		t.Fatal(err)
	}
	// Two witnesses cosign the note; only one is in the published policy as independent.
	ts := uint64(fx.h.now.Unix())
	line := func(name string, priv ed25519.PrivateKey) string {
		blob := make([]byte, 12)
		binary.BigEndian.PutUint32(blob[:4], 0x04a1b2c3)
		binary.BigEndian.PutUint64(blob[4:], ts)
		blob = append(blob, ed25519.Sign(priv, cp.CosignatureMessage(ts))...)
		return "\u2014 " + name + " " + base64.StdEncoding.EncodeToString(blob) + "\n"
	}
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)
	f.note = f.note + line("witness-a", privA) + line("witness-b", privB)
	f.claim = "publicly verifiable / split-view-resistant"
	f.witness = fmt.Sprintf(`{"object":"witness-keys","threshold":1,"witnesses":[{"name":"witness-a","public_key":%q,"independent":true}]}`,
		base64.StdEncoding.EncodeToString(pubA))
	rec := read(t, fx, testAddr)
	got := rec.Checkpoint
	if got.State != RecordValidated || got.Claim != f.claim || got.Cosigners != 2 || got.CosignersVerified != 1 {
		t.Fatalf("%+v", got)
	}
	// No claim header: no claim, and nothing written in its place.
	f.claim = ""
	if rec := read(t, fx, testAddr); rec.Checkpoint.Claim != "" || !strings.Contains(rec.Checkpoint.Detail, "no claim") {
		t.Fatalf("%+v", rec.Checkpoint)
	}
}

func TestPublicRecordCheckpointFailures(t *testing.T) {
	fx, f, _ := recordFixture(t)
	// Signed by a key that is not the anchored one.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	body := "whisper.online/ledger\n1\n" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"
	blob := append([]byte{0xde, 0xad, 0xbe, 0xef}, ed25519.Sign(other, []byte(body))...)
	f.note = body + "\n\u2014 whisper.online/ledger " + base64.StdEncoding.EncodeToString(blob) + "\n"
	if rec := read(t, fx, testAddr); rec.Checkpoint.State != RecordFailed || !strings.Contains(rec.Checkpoint.Detail, "deadbeef") {
		t.Fatalf("%+v", rec.Checkpoint)
	}
	// Not a note.
	f.note = "hello"
	if rec := read(t, fx, testAddr); rec.Checkpoint.State != RecordFailed {
		t.Fatalf("%+v", rec.Checkpoint)
	}
	// Unsigned.
	f.note = body
	if rec := read(t, fx, testAddr); rec.Checkpoint.State != RecordFailed || !strings.Contains(rec.Checkpoint.Detail, "not signed") {
		t.Fatalf("%+v", rec.Checkpoint)
	}
}

func TestPublicRecordUnprovenNameStillReadsTheRecordsOfTheNameThePTRGave(t *testing.T) {
	fx, _, _ := recordFixture(t)
	// The AAAA no longer holds the address: forward confirmation fails.
	aaaa := &dns.AAAA{Hdr: hdr(agentFQDN, dns.TypeAAAA), AAAA: []byte{0x20, 0x01, 0x0d, 0xb8, 15: 9}}
	fx.h.res.set(agentFQDN, dns.TypeAAAA, signed(t, fx, aaaa))
	rec := read(t, fx, testAddr)
	if rec.Name.State != RecordFailed || !strings.Contains(rec.Name.Detail, "forward-confirm") {
		t.Fatalf("%+v", rec.Name)
	}
	if recordOf(rec, "dane").State != RecordValidated {
		t.Fatal("the records are DNSSEC facts about the name the PTR gave, read all the same")
	}
	if rec.RDAP.DomainURL != "" {
		t.Fatal("an unproven name is not compared with RDAP")
	}
}

func TestPublicRecordRefusesAnEmptyTarget(t *testing.T) {
	if _, err := ReadPublicRecord(context.Background(), " . ", Options{}); err == nil {
		t.Fatal("empty target")
	}
}

func TestSMIMEAOwnerMatchesRFC8162(t *testing.T) {
	got, err := SMIMEAOwner("Hugh@example.com.")
	if err != nil || got != "c93f1e400f26708f98cb19d936620da35eec8f72e57f9eec01c1afd6._smimecert.example.com." {
		t.Fatalf("%q %v", got, err)
	}
	sum := sha256.Sum256([]byte("agent"))
	if o, _ := SMIMEAOwner("agent@x.example"); o != hex.EncodeToString(sum[:28])+"._smimecert.x.example." {
		t.Fatal(o)
	}
	for _, bad := range []string{"nope", "@example.com", "hugh@"} {
		if _, err := SMIMEAOwner(bad); err == nil {
			t.Errorf("%q", bad)
		}
	}
}

func TestPublicRecordNoLeafUnderTheAnchoredKeyIsAnAbsence(t *testing.T) {
	fx, f, _ := recordFixture(t)
	f.feed = func(b []byte) []byte {
		s := string(b)
		i := strings.Index(s, `"leaves":[`)
		j := strings.Index(s[i:], "]}]") + i + 3
		return []byte(s[:i] + `"leaves":[]` + s[j:])
	}
	tr := read(t, fx, testAddr).Transparency
	if tr.Inclusion != RecordAbsent || tr.State != RecordValidated || tr.IncludedLeaves != 0 {
		t.Fatalf("%+v", tr)
	}
}
