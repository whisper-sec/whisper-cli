// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package trustverify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// --- fake Resolver over a canned answer map -------------------------------------------

type mapResolver struct {
	answers map[string]*dns.Msg // key: canonicalName|qtype
}

func newMapResolver() *mapResolver { return &mapResolver{answers: map[string]*dns.Msg{}} }

func rkey(name string, qtype uint16) string {
	return dns.CanonicalName(name) + "|" + strconv.Itoa(int(qtype))
}

func (m *mapResolver) set(name string, qtype uint16, answer []dns.RR) {
	msg := new(dns.Msg)
	msg.Rcode = dns.RcodeSuccess
	msg.Answer = answer
	m.answers[rkey(name, qtype)] = msg
}

func (m *mapResolver) Query(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
	if msg, ok := m.answers[rkey(name, qtype)]; ok {
		return msg.Copy(), nil
	}
	return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}, nil
}

// --- signed DNSSEC test hierarchy -----------------------------------------------------

type testKey struct {
	dnskey *dns.DNSKEY
	signer crypto.Signer
}

// genKey mints a fresh signing key for a test zone.
//
// It retries while the computed key tag is ZERO. A DNSKEY's key tag is a 16-bit
// checksum over the key material, so a freshly generated key has about a 1-in-65536 chance
// of computing exactly 0 - and miekg/dns refuses to sign with one:
//
//	// s.Inception and s.Expiration may be 0 (rollover etc.), the rest must be set
//	if rr.KeyTag == 0 || len(rr.SignerName) == 0 || rr.Algorithm == 0 {
//	    return ErrKey
//	}
//
// With 11 call sites across this package and several keys per fixture, that surfaced every
// few thousand CI runs as `sign DNSKEY in ...: dns: bad key` on a random test, passing on
// the commit before and the commit after. It looks exactly like a flake and is not one.
// Measured: 1 of 200,000 freshly generated ECDSAP256SHA256 keys computes tag 0.
//
// Real DNSSEC key generators do the same thing, and for the same reason. They also avoid
// tag collisions within a zone, and so does this: a key whose tag is in avoid is redrawn.
// That is not academic. Two independent keys share a tag about 1 run in 65,536, and the
// KeyTrap tests count exactly how many keys share the ZSK's tag; a child KSK that landed
// on it turned "4 keys share the tag" into 5 and tripped the per-tag cap instead.
// TestGenKeyNeverReturnsAnUnsignableZeroTag pins why this loop is here.
func genKey(t *testing.T, zone string, flags uint16, avoid ...uint16) testKey {
	t.Helper()
	return pickKey(t, zone, avoid, func() testKey { return drawKey(t, zone, flags) })
}

// pickKey returns the first key draw yields whose tag is neither zero nor in avoid.
// Bounded: the chance of N consecutive misses is (4/65536)^N at most, so 8 is already
// absurd. A bound rather than `for {}` because a hang in a fixture is the worst way to
// learn that key generation has started returning something constant.
func pickKey(t *testing.T, zone string, avoid []uint16, draw func() testKey) testKey {
	t.Helper()
	for attempt := 0; attempt < 8; attempt++ {
		k := draw()
		if tag := k.dnskey.KeyTag(); tag != 0 && !slices.Contains(avoid, tag) {
			return k
		}
	}
	t.Fatalf("8 consecutive DNSKEYs for %s computed a key tag of 0 or one of %v, which is not "+
		"chance - key generation is returning something constant", zone, avoid)
	return testKey{}
}

// drawKey generates one ECDSAP256SHA256 key for zone, whatever its tag.
func drawKey(t *testing.T, zone string, flags uint16) testKey {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatalf("generate DNSKEY for %s: %v", zone, err)
	}
	return testKey{dnskey: k, signer: priv.(crypto.Signer)}
}

// signRRSet returns an RRSIG over rrset made by key, signed for the given signer zone.
func signRRSet(t *testing.T, key testKey, zone string, rrset []dns.RR, now time.Time) *dns.RRSIG {
	t.Helper()
	return signRRSetTTL(t, key, zone, rrset, now, 3600)
}

// signRRSetTTL is signRRSet with the given original TTL.
func signRRSetTTL(t *testing.T, key testKey, zone string, rrset []dns.RR, now time.Time, ttl uint32) *dns.RRSIG {
	t.Helper()
	owner := rrset[0].Header().Name
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: ttl},
		TypeCovered: rrset[0].Header().Rrtype,
		Algorithm:   key.dnskey.Algorithm,
		Labels:      uint8(dns.CountLabel(owner)),
		OrigTtl:     ttl,
		Expiration:  uint32(now.Add(14 * 24 * time.Hour).Unix()),
		Inception:   uint32(now.Add(-24 * time.Hour).Unix()),
		KeyTag:      key.dnskey.KeyTag(),
		SignerName:  dns.Fqdn(zone),
	}
	if err := sig.Sign(key.signer, rrset); err != nil {
		t.Fatalf("sign %s in %s: %v", dns.TypeToString[sig.TypeCovered], zone, err)
	}
	return sig
}

// hierarchy is a two-level signed test zone: root (".") -> child, with a leaf TLSA in child.
type hierarchy struct {
	res      *mapResolver
	anchors  []AnchorDS
	now      time.Time
	rootKSK  testKey
	rootZSK  testKey
	childKSK testKey
	childZSK testKey
	child    string
}

// buildHierarchy wires a fully-signed root -> child delegation with a TLSA leaf and returns
// the map resolver + the trust anchor for the root KSK.
func buildHierarchy(t *testing.T, child, leafOwner string, tlsaHex string) *hierarchy {
	t.Helper()
	now := time.Now()
	h := &hierarchy{res: newMapResolver(), now: now, child: dns.Fqdn(child)}
	// The four tags are pairwise distinct, so a test that counts the keys sharing one tag
	// counts only the keys it published on purpose.
	h.rootKSK = genKey(t, ".", 257)
	h.rootZSK = genKey(t, ".", 256, h.rootKSK.dnskey.KeyTag())
	h.childKSK = genKey(t, child, 257, h.rootKSK.dnskey.KeyTag(), h.rootZSK.dnskey.KeyTag())
	h.childZSK = genKey(t, child, 256,
		h.rootKSK.dnskey.KeyTag(), h.rootZSK.dnskey.KeyTag(), h.childKSK.dnskey.KeyTag())

	// Root DNSKEY RRset, self-signed by the root KSK.
	rootKeys := []dns.RR{h.rootKSK.dnskey, h.rootZSK.dnskey}
	rootKeySig := signRRSet(t, h.rootKSK, ".", rootKeys, now)
	h.res.set(".", dns.TypeDNSKEY, append(append([]dns.RR{}, rootKeys...), rootKeySig))

	// DS(child) = ToDS(childKSK), signed by the root ZSK.
	ds := h.childKSK.dnskey.ToDS(dns.SHA256)
	ds.Hdr = dns.RR_Header{Name: dns.Fqdn(child), Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 3600}
	dsSig := signRRSet(t, h.rootZSK, ".", []dns.RR{ds}, now)
	h.res.set(child, dns.TypeDS, []dns.RR{ds, dsSig})

	// Child DNSKEY RRset, self-signed by the child KSK.
	childKeys := []dns.RR{h.childKSK.dnskey, h.childZSK.dnskey}
	childKeySig := signRRSet(t, h.childKSK, child, childKeys, now)
	h.res.set(child, dns.TypeDNSKEY, append(append([]dns.RR{}, childKeys...), childKeySig))

	// The leaf TLSA, signed by the child ZSK.
	tlsa := &dns.TLSA{
		Hdr:          dns.RR_Header{Name: dns.Fqdn(leafOwner), Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 60},
		Usage:        3,
		Selector:     1,
		MatchingType: 1,
		Certificate:  tlsaHex,
	}
	tlsaSig := signRRSet(t, h.childZSK, child, []dns.RR{tlsa}, now)
	h.res.set(leafOwner, dns.TypeTLSA, []dns.RR{tlsa, tlsaSig})

	// The trust anchor: the root KSK's DS.
	rootDS := h.rootKSK.dnskey.ToDS(dns.SHA256)
	h.anchors = []AnchorDS{{
		KeyTag:     rootDS.KeyTag,
		Algorithm:  rootDS.Algorithm,
		DigestType: rootDS.DigestType,
		Digest:     rootDS.Digest,
	}}
	return h
}

func (h *hierarchy) validator() *Validator { return NewValidator(h.res, h.anchors, h.now) }

// --- DANE cert generation -------------------------------------------------------------

func genLeafCert(t *testing.T, dnsNames []string, ips []net.IP) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	cn := "leaf"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: "Whisper Agent Identity Issuing CA"},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert, priv
}

// --- ES256 JWS test helpers -----------------------------------------------------------

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwkFor(priv *ecdsa.PrivateKey, kid string) JWK {
	return JWK{
		Kty: "EC", Crv: "P-256", Alg: "ES256", Use: "sig", Kid: kid,
		X: b64u(priv.PublicKey.X.FillBytes(make([]byte, 32))),
		Y: b64u(priv.PublicKey.Y.FillBytes(make([]byte, 32))),
	}
}

func signES256(t *testing.T, priv *ecdsa.PrivateKey, kid, typ string, payload []byte) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": typ, "kid": kid})
	h := b64u(hdr)
	p := b64u(payload)
	digest := sha256.Sum256([]byte(h + "." + p))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("es256 sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return h + "." + p + "." + b64u(sig)
}

// --- fake Fetcher ---------------------------------------------------------------------

type fakeFetcher struct {
	get    func(url string) ([]byte, int, error)
	pinned func(hostport, sni, path string) ([]byte, int, error)
}

func (f *fakeFetcher) Get(_ context.Context, url string) ([]byte, int, error) {
	if f.get == nil {
		return nil, 0, errString("no get handler")
	}
	return f.get(url)
}

func (f *fakeFetcher) GetPinned(_ context.Context, hostport, sni, path string, _ TLSAPin) ([]byte, int, error) {
	if f.pinned == nil {
		return nil, 0, errString("no pinned handler")
	}
	return f.pinned(hostport, sni, path)
}

type errString string

func (e errString) Error() string { return string(e) }

// TestGenKeyNeverReturnsAnUnsignableZeroTag pins WHY genKey loops, so the loop is not
// removed later as a pointless retry.
//
// A DNSKEY's key tag is a 16-bit checksum over the key material, and miekg/dns refuses to
// sign with a tag of zero. Roughly one generated key in 65536 computes exactly that, which
// is rare enough to look like a flake in CI and common enough to hit a suite that mints
// several keys per fixture on every push.
//
// The zero case is constructed rather than waited for: waiting would mean 65536 key
// generations for one assertion, and a test that only sometimes exercises its subject is
// the thing this whole guard exists to stop.
func TestGenKeyNeverReturnsAnUnsignableZeroTag(t *testing.T) {
	key := genKey(t, "example.", 257)
	if key.dnskey.KeyTag() == 0 {
		t.Fatal("genKey returned a key whose tag is zero; it cannot sign anything")
	}

	rrset := []dns.RR{key.dnskey}
	now := time.Now()
	mk := func(tag uint16) *dns.RRSIG {
		return &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "example.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
			TypeCovered: dns.TypeDNSKEY,
			Algorithm:   key.dnskey.Algorithm,
			Labels:      uint8(dns.CountLabel("example.")),
			OrigTtl:     3600,
			Expiration:  uint32(now.Add(time.Hour).Unix()),
			Inception:   uint32(now.Add(-time.Hour).Unix()),
			KeyTag:      tag,
			SignerName:  "example.",
		}
	}

	// The control first: the real tag signs. Without it, "zero fails" would also pass on a
	// key that cannot sign at all, and the loop would be justified by the wrong evidence.
	if err := mk(key.dnskey.KeyTag()).Sign(key.signer, rrset); err != nil {
		t.Fatalf("the generated key cannot sign with its own tag: %v", err)
	}
	// The case. This is the exact failure a zero-tag key produces, and the reason for the loop.
	if err := mk(0).Sign(key.signer, rrset); err == nil {
		t.Fatal("signing with a zero key tag succeeded; if that is now allowed the loop in " +
			"genKey is dead weight and should go, but it was not allowed when it was written")
	}
}

// TestBuildHierarchyKeyTagsArePairwiseDistinct pins the fixture guarantee the KeyTrap tests
// lean on: no generated key shares a tag with another, so the only collisions in a test are
// the twins it adds itself.
func TestBuildHierarchyKeyTagsArePairwiseDistinct(t *testing.T) {
	h := buildHierarchy(t, "example.", "_443._tcp.example.", "aa")
	tags := []uint16{h.rootKSK.dnskey.KeyTag(), h.rootZSK.dnskey.KeyTag(),
		h.childKSK.dnskey.KeyTag(), h.childZSK.dnskey.KeyTag()}
	seen := map[uint16]bool{}
	for _, tag := range tags {
		if seen[tag] {
			t.Fatalf("buildHierarchy produced a repeated key tag: %v", tags)
		}
		seen[tag] = true
	}
}

// TestPickKeyRedrawsATagItWasToldToAvoid is the deterministic half. A real collision is a
// 1-in-65,536 event no run can be relied on to meet, so the draw is scripted: the first key
// carries the forbidden tag and pickKey must pass it over for the second.
func TestPickKeyRedrawsATagItWasToldToAvoid(t *testing.T) {
	taken := drawKey(t, "example.", 257)
	other := pickKey(t, "example.", []uint16{taken.dnskey.KeyTag()},
		func() testKey { return drawKey(t, "example.", 256) })
	script := []testKey{taken, other}
	draws := 0
	got := pickKey(t, "example.", []uint16{taken.dnskey.KeyTag()}, func() testKey {
		k := script[draws]
		draws++
		return k
	})
	if got.dnskey != other.dnskey || draws != 2 {
		t.Fatalf("pickKey returned tag %d after %d draw(s); want tag %d on the second draw, "+
			"because tag %d was to be avoided", got.dnskey.KeyTag(), draws, other.dnskey.KeyTag(),
			taken.dnskey.KeyTag())
	}
}
