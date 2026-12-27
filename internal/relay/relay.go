// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
)

// relay.go is the relay's state machine. It is pure: the server hands it each datagram
// with the address it arrived on and the address it came from, and sends what it returns. Every rule below
// is keyed by bytes WireGuard already sends, plus the relay hello:
//
//   - a source must prove, with one MAC under the per-relay hello key, that it holds a listed tunnel key
//     before the relay forwards a handshake for it or commits it;
//   - a type 1 from a verified source of one side goes to the other side's committed source or, before a
//     commit, to each of that side's verified sources at most once per 5 s for each source it came from;
//   - both sides COMMIT on one event, a type 2 from a verified source of the responder that the type 1 was
//     forwarded to, carrying the initiation's index and a mac1 under the initiator's key (when a flood from
//     one source pushed the index out, that source stands for it);
//   - types 3 and 4 go by receiver index to the committed side that owns it, and never rebind.
//
// Every value the relay keeps carries a `relay:"..."` tag naming its class; inventory_test.go walks the
// types and fails on a field that is not a public key, a digest, an index, a counter, an address, a time,
// configuration, or one of the relay's four secrets of its own (its private key, its nonce secret, the
// per-tunnel-key hello keys, and the seed that places a mapping in the nonce limiter).

// Timers and limits, from the relay design.
const (
	nonceBucket       = 30 * time.Second
	nonceSecretPeriod = time.Hour
	verifiedLifetime  = 90 * time.Second
	precommitInterval = 5 * time.Second // WireGuard's REKEY_TIMEOUT
	rebindInterval    = 5 * time.Second
	pendingLifetime   = 15 * time.Second
	indexLifetime     = 10 * time.Minute
	// maxPendingPerSource bounds the initiations the relay remembers from one source of one side of a pair.
	// WireGuard sends one per 5 s per peer and a pending entry lives 15 s, so a well-behaved source never holds
	// more than four. A flood in one source's name evicts that source's own oldest and no other source's.
	maxPendingPerSource = 4
	// maxPendingPerSide bounds one side: the quota of each of its maxSources sources. Only a side with more
	// (a node committed on many pairs keeps more) can reach it with the quota kept, and its oldest goes then.
	maxPendingPerSide = maxPendingPerSource * maxSources
	// maxIndicesPerPair bounds the receiver indexes the relay remembers for one pair. A handshake adds two and
	// WireGuard makes one every two minutes, so ten minutes of a live pair is about a dozen, and a restart or a
	// lost response adds a few; a listed pair that keeps answering its own initiations with fresh indexes evicts
	// its own oldest and nobody else's.
	maxIndicesPerPair = 64
	maxSources        = 4

	failureLimit  = 50
	failureWindow = time.Second
	successLimit  = 1000
	successWindow = 10 * time.Second
	nonceLimit    = 50
	nonceWindow   = time.Second

	// RelayKeyOverlap is how long a relay keeps accepting hellos under its previous key after the new key's
	// publication: the 60-day plane-outage bound plus a day of margin.
	RelayKeyOverlap = 61 * 24 * time.Hour
)

// Config is where the relay serves. A site has an IPv6 /96 (each pair at the low 32 bits of its tag), an
// IPv4 address (each pair at a port derived from its tag), or both.
type Config struct {
	V6Site netip.Prefix         `relay:"config"`
	V6Port uint16               `relay:"config"`
	V4Site netip.Addr           `relay:"config"`
	Logf   func(string, ...any) `relay:"config"`
	Rand   io.Reader            `relay:"config"`
}

// Packet is one datagram for the server to send, from the relay endpoint From to To.
type Packet struct {
	From, To netip.AddrPort
	Data     []byte
}

type relayKey struct {
	priv        [KeySize]byte `relay:"secret-relay-key"`
	pub         [KeySize]byte `relay:"public"`
	acceptUntil time.Time     `relay:"time"` // zero for the current key
}

type node struct {
	tunnel   [KeySize]byte                   `relay:"public"`
	identity Digest                          `relay:"digest"`       // for the log; the last to name this key on the list
	mac1     [blake2s.Size]byte              `relay:"public"`       // HASH(label || tunnel public key): public by construction
	hello    map[[KeySize]byte][KeySize]byte `relay:"secret-hello"` // relay public key -> k
	sources  map[netip.AddrPort]*source      `relay:"ref"`
	pairs    []*pairState                    `relay:"ref"`
}

type source struct {
	verifiedAt time.Time     `relay:"time"`
	lastSeen   time.Time     `relay:"time"`
	via        [KeySize]byte `relay:"public"` // the relay key its last hello was under
}

type pairState struct {
	tag   [32]byte     `relay:"digest"`
	sides [2]sideState `relay:"ref"`
	// indices are the receiver indexes this pair owns, oldest first by when they were committed or last used
	// to commit again.
	indices []uint32 `relay:"index"`
}

type sideState struct {
	node      *node          `relay:"ref"`
	committed netip.AddrPort `relay:"address"`
	changedAt time.Time      `relay:"time"`
	pending   []uint32       `relay:"index"` // sender indexes of this side's pending initiations, oldest first
	// spilled holds, for each source that went past its quota, where its evicted initiations were forwarded.
	// At most one per verified source of the side.
	spilled map[netip.AddrPort]*spill `relay:"address"`
}

// spill stands for the initiations of one source that no longer fit. A response to one of them is still
// delivered to that source, so whoever sends initiations in a verified source's name cannot make the relay
// forget the real one. It gives a sender nothing new: one that can send in this source's name can as well
// choose the index its initiation carries.
type spill struct {
	to map[netip.AddrPort]bool `relay:"address"`
	at time.Time               `relay:"time"` // of the newest initiation evicted
}

type pendKey struct {
	tag [32]byte `relay:"digest"`
	idx uint32   `relay:"index"`
}

type pending struct {
	side int                     `relay:"index"`
	from netip.AddrPort          `relay:"address"`
	to   map[netip.AddrPort]bool `relay:"address"`
	at   time.Time               `relay:"time"`
}

type idxOwner struct {
	side     int       `relay:"index"`
	lastSeen time.Time `relay:"time"`
}

type precommitKey struct {
	tag  [32]byte       `relay:"digest"`
	side int            `relay:"index"`
	from netip.AddrPort `relay:"address"`
	dest netip.AddrPort `relay:"address"`
}

// Relay is the state machine. It is safe for concurrent use.
type Relay struct {
	mu  sync.Mutex `relay:"config"`
	cfg Config     `relay:"config"`

	bootID       [BootIDSize]byte                          `relay:"public"` // random, fixed for the process's life
	keys         []relayKey                                `relay:"ref"`
	nonceSecrets map[int64][KeySize]byte                   `relay:"secret-nonce"` // by hour
	nodes        map[[KeySize]byte]*node                   `relay:"ref"`
	pairs        map[[32]byte]*pairState                   `relay:"ref"`
	byV6         map[uint32][]*pairState                   `relay:"ref"`
	byV4         map[uint16][]*pairState                   `relay:"ref"`
	sources      map[netip.AddrPort]map[[KeySize]byte]bool `relay:"address"` // source -> tunnel keys verified there
	pending      map[pendKey]*pending                      `relay:"ref"`
	indices      map[pendKey]*idxOwner                     `relay:"ref"`
	precommit    map[precommitKey]time.Time                `relay:"time"`

	failures  *windowCounter[netip.Prefix]  `relay:"ref"`
	successes *windowCounter[[KeySize]byte] `relay:"ref"`
	nonces    *slotCounter                  `relay:"ref"`

	listAt       time.Time `relay:"time"`
	listRejected int       `relay:"counter"`
	metrics      *Metrics  `relay:"ref"`
}

// New makes a relay with its current private key. It serves nothing until SetList gives it pairs.
func New(cfg Config, private [KeySize]byte) (*Relay, error) {
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.V6Site.IsValid() {
		if _, err := EndpointV6(cfg.V6Site, cfg.V6Port, [32]byte{}); err != nil {
			return nil, err
		}
		if cfg.V6Port == 0 {
			return nil, errors.New("relay: an IPv6 site needs a port")
		}
	}
	if cfg.V4Site.IsValid() && !cfg.V4Site.Unmap().Is4() {
		return nil, errors.New("relay: the IPv4 site is not an IPv4 address")
	}
	if !cfg.V6Site.IsValid() && !cfg.V4Site.IsValid() {
		return nil, errors.New("relay: a site needs an IPv6 /96, an IPv4 address, or both")
	}
	r := &Relay{
		cfg:          cfg,
		nonceSecrets: map[int64][KeySize]byte{},
		nodes:        map[[KeySize]byte]*node{},
		pairs:        map[[32]byte]*pairState{},
		byV6:         map[uint32][]*pairState{},
		byV4:         map[uint16][]*pairState{},
		sources:      map[netip.AddrPort]map[[KeySize]byte]bool{},
		pending:      map[pendKey]*pending{},
		indices:      map[pendKey]*idxOwner{},
		precommit:    map[precommitKey]time.Time{},
		failures:     newWindowCounter[netip.Prefix](failureLimit, failureWindow),
		successes:    newWindowCounter[[KeySize]byte](successLimit, successWindow),
		nonces:       newSlotCounter(nonceLimit, nonceWindow, nonceSlots),
		metrics:      newMetrics(),
	}
	if _, err := io.ReadFull(cfg.Rand, r.bootID[:]); err != nil {
		return nil, err
	}
	k, err := newRelayKey(private, time.Time{})
	if err != nil {
		return nil, err
	}
	r.keys = []relayKey{k}
	return r, nil
}

func newRelayKey(private [KeySize]byte, acceptUntil time.Time) (relayKey, error) {
	pub, err := PublicKey(private)
	if err != nil {
		return relayKey{}, err
	}
	return relayKey{priv: private, pub: pub, acceptUntil: acceptUntil}, nil
}

// ID is the relay's id: its current public key.
func (r *Relay) ID() [KeySize]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keys[0].pub
}

// Metrics is the relay's counters.
func (r *Relay) Metrics() *Metrics { return r.metrics }

// Rotate installs a new current key. The old one is still accepted for hellos until acceptUntil (the new
// key's publication plus RelayKeyOverlap); a revoked key is passed with a zero acceptUntil and gets no
// overlap at all.
func (r *Relay) Rotate(now time.Time, private [KeySize]byte, previousAcceptUntil time.Time) error {
	k, err := newRelayKey(private, time.Time{})
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.keys[0]
	r.keys = []relayKey{k}
	if previousAcceptUntil.After(now) && prev.pub != k.pub {
		prev.acceptUntil = previousAcceptUntil
		r.keys = append(r.keys, prev)
	}
	r.rekeyed()
	return nil
}

// rekeyed re-derives every hello key and drops each source last verified under a key the relay no longer
// holds: a revoked key's sources go at once, so whoever forged them under a stolen key keeps nothing.
func (r *Relay) rekeyed() {
	held := map[[KeySize]byte]bool{}
	for _, k := range r.keys {
		held[k.pub] = true
	}
	for _, n := range r.nodes {
		r.deriveHelloKeys(n)
		for a, s := range n.sources {
			if !held[s.via] {
				r.dropSource(n, a)
			}
		}
	}
}

// deriveHelloKeys computes k for a node under every relay key held: two per tunnel key while an overlap
// runs. A tunnel key whose X25519 output is all zero gets no k, so it can never verify.
func (r *Relay) deriveHelloKeys(n *node) {
	n.hello = map[[KeySize]byte][KeySize]byte{}
	for _, rk := range r.keys {
		k, err := HelloKey(rk.priv, n.tunnel, n.tunnel, rk.pub)
		if err != nil {
			continue
		}
		n.hello[rk.pub] = k
	}
}

// SetList replaces the permitted pair list. Verified sources of a tunnel key that stays listed survive; a
// tunnel key that leaves the list (a revocation, or a re-mint replacing it) loses its sources at once, and
// a pair whose tunnel keys changed starts again with no commit.
//
// Two identities may name one tunnel key: a host that enrolled again with the key it had. ParseList has seen each
// prove that it holds the key, so it is one node, and every pair of either keeps its own place, commits and indexes.
func (r *Relay) SetList(now time.Time, l *List) {
	r.mu.Lock()
	defer r.mu.Unlock()
	nodes := map[[KeySize]byte]*node{}
	pairs := map[[32]byte]*pairState{}
	rejected := l.Rejected
	for _, p := range l.Pairs {
		var ns [2]*node
		ok := true
		for i, s := range p.Sides {
			n := nodes[s.TunnelKey]
			if n == nil {
				if n = r.nodes[s.TunnelKey]; n == nil {
					n = &node{tunnel: s.TunnelKey, mac1: mac1Key(s.TunnelKey), sources: map[netip.AddrPort]*source{}}
					r.deriveHelloKeys(n)
				}
				if len(n.hello) == 0 {
					ok = false
					break
				}
			}
			n.identity = s.Identity
			ns[i] = n
		}
		if !ok {
			rejected++
			continue
		}
		ps := r.pairs[p.Tag]
		if ps == nil || ps.sides[0].node != ns[0] || ps.sides[1].node != ns[1] {
			if ps != nil {
				r.forgetPair(ps)
			}
			ps = &pairState{tag: p.Tag}
		}
		ps.sides[0].node, ps.sides[1].node = ns[0], ns[1]
		pairs[p.Tag] = ps
		for _, n := range ns {
			nodes[n.tunnel] = n
		}
	}
	for tk, n := range r.nodes {
		if nodes[tk] != n {
			for a := range n.sources {
				r.unlinkSource(a, tk)
			}
		}
	}
	for tag, ps := range r.pairs {
		if pairs[tag] == nil {
			r.forgetPair(ps)
		}
	}
	r.nodes, r.pairs = nodes, pairs
	r.byV6, r.byV4 = map[uint32][]*pairState{}, map[uint16][]*pairState{}
	for _, n := range nodes {
		n.pairs = n.pairs[:0]
	}
	shared := 0
	for _, ps := range pairs {
		ps.sides[0].node.pairs = append(ps.sides[0].node.pairs, ps)
		ps.sides[1].node.pairs = append(ps.sides[1].node.pairs, ps)
		r.byV6[tagLow32(ps.tag)] = append(r.byV6[tagLow32(ps.tag)], ps)
		port := tagPort(ps.tag)
		r.byV4[port] = append(r.byV4[port], ps)
		if len(r.byV4[port]) == 2 {
			shared++
		}
	}
	r.listAt = now
	r.listRejected = rejected
	r.metrics.setList(len(pairs), rejected, shared, l.SharedKeys)
}

// forgetPair drops the per-pair state: its pending initiations, its indices and its forward limits.
func (r *Relay) forgetPair(ps *pairState) {
	for i := range ps.sides {
		for _, idx := range ps.sides[i].pending {
			delete(r.pending, pendKey{tag: ps.tag, idx: idx})
		}
		ps.sides[i].pending, ps.sides[i].spilled = nil, nil
	}
	for _, idx := range ps.indices {
		delete(r.indices, pendKey{tag: ps.tag, idx: idx})
	}
	ps.indices = nil
	for k := range r.precommit {
		if k.tag == ps.tag {
			delete(r.precommit, k)
		}
	}
}

func (r *Relay) unlinkSource(a netip.AddrPort, tk [KeySize]byte) {
	if m := r.sources[a]; m != nil {
		delete(m, tk)
		if len(m) == 0 {
			delete(r.sources, a)
		}
	}
}

// dropSource removes a verified source of a node, and every commit that named it.
func (r *Relay) dropSource(n *node, a netip.AddrPort) {
	delete(n.sources, a)
	r.unlinkSource(a, n.tunnel)
	for _, ps := range n.pairs {
		for i := range ps.sides {
			if ps.sides[i].node != n {
				continue
			}
			delete(ps.sides[i].spilled, a)
			if ps.sides[i].committed == a {
				ps.sides[i].committed = netip.AddrPort{}
			}
		}
	}
}

func (r *Relay) committedAnywhere(n *node, a netip.AddrPort) bool {
	for _, ps := range n.pairs {
		for i := range ps.sides {
			if ps.sides[i].node == n && ps.sides[i].committed == a {
				return true
			}
		}
	}
	return false
}

// pairsAt is the pairs served at a relay endpoint: one on IPv6 (the address names the pair), any number on
// a shared IPv4 port, whose binds are then told apart by key and index.
func (r *Relay) pairsAt(local netip.AddrPort) []*pairState {
	a := local.Addr().Unmap()
	if r.cfg.V6Site.IsValid() && a.Is6() && local.Port() == r.cfg.V6Port && r.cfg.V6Site.Contains(a) {
		b := a.As16()
		return r.byV6[binary.BigEndian.Uint32(b[12:])]
	}
	if r.cfg.V4Site.IsValid() && a == r.cfg.V4Site.Unmap() {
		return r.byV4[local.Port()]
	}
	return nil
}

// ours reports whether a datagram arrived on one of the relay's own endpoints.
func (r *Relay) ours(local netip.AddrPort) bool {
	a := local.Addr().Unmap()
	if r.cfg.V6Site.IsValid() && a.Is6() && local.Port() == r.cfg.V6Port && r.cfg.V6Site.Contains(a) {
		return true
	}
	return r.cfg.V4Site.IsValid() && a == r.cfg.V4Site.Unmap() && local.Port() >= 49152
}

// Handle takes one datagram that arrived at local from remote and returns what to send.
func (r *Relay) Handle(now time.Time, local, remote netip.AddrPort, b []byte) []Packet {
	r.mu.Lock()
	defer r.mu.Unlock()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if !r.ours(local) {
		r.metrics.drop("not_ours")
		return nil
	}
	if IsControl(b) {
		return r.control(now, local, remote, b)
	}
	msg, ok := parseWG(b)
	if !ok {
		r.metrics.drop("malformed")
		return nil
	}
	switch msg.typ {
	case wgInitiation:
		return r.initiation(now, local, remote, msg, b)
	case wgResponse:
		return r.response(now, local, remote, msg, b)
	default:
		return r.byIndex(now, local, remote, msg, b)
	}
}

// --- The hello ---

func (r *Relay) nonceSecret(now time.Time, hour int64, create bool) ([KeySize]byte, bool) {
	s, ok := r.nonceSecrets[hour]
	if ok || !create {
		return s, ok
	}
	if _, err := io.ReadFull(r.cfg.Rand, s[:]); err != nil {
		return s, false
	}
	r.nonceSecrets[hour] = s
	for h := range r.nonceSecrets {
		if h < hour-1 {
			delete(r.nonceSecrets, h)
		}
	}
	return s, true
}

func bucketOf(t time.Time) int64 { return t.Unix() / int64(nonceBucket/time.Second) }
func hourOf(bucket int64) int64 {
	return bucket * int64(nonceBucket/time.Second) / int64(nonceSecretPeriod/time.Second)
}

// nonceFor is MAC(relay secret, source, bucket). The secret is the one in force for the bucket's hour, so the
// previous hour's secret is accepted for exactly one bucket after the rotation.
func (r *Relay) nonceFor(now time.Time, src netip.AddrPort, bucket int64, create bool) ([MACSize]byte, bool) {
	s, ok := r.nonceSecret(now, hourOf(bucket), create)
	if !ok {
		return [MACSize]byte{}, false
	}
	var bb [8]byte
	binary.BigEndian.PutUint64(bb[:], uint64(bucket))
	return mac16(s[:], addrPortBytes(src), bb[:]), true
}

func (r *Relay) nonceOK(now time.Time, src netip.AddrPort, got [MACSize]byte) bool {
	cur := bucketOf(now)
	for _, b := range []int64{cur, cur - 1} {
		if want, ok := r.nonceFor(now, src, b, false); ok && subtle.ConstantTimeCompare(want[:], got[:]) == 1 {
			return true
		}
	}
	return false
}

func (r *Relay) control(now time.Time, local, remote netip.AddrPort, b []byte) []Packet {
	m, err := ParseControl(b)
	if err != nil {
		r.metrics.drop("malformed")
		return nil
	}
	switch m := m.(type) {
	case NonceRequest:
		if !r.nonces.allow(now, remote) {
			r.metrics.drop("nonce_reply_limit")
			return nil
		}
		nonce, ok := r.nonceFor(now, remote, bucketOf(now), true)
		if !ok {
			r.metrics.drop("no_entropy")
			return nil
		}
		r.metrics.inc("nonce_replies")
		reply := NonceReply{Cookie: m.Cookie, BootID: r.bootID, Nonce: nonce, Observed: remote}
		return []Packet{{From: local, To: remote, Data: reply.Marshal()}}
	case Hello:
		return r.hello(now, local, remote, m)
	default:
		// A node never sends a reply kind to a relay.
		r.metrics.drop("malformed")
		return nil
	}
}

func (r *Relay) relayKeyFor(now time.Time, id [KeySize]byte) (relayKey, bool) {
	for i, k := range r.keys {
		if k.pub == id && (i == 0 || now.Before(k.acceptUntil)) {
			return k, true
		}
	}
	return relayKey{}, false
}

func (r *Relay) answer(local, remote netip.AddrPort, m Hello, code byte) []Packet {
	a := Answer{Code: code, Cookie: m.Cookie, HelloMAC: m.MAC, BootID: r.bootID}
	return []Packet{{From: local, To: remote, Data: a.Marshal()}}
}

// fail charges a failed hello to its source prefix, never to the key or identity it names, and answers it
// only inside that budget.
func (r *Relay) fail(now time.Time, local, remote netip.AddrPort, m Hello, reason string, code byte) []Packet {
	r.metrics.drop(reason)
	if !r.failures.allow(now, sourcePrefix(remote.Addr())) {
		r.metrics.drop("failure_budget")
		return nil
	}
	if code == 0 {
		return nil
	}
	return r.answer(local, remote, m, code)
}

func (r *Relay) hello(now time.Time, local, remote netip.AddrPort, m Hello) []Packet {
	start := time.Now()
	defer func() { r.metrics.observeVerify(time.Since(start)) }()
	// The pre-filter: one MAC, before any lookup.
	if !r.nonceOK(now, remote, m.Nonce) {
		r.metrics.drop("bad_nonce")
		return nil
	}
	rk, ok := r.relayKeyFor(now, m.RelayID)
	if !ok {
		return r.fail(now, local, remote, m, "unknown_relay_key", AnswerUnknownRelayKey)
	}
	n := r.nodes[m.TunnelKey]
	if n == nil {
		return r.fail(now, local, remote, m, "unknown_key", AnswerUnknownKey)
	}
	k, ok := n.hello[rk.pub]
	if !ok {
		return r.fail(now, local, remote, m, "unknown_key", AnswerUnknownKey)
	}
	want := HelloMAC(k, m.Nonce, remote, m.RelayID)
	if subtle.ConstantTimeCompare(want[:], m.MAC[:]) != 1 {
		return r.fail(now, local, remote, m, "bad_mac", 0)
	}
	if rk.pub != r.keys[0].pub {
		r.metrics.inc("hellos_previous_key")
	}
	s := n.sources[remote]
	if s == nil {
		if !r.successes.allow(now, n.tunnel) {
			r.metrics.drop("success_budget")
			return nil
		}
		r.evictFor(n)
		s = &source{verifiedAt: now}
		n.sources[remote] = s
		if r.sources[remote] == nil {
			r.sources[remote] = map[[KeySize]byte]bool{}
		}
		r.sources[remote][n.tunnel] = true
		r.metrics.inc("sources_verified")
		r.cfg.Logf("relay: verified a source for identity %s", hex.EncodeToString(n.identity[:]))
	} else {
		r.metrics.inc("hellos_refreshed")
	}
	s.verifiedAt, s.lastSeen, s.via = now, now, rk.pub
	r.metrics.inc("hellos_verified")
	return r.answer(local, remote, m, AnswerVerified)
}

// evictFor makes room for one more verified source: at most maxSources per node, the oldest uncommitted one
// going first. A committed source is never evicted (a node committed on more pairs than that keeps them
// all), and only the node can verify an address, so no one else can place or evict a source.
func (r *Relay) evictFor(n *node) {
	if len(n.sources) < maxSources {
		return
	}
	var unc []netip.AddrPort
	for a := range n.sources {
		if !r.committedAnywhere(n, a) {
			unc = append(unc, a)
		}
	}
	sort.Slice(unc, func(i, j int) bool { return n.sources[unc[i]].lastSeen.Before(n.sources[unc[j]].lastSeen) })
	for _, a := range unc {
		if len(n.sources) < maxSources {
			break
		}
		r.dropSource(n, a)
		r.metrics.inc("sources_evicted")
	}
}

// --- The handshake ---

// verifiedDestinations is the forward set of a side before a commit: its verified sources, newest first,
// at most maxSources plus any committed on other pairs.
func (r *Relay) verifiedDestinations(n *node) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(n.sources))
	for a := range n.sources {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return n.sources[out[i]].lastSeen.After(n.sources[out[j]].lastSeen)
	})
	return out
}

func (r *Relay) initiation(now time.Time, local, remote netip.AddrPort, msg wgMessage, b []byte) []Packet {
	keys := r.sources[remote]
	if len(keys) == 0 {
		r.metrics.drop("unverified_source")
		return nil
	}
	var ps *pairState
	side := -1
	for _, p := range r.pairsAt(local) {
		for s := 0; s < 2; s++ {
			if keys[p.sides[s].node.tunnel] && mac1Valid(b, p.sides[1-s].node.mac1) {
				ps, side = p, s
				break
			}
		}
		if ps != nil {
			break
		}
	}
	if ps == nil {
		r.metrics.drop("no_pair")
		return nil
	}
	resp := &ps.sides[1-side]
	pe := &pending{side: side, from: remote, to: map[netip.AddrPort]bool{}, at: now}
	var out []Packet
	if resp.committed.IsValid() {
		pe.to[resp.committed] = true
		out = append(out, Packet{From: local, To: resp.committed, Data: b})
	} else {
		for _, dst := range r.verifiedDestinations(resp.node) {
			pk := precommitKey{tag: ps.tag, side: 1 - side, from: remote, dest: dst}
			if last, ok := r.precommit[pk]; ok && now.Sub(last) < precommitInterval {
				r.metrics.drop("precommit_forward_limit")
				continue
			}
			r.precommit[pk] = now
			pe.to[dst] = true
			out = append(out, Packet{From: local, To: dst, Data: b})
		}
	}
	if len(out) == 0 {
		if !resp.committed.IsValid() && len(resp.node.sources) == 0 {
			r.metrics.drop("no_destination")
		}
		return nil
	}
	r.addPending(ps, msg.sender, pe)
	r.metrics.inc("initiations_forwarded")
	return out
}

func (r *Relay) response(now time.Time, local, remote netip.AddrPort, msg wgMessage, b []byte) []Packet {
	keys := r.sources[remote]
	if len(keys) == 0 {
		r.metrics.drop("unverified_source")
		return nil
	}
	var ps *pairState
	var pe *pending
	for _, p := range r.pairsAt(local) {
		if x := r.pending[pendKey{tag: p.tag, idx: msg.receiver}]; x != nil {
			ps, pe = p, x
			break
		}
	}
	if pe == nil {
		if ps, pe = r.spilledInitiation(now, local, remote, keys, b); pe == nil {
			r.metrics.drop("no_initiation")
			return nil
		}
		r.metrics.inc("pending_recovered")
	}
	respSide := 1 - pe.side
	if !keys[ps.sides[respSide].node.tunnel] {
		r.metrics.drop("unverified_source")
		return nil
	}
	if !pe.to[remote] {
		r.metrics.drop("not_forwarded")
		return nil
	}
	if !mac1Valid(b, ps.sides[pe.side].node.mac1) {
		r.metrics.drop("bad_mac1")
		return nil
	}
	r.commit(now, ps, pe.side, pe.from)
	r.commit(now, ps, respSide, remote)
	if s := ps.sides[respSide].node.sources[remote]; s != nil && ps.sides[respSide].committed == remote {
		s.lastSeen = now
	}
	r.addIndex(ps, msg.receiver, pe.side, now)
	r.addIndex(ps, msg.sender, respSide, now)
	r.dropPending(ps, pe.side, msg.receiver)
	r.metrics.inc("handshakes_committed")
	return []Packet{{From: local, To: pe.from, Data: b}}
}

// spilledInitiation finds what a response answers when its index is no longer remembered: an initiation of a
// source that went past its quota, forwarded to where this response comes from. Among several such sources the
// one with the newest hello is taken, because a hello is the one thing only the node itself can send.
func (r *Relay) spilledInitiation(now time.Time, local, remote netip.AddrPort, keys map[[KeySize]byte]bool,
	b []byte) (*pairState, *pending) {
	for _, p := range r.pairsAt(local) {
		for side := range p.sides {
			s := &p.sides[side]
			if len(s.spilled) == 0 || !keys[p.sides[1-side].node.tunnel] || !mac1Valid(b, s.node.mac1) {
				continue
			}
			var from netip.AddrPort
			var newest time.Time
			for a, sp := range s.spilled {
				src := s.node.sources[a]
				if src == nil || !sp.to[remote] || now.Sub(sp.at) > pendingLifetime {
					continue
				}
				if !from.IsValid() || src.verifiedAt.After(newest) {
					from, newest = a, src.verifiedAt
				}
			}
			if from.IsValid() {
				return p, &pending{side: side, from: from, to: s.spilled[from].to, at: s.spilled[from].at}
			}
		}
	}
	return nil, nil
}

// spillPending moves a side's initiation out of the pending map into its source's spill.
func (r *Relay) spillPending(ps *pairState, side int, idx uint32) {
	pe := r.pending[pendKey{tag: ps.tag, idx: idx}]
	r.dropPending(ps, side, idx)
	r.metrics.inc("pending_evicted")
	s := &ps.sides[side]
	if pe == nil || s.node.sources[pe.from] == nil {
		return
	}
	sp := s.spilled[pe.from]
	if sp == nil {
		sp = &spill{to: map[netip.AddrPort]bool{}}
		if s.spilled == nil {
			s.spilled = map[netip.AddrPort]*spill{}
		}
		s.spilled[pe.from] = sp
	}
	resp := ps.sides[1-side].node
	for a := range sp.to {
		if resp.sources[a] == nil {
			delete(sp.to, a) // no longer an address a response is taken from
		}
	}
	for a := range pe.to {
		sp.to[a] = true
	}
	sp.at = pe.at
}

// addPending remembers an initiation under its source's quota, spilling that source's oldest past it.
func (r *Relay) addPending(ps *pairState, idx uint32, pe *pending) {
	k := pendKey{tag: ps.tag, idx: idx}
	if old := r.pending[k]; old != nil {
		r.dropPending(ps, old.side, idx)
	}
	s := &ps.sides[pe.side]
	held, oldest := 0, 0
	for i := len(s.pending) - 1; i >= 0; i-- {
		if p := r.pending[pendKey{tag: ps.tag, idx: s.pending[i]}]; p != nil && p.from == pe.from {
			held, oldest = held+1, i
		}
	}
	if held >= maxPendingPerSource {
		r.spillPending(ps, pe.side, s.pending[oldest])
	} else if len(s.pending) >= maxPendingPerSide {
		r.spillPending(ps, pe.side, s.pending[0])
	}
	s.pending = append(s.pending, idx)
	r.pending[k] = pe
}

// addIndex records which side of a pair owns a receiver index, evicting the pair's oldest past the cap.
func (r *Relay) addIndex(ps *pairState, idx uint32, side int, now time.Time) {
	r.dropIndex(ps, idx)
	if len(ps.indices) >= maxIndicesPerPair {
		r.dropIndex(ps, ps.indices[0])
		r.metrics.inc("indices_evicted")
	}
	ps.indices = append(ps.indices, idx)
	r.indices[pendKey{tag: ps.tag, idx: idx}] = &idxOwner{side: side, lastSeen: now}
}

// dropIndex forgets one receiver index of a pair.
func (r *Relay) dropIndex(ps *pairState, idx uint32) {
	delete(r.indices, pendKey{tag: ps.tag, idx: idx})
	if i := slices.Index(ps.indices, idx); i >= 0 {
		ps.indices = slices.Delete(ps.indices, i, i+1)
	}
}

// dropPending forgets one pending initiation of a side.
func (r *Relay) dropPending(ps *pairState, side int, idx uint32) {
	delete(r.pending, pendKey{tag: ps.tag, idx: idx})
	s := &ps.sides[side]
	for i, x := range s.pending {
		if x == idx {
			s.pending = append(s.pending[:i], s.pending[i+1:]...)
			return
		}
	}
}

// commit binds a side to a source, at most one change per side per 5 s.
func (r *Relay) commit(now time.Time, ps *pairState, side int, a netip.AddrPort) {
	s := &ps.sides[side]
	if s.committed == a {
		return
	}
	if _, ok := s.node.sources[a]; !ok {
		return
	}
	if s.committed.IsValid() && now.Sub(s.changedAt) < rebindInterval {
		r.metrics.drop("rebind_limit")
		r.cfg.Logf("relay: rebind refused by the limit for identity %s", hex.EncodeToString(s.node.identity[:]))
		return
	}
	if s.committed.IsValid() {
		r.metrics.inc("rebinds")
	}
	s.committed, s.changedAt = a, now
	r.metrics.inc("commits")
	r.cfg.Logf("relay: committed a source for identity %s", hex.EncodeToString(s.node.identity[:]))
}

// byIndex forwards a type 3 or type 4 to the committed side that owns its receiver index. It never
// rebinds: a packet from an unknown source is forwarded, and that is all.
func (r *Relay) byIndex(now time.Time, local, remote netip.AddrPort, msg wgMessage, b []byte) []Packet {
	for _, p := range r.pairsAt(local) {
		o := r.indices[pendKey{tag: p.tag, idx: msg.receiver}]
		if o == nil {
			continue
		}
		dst := p.sides[o.side].committed
		if !dst.IsValid() {
			r.metrics.drop("uncommitted")
			return nil
		}
		o.lastSeen = now
		other := &p.sides[1-o.side]
		if other.committed == remote {
			if s := other.node.sources[remote]; s != nil {
				s.lastSeen = now
			}
		}
		if msg.typ == wgTransport {
			r.metrics.inc("data_forwarded")
		}
		return []Packet{{From: local, To: dst, Data: b}}
	}
	r.metrics.drop("unknown_index")
	return nil
}

// Sweep expires what has aged out: verified sources 90 s after their last hello or committed packet,
// pending initiations, idle indices, forward limits, budgets, an old nonce secret, and a previous relay key
// past its overlap. The server calls it once a second.
func (r *Relay) Sweep(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.nodes {
		for a, s := range n.sources {
			if now.Sub(s.lastSeen) > verifiedLifetime {
				r.dropSource(n, a)
				r.metrics.inc("sources_expired")
			}
		}
	}
	for k, p := range r.pending {
		if now.Sub(p.at) > pendingLifetime {
			if ps := r.pairs[k.tag]; ps != nil {
				r.dropPending(ps, p.side, k.idx)
			} else {
				delete(r.pending, k)
			}
		}
	}
	for _, ps := range r.pairs {
		for i := range ps.sides {
			for a, sp := range ps.sides[i].spilled {
				if now.Sub(sp.at) > pendingLifetime {
					delete(ps.sides[i].spilled, a)
				}
			}
		}
	}
	for k, o := range r.indices {
		if now.Sub(o.lastSeen) > indexLifetime {
			if ps := r.pairs[k.tag]; ps != nil {
				r.dropIndex(ps, k.idx)
			} else {
				delete(r.indices, k)
			}
		}
	}
	for k, t := range r.precommit {
		if now.Sub(t) >= precommitInterval {
			delete(r.precommit, k)
		}
	}
	r.failures.sweep(now)
	r.successes.sweep(now)
	cur := hourOf(bucketOf(now))
	for h := range r.nonceSecrets {
		if h < cur-1 {
			delete(r.nonceSecrets, h)
		}
	}
	if len(r.keys) > 1 && !now.Before(r.keys[1].acceptUntil) {
		r.keys = r.keys[:1]
		r.rekeyed()
	}
	verified, committed := 0, 0
	for _, n := range r.nodes {
		verified += len(n.sources)
	}
	for _, ps := range r.pairs {
		for i := range ps.sides {
			if ps.sides[i].committed.IsValid() {
				committed++
			}
		}
	}
	r.metrics.setState(verified, committed, now.Sub(r.listAt))
}
