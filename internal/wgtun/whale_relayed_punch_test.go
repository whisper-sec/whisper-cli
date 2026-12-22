// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// whale_relayed_punch_test.go is a RELAYED pair punched through two NATs, against real devices.
//
// Each node is our own Tunnel, with its own box, and with a NAT in front of it. The NAT is a stateful
// filter in the node's UDP bind: a packet from an address this node has not sent to within the mapping
// lifetime is dropped, which is what a port-preserving NAT with endpoint-dependent filtering does (the
// common consumer NAT, and the one a punch exists for). The mapping is the node's own socket, so the
// endpoint the box would observe is the socket itself. With that filter, ONE side's handshake can never
// get through on its own: the far NAT drops it. Only both ends sending inside one mapping lifetime does,
// which is exactly the property the plane's shared window is there to give.
//
// TestRelayedPunch_TwoNatsMissedWindowsNeverMeet is the control that proves the filter is real: the same
// two nodes, given windows that do not overlap, never handshake.

// natBind is a node's NAT: the platform bind with a stateful filter on what it receives. It also keeps
// every send per destination, so a test can say WHEN this node sent at its peer.
type natBind struct {
	conn.Bind
	life  time.Duration
	delay time.Duration // how long a packet takes to arrive, which is what lets two handshakes cross

	mu      sync.Mutex
	sentTo  map[string]time.Time
	sends   map[string][]time.Time
	dropped map[string]int
	onClose func()
	// cut is the sources this NAT drops whatever this node sent to them: a filter on one side that
	// refuses one direction of a pair mid-session (a firewall rule, a mapping the NAT lost),.
	cut map[string]bool
	// kinds is every send per destination with its WireGuard message type (1 initiation, 2 response,
	// 3 cookie, 4 transport), so a test can say not only when this node sent but what.
	kinds map[string][]sentKind
	// recvd is every packet this NAT let through to the device, per source, with its type and when the
	// device took it off the socket: what a node was handed, as against what it then counted.
	recvd map[string][]sentKind
	// mangle is the sources whose packets this NAT lets through damaged (the last byte of the
	// authentication tag flipped): handed to the device, which cannot count them. A blackhole, for the
	// control that a test can tell one from silence.
	mangle map[string]bool
	// droppedAt is each drop counted in dropped, per source, with its time and type, so a test can
	// place what this NAT refused inside a window as it places what it let through (recvd),.
	droppedAt map[string][]sentKind
}

// sentKind is one send: when, the WireGuard message type in its first byte, and its length on the wire.
type sentKind struct {
	at   time.Time
	typ  byte
	size int
}

// keepaliveMessageSize is a WireGuard transport message that carries no packet: the 16-byte header and the
// 16-byte authentication tag. Anything longer carries a packet.
const keepaliveMessageSize = 32

// dataMessages counts the transport messages carrying a packet that this NAT sent to peer and let through
// from it. Each is recorded BEFORE the socket call (a send) or before the device is handed it (a receive),
// so a packet whose consequence the test has already seen is always counted: the device's own tx_bytes is
// added only after the send returns, and a starved sender can be overtaken by the far side's answer.
// A packet the mangle switch damaged counts too, though the device cannot decrypt it, so a test that counts
// with this sets no mangle.
func (n *natBind) dataMessages(peer string) (sent, received int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, k := range n.kinds[peer] {
		if k.typ == 4 && k.size > keepaliveMessageSize {
			sent++
		}
	}
	for _, k := range n.recvd[peer] {
		if k.typ == 4 && k.size > keepaliveMessageSize {
			received++
		}
	}
	return sent, received
}

func newNatBind(life time.Duration) *natBind {
	return &natBind{
		Bind: conn.NewDefaultBind(), life: life,
		sentTo: map[string]time.Time{}, sends: map[string][]time.Time{}, dropped: map[string]int{},
		cut: map[string]bool{}, kinds: map[string][]sentKind{}, recvd: map[string][]sentKind{},
		mangle: map[string]bool{}, droppedAt: map[string][]sentKind{},
	}
}

func (n *natBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	now := time.Now()
	dst := ep.DstToString()
	n.mu.Lock()
	n.sentTo[dst] = now
	for _, b := range bufs {
		n.sends[dst] = append(n.sends[dst], now)
		var typ byte
		if len(b) > 0 {
			typ = b[0]
		}
		n.kinds[dst] = append(n.kinds[dst], sentKind{at: now, typ: typ, size: len(b)})
	}
	n.mu.Unlock()
	return n.Bind.Send(bufs, ep)
}

// Open wraps every receive function. A filtered packet is left in the batch with size zero, which
// wireguard-go skips as too short to be a message: the device reads its packets from its own buffers by
// index, so the batch cannot be compacted.
func (n *natBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := n.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	out := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		out[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			cnt, rerr := fn(packets, sizes, eps)
			if cnt > 0 && n.delay > 0 {
				time.Sleep(n.delay)
			}
			now := time.Now()
			n.mu.Lock()
			for j := 0; j < cnt; j++ {
				src := eps[j].DstToString()
				if last, ok := n.sentTo[src]; !ok || now.Sub(last) > n.life || n.cut[src] {
					var typ byte
					if sizes[j] > 0 {
						typ = packets[j][0]
					}
					n.droppedAt[src] = append(n.droppedAt[src], sentKind{at: now, typ: typ, size: sizes[j]})
					sizes[j] = 0
					n.dropped[src]++
				} else if sizes[j] > 0 {
					n.recvd[src] = append(n.recvd[src], sentKind{at: now, typ: packets[j][0], size: sizes[j]})
					if n.mangle[src] {
						packets[j][sizes[j]-1] ^= 0xff
					}
				}
			}
			n.mu.Unlock()
			return cnt, rerr
		}
	}
	return out, actual, nil
}

// setOnClose installs a function the bind runs when the device closes it, before the sockets go.
func (n *natBind) setOnClose(f func()) {
	n.mu.Lock()
	n.onClose = f
	n.mu.Unlock()
}

// Close runs the onClose hook, if any, and then closes the sockets.
func (n *natBind) Close() error {
	n.mu.Lock()
	f := n.onClose
	n.mu.Unlock()
	if f != nil {
		f()
	}
	return n.Bind.Close()
}

// cutFrom drops everything from src from now on, and healFrom lets it through again: one direction of a
// pair, refused on this side.
func (n *natBind) cutFrom(src string) {
	n.mu.Lock()
	n.cut[src] = true
	n.mu.Unlock()
}

func (n *natBind) healFrom(src string) {
	n.mu.Lock()
	delete(n.cut, src)
	n.mu.Unlock()
}

func (n *natBind) sendsTo(dst string) []time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]time.Time(nil), n.sends[dst]...)
}

func (n *natBind) droppedFrom(src string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.dropped[src]
}

// droppedBySource is a copy of every drop count this NAT holds, by the source it dropped from, so a failure can
// show drops that came from an endpoint the far node no longer reports.
func (n *natBind) droppedBySource() map[string]int {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make(map[string]int, len(n.dropped))
	for k, v := range n.dropped {
		out[k] = v
	}
	return out
}

// sentKindsTo is every message this node sent to dst, in order, and receivedFrom every message this NAT let
// through from src, in the order the device was handed them: a copy, read under the NAT's lock.
func (n *natBind) sentKindsTo(dst string) []sentKind {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]sentKind(nil), n.kinds[dst]...)
}

func (n *natBind) receivedFrom(src string) []sentKind {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]sentKind(nil), n.recvd[src]...)
}

// kindsSince is a failure message's view of messages: each one's type, in ms from since.
func kindsSince(ks []sentKind, since time.Time) string {
	if len(ks) == 0 {
		return "nothing"
	}
	var b strings.Builder
	for _, k := range ks {
		fmt.Fprintf(&b, " %dms:type %d", k.at.Sub(since).Milliseconds(), k.typ)
	}
	return strings.TrimSpace(b.String())
}

// natNode is one node: a keypair, an overlay /128, its box, its NAT and its tunnel.
type natNode struct {
	tun    *Tunnel
	nat    *natBind
	addr   netip.Addr
	pubHex string
	box    *relayBox
}

// endpoint is where the node's NAT maps it, which is what a box observes and hands to the far side.
func (n *natNode) endpoint(t *testing.T) string {
	t.Helper()
	return netip.AddrPortFrom(mustAddr(t, "::1"), uint16(n.tun.ListenPort())).String()
}

// startNatNode brings up one NATed node. serve is what its box answers for besides its own address:
// pass the far node's /128 to give the relay a path to it, or nothing to make any traffic that reaches
// the far node prove the DIRECT path carried it.
func startNatNode(t *testing.T, addr string, nat *natBind, serve []netip.Addr, echoPort int, opts Options) *natNode {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	pubHex, _ := keyBase64ToHex(kp.PublicKeyBase64)
	self := mustAddr(t, addr)
	box := startRelayBox(t, pubHex, self, append([]netip.Addr{mustAddr(t, "2a04:2a01:0:53::1")}, serve...), echoPort)
	cfg, err := FromWgQuick(box.pubB64, netip.AddrPortFrom(mustAddr(t, "::1"), uint16(box.udpPort)).String(),
		self.String(), box.serverIP.String(), "", "", kp.PrivateKeyHex)
	if err != nil {
		t.Fatalf("FromWgQuick: %v", err)
	}
	cfg.Keepalive = 1
	if nat != nil {
		opts.Listen = holdOn(nat)
		if opts.Listen == nil {
			t.Fatal("could not open the NATed bind")
		}
	}
	tun, err := Start(cfg, opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(tun.Stop)
	return &natNode{tun: tun, nat: nat, addr: self, pubHex: pubHex, box: box}
}

// echoOn serves an echo on the node's own /128 inside its tunnel, which a direct peer reaches.
func (n *natNode) echoOn(t *testing.T, port int) {
	t.Helper()
	ln, err := n.tun.tnet.ListenTCP(&net.TCPAddr{IP: n.addr.AsSlice(), Port: port})
	if err != nil {
		t.Fatalf("listen on the node's own /128: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
}

// relayedPeer is the peer a relayed row with punch advice becomes: the far node's key, the endpoint the
// box saw it arrive from, and the shared window.
func relayedPeer(t *testing.T, far *natNode, w Rendezvous) Peer {
	return Peer{
		Address:      far.addr,
		PublicKeyHex: far.pubHex,
		Endpoint:     far.endpoint(t),
		Name:         "far",
		Path:         pathDirectPunch,
		Candidates:   []Candidate{{Endpoint: far.endpoint(t), Source: SourceObserved}},
		Rendezvous:   w,
	}
}

// peerSection reads one peer's lines out of the device's own dump: its keepalive and its allowed-ips,
// and whether it is on the device at all.
func peerSection(t *testing.T, tun *Tunnel, peerHex string) (present bool, keepalive string, allowed []string) {
	t.Helper()
	dump, err := tun.dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	in := false
	for _, line := range strings.Split(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch {
		case k == "public_key":
			in = v == peerHex
			present = present || in
		case in && k == "persistent_keepalive_interval":
			keepalive = v
		case in && k == "allowed_ip":
			allowed = append(allowed, v)
		}
	}
	return present, keepalive, allowed
}

// fastOpts are the timings of a test: the production ratios, compressed.
func fastOpts() Options {
	return Options{
		HealthInterval: 50 * time.Millisecond,
		// The box is re-handshaken only on rekey, every two minutes, so a dead-tunnel window shorter than that
		// reads a live box as dead and re-opens the node's sockets in the middle of a test. Production's three
		// minutes, then.
		DeadAfter:       180 * time.Second,
		DirectDeadAfter: 20 * time.Second,
		PunchEvery:      200 * time.Millisecond,
		PathStateDir:    PathStateOff,
	}
}

// TestRelayedPunch_TwoNatsMeetInTheSharedWindowAndGoDirect is the feature: two nodes behind two NATs,
// each given the other's key and observed endpoint and the SAME window, as the plane gives a relayed
// pair. Neither sends before the window; both send in it; the handshake lands; both report
// direct-punch; and traffic for the far /128 flows over the direct path, because the near node's box
// does not carry that address at all.
func TestRelayedPunch_TwoNatsMeetInTheSharedWindowAndGoDirect(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-handshake NAT punch test in -short")
	}
	const echoPort = 7040
	a := startNatNode(t, "2001:db8:4::a", newNatBind(2*time.Second), nil, 7041, fastOpts())
	b := startNatNode(t, "2a04:2a01:4::b", newNatBind(2*time.Second), nil, 7042, fastOpts())
	b.echoOn(t, echoPort)

	// The window opens two seconds on, time for both ends to read their rows first. A host too slow for that,
	// or for the two sends to fall inside one mapping lifetime, costs the pair a window, not the test: the
	// wait below runs past the next window both ends attend after a miss (two periods, the backoff), and
	// what is asserted is how the pair met, not in which window.
	base := time.Now()
	w := Rendezvous{At: base.Add(2 * time.Second), Until: base.Add(3500 * time.Millisecond), Period: 30 * time.Second, Slot: 1000}
	if err := a.tun.SetDirectPeers([]Peer{relayedPeer(t, b, w)}); err != nil {
		t.Fatalf("SetDirectPeers on a: %v", err)
	}
	if err := b.tun.SetDirectPeers([]Peer{relayedPeer(t, a, w)}); err != nil {
		t.Fatalf("SetDirectPeers on b: %v", err)
	}
	// Armed silent: on the device, no keepalive, nothing routed. Read under the peer-write lock, which the window's
	// punch writes under (its keepalive on, one handshake, its keepalive off again), so a host that has already
	// reached the window by now shows the device between writes, never inside a punch. Only a promotion, which a
	// handshake would have to have earned already, writes a keepalive that stays.
	a.tun.peerWrite.Lock()
	present, ka, allowed := peerSection(t, a.tun, b.pubHex)
	promoted := a.tun.PathTo(b.addr) == pathDirectPunch
	a.tun.peerWrite.Unlock()
	if !promoted && (!present || ka != "0" || len(allowed) != 0) {
		t.Fatalf("a timed peer was not armed silent: present=%v keepalive=%q allowed=%v", present, ka, allowed)
	}

	if !waitFor(2*w.Period+liveness, func() bool {
		return a.tun.PathTo(b.addr) == pathDirectPunch && b.tun.PathTo(a.addr) == pathDirectPunch
	}) {
		t.Fatalf("the pair never went direct: a=%+v b=%+v", a.tun.DirectPeers(), b.tun.DirectPeers())
	}
	// The plane's timing was respected, in the order the ends take: a (the lower address) opens the
	// window at its start, b sends half a window later, and neither sent at the other before its turn.
	stagger := w.Until.Sub(w.At) / 2
	for _, n := range []struct {
		name  string
		self  *natNode
		far   *natNode
		after time.Time
	}{{"a", a, b, w.At}, {"b", b, a, w.At.Add(stagger)}} {
		sends := n.self.nat.sendsTo(n.far.endpoint(t))
		if len(sends) == 0 {
			t.Fatalf("%s never sent at its peer, so this test proves nothing about the punch", n.name)
		}
		if sends[0].Before(n.after) {
			t.Fatalf("%s sent at its peer %v BEFORE its turn in the window", n.name, n.after.Sub(sends[0]))
		}
	}
	// And the NAT was in the way: the first end to send had its packet dropped by the far NAT, and the other
	// end's arrived at the door that send opened. In the window's order that is a's packet, dropped by b's NAT;
	// that the order itself lands the first handshake is TheOrderInTheWindowLandsTheFirstHandshakeOverASlowPath's
	// to prove, on a driven clock, since here a starved host may run either end's timer late.
	first, second := a, b
	if sa, sb := a.nat.sendsTo(b.endpoint(t)), b.nat.sendsTo(a.endpoint(t)); sb[0].Before(sa[0]) {
		first, second = b, a
	}
	if second.nat.droppedFrom(first.endpoint(t)) == 0 {
		t.Fatalf("the far NAT never dropped the opening packet of the first end to send (%s), so the NAT was not in the way and this proves nothing",
			first.addr)
	}
	if !routedTo(t, a.tun, b.pubHex, b.addr) || !boxStillHasDefaultRoute(t, a.tun) {
		t.Fatal("the direct path is not what the device routes, or the relay lost ::/0")
	}
	st := a.tun.DirectPeers()[0]
	if st.Punch.Phase != PunchEstablished || st.Punch.WinnerSource != SourceObserved {
		t.Fatalf("state = %+v, want established at the observed endpoint", st)
	}
	// Traffic for b's /128 reaches b. a's box does not answer for that address, so only the direct path
	// can carry it.
	if err := echoThroughTunnel(t, a.tun, net.JoinHostPort(b.addr.String(), strconv.Itoa(echoPort)), liveness); err != nil {
		t.Fatalf("the direct path carries nothing: %v", err)
	}
	// Promoted with its own keepalive, so the far side keeps seeing it on an idle path.
	if _, ka, _ := peerSection(t, a.tun, b.pubHex); ka != strconv.Itoa(directKeepalive) {
		t.Fatalf("a promoted peer's keepalive is %q, want %d", ka, directKeepalive)
	}

	// The cross-box read: the box that has not observed the pair lists b with no advice. A proven path
	// survives it.
	listed, _ := ListedPeer(b.addr.String(), "")
	listed.Hold = true // the verdict a box with no observation gives: unknown
	if err := a.tun.SetDirectPeers([]Peer{listed}); err != nil {
		t.Fatalf("SetDirectPeers (no advice): %v", err)
	}
	if a.tun.PathTo(b.addr) != pathDirectPunch || !routedTo(t, a.tun, b.pubHex, b.addr) {
		t.Fatalf("a read with no advice tore down a proven path: %+v", a.tun.DirectPeers())
	}
	// A read that names a different key for that /128 does not keep it: the plane says the address is
	// someone else's key now.
	other, _ := ListedPeer(b.addr.String(), testPeerKeyB64)
	other.Hold = true
	if err := a.tun.SetDirectPeers([]Peer{other}); err != nil {
		t.Fatalf("SetDirectPeers (another key): %v", err)
	}
	if present, _, _ := peerSection(t, a.tun, b.pubHex); present || a.tun.PathTo(b.addr) != "relayed" {
		t.Fatal("a peer survived a read that names another key for its address")
	}
	// And on b, a read without the row at all is a revocation, promoted or not.
	if err := b.tun.SetDirectPeers(nil); err != nil {
		t.Fatalf("SetDirectPeers (revoked): %v", err)
	}
	if present, _, _ := peerSection(t, b.tun, a.pubHex); present || len(b.tun.DirectPeers()) != 0 {
		t.Fatal("a revoked peer is still on the device")
	}
}

// TestRelayedPunch_TheOrderInTheWindowLandsTheFirstHandshakeOverASlowPath is the case the order exists
// for. Each NAT takes 250 ms to deliver, longer than the 50 ms the two monitors can be apart, so two ends
// that sent together would both have a handshake on the wire before either arrived: each would pass the
// far NAT, each end would turn responder, neither answer would match an initiation, and the pair would
// wait for WireGuard's retry, whose third of a second of jitter cannot separate two ends a quarter of a
// second apart. Sending in the window's order, the opener's packet is dropped and the far end's lands,
// so the pair goes direct at the first attempt, with no retry.
//
// Both monitors are idle and the test drives each end's pass at its own point in the window, on one clock:
// the opener at the window's start, and the far end at half the window only once the far NAT has dropped
// the opener's packet. So the order is the window's, whatever the host's scheduler does, and what is proved
// is what the order buys, read off the NATs' own logs: the far end's first initiation is the one that
// lands, and it is answered before anything else of the opener's reaches it. Two crossed handshakes show
// up there as the far end being handed the opener's initiation first; a retry, as a second initiation.
func TestRelayedPunch_TheOrderInTheWindowLandsTheFirstHandshakeOverASlowPath(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-handshake NAT punch test in -short")
	}
	natA, natB := newNatBind(10*time.Second), newNatBind(10*time.Second)
	natA.delay, natB.delay = 250*time.Millisecond, 250*time.Millisecond
	idle := fastOpts()
	idle.HealthInterval = time.Hour // idle monitors: every pass is driven here
	a := startNatNode(t, "2001:db8:4::a", natA, nil, 7048, idle)
	b := startNatNode(t, "2001:db8:4::b", natB, nil, 7049, idle)
	pass := func(n *natNode, now time.Time) {
		read, ok := n.tun.readPeers()
		if !ok {
			t.Fatal("could not read a device")
		}
		n.tun.directPass(now, read)
	}

	// The window opens now, so a send the driven clock schedules at its point in the window is due at once
	// on the real one, and nothing here waits on a timer.
	base := time.Now()
	w := Rendezvous{At: base, Until: base.Add(1500 * time.Millisecond), Period: 30 * time.Second, Slot: 5000}
	stagger := w.Until.Sub(w.At) / 2
	if err := a.tun.SetDirectPeers([]Peer{relayedPeer(t, b, w)}); err != nil {
		t.Fatal(err)
	}
	if err := b.tun.SetDirectPeers([]Peer{relayedPeer(t, a, w)}); err != nil {
		t.Fatal(err)
	}
	// The opener's turn, and the far NAT dropping its packet: the opener's own NAT is now open towards b.
	pass(a, w.At)
	if !waitFor(liveness, func() bool { return b.nat.droppedFrom(a.endpoint(t)) > 0 }) {
		t.Fatalf("b's NAT never dropped a's opening packet: a sent %d", len(a.nat.sendsTo(b.endpoint(t))))
	}
	if got := len(b.nat.sendsTo(a.endpoint(t))); got != 0 {
		t.Fatalf("b sent %d packets at a before its turn in the window", got)
	}
	// The far end's turn, half a window on. Both ends' passes then stay at that instant, inside the window and
	// short of its silence, so the only thing that can promote them is the handshake.
	now := w.At.Add(stagger)
	pass(b, now)
	if !waitFor(liveness, func() bool {
		pass(a, now)
		pass(b, now)
		return a.tun.PathTo(b.addr) == pathDirectPunch && b.tun.PathTo(a.addr) == pathDirectPunch
	}) {
		t.Fatalf("the pair never went direct over a slow path: a=%+v b=%+v", a.tun.DirectPeers(), b.tun.DirectPeers())
	}
	// What b was handed from a, in order: the answer to its initiation comes first. Handed a's initiation
	// first, b would have turned responder to it, which is the crossing.
	got := b.nat.receivedFrom(a.endpoint(t))
	if len(got) == 0 || got[0].typ != 2 {
		t.Fatalf("what b was handed from a began %s, want a's answer (type 2) first: the handshakes crossed", kindsSince(got, w.At))
	}
	// And b's first initiation is the one that landed: b sent no other before that answer arrived.
	var inits int
	for _, k := range b.nat.sentKindsTo(a.endpoint(t)) {
		if k.at.After(got[0].at) {
			break
		}
		if k.typ == 1 {
			inits++
		}
	}
	if inits != 1 {
		t.Fatalf("b sent %d initiations before a's answer reached it, want its first to land: it took a retry", inits)
	}
}

// TestRelayedPunch_TwoNatsMissedWindowsNeverMeet is the control. Same nodes, same NATs, but the two ends
// are given windows that do not overlap, so each one's handshake reaches the other's NAT after the
// mapping its own last send opened has expired. If the filter were not real, this pair would go direct
// anyway and the test above would prove nothing.
//
// Both monitors are idle and the test drives each end's pass, as TheOrderInTheWindow... does: what is under
// test is the windows and the filter, not how promptly a loaded host runs a monitor. With the monitors
// on the fast tick, a pass that ran late stepped over an end's whole join range (the far end's is the second
// half of a half-second window), and a train that never sees a window never punches in it. Measured on a
// loaded host, b's passes went from 7.17 s to 9.12 s over its window at 7.5 to 8 s in five runs of 36, and
// under the whole package's load b did that in every window the test watched, which is the "b sent a:
// nothing" failure the test reported under load. The same lag also let a late silence leave a device
// retrying into the far end's next window, where the two crossed. Here the order is fixed by events, not by the clock: a punches in its window
// and b's NAT drops it; a is silenced; a's mapping towards b runs out on its NAT's own clock; only then is b's
// pass driven, and b punches in its own window, which a's NAT drops. Each NAT has then refused the other's
// handshake and let nothing from it through, and the pair is still relayed.
func TestRelayedPunch_TwoNatsMissedWindowsNeverMeet(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-handshake NAT punch test in -short")
	}
	const life = 500 * time.Millisecond
	idle := fastOpts()
	idle.HealthInterval = time.Hour // idle monitors: every pass is driven here
	a := startNatNode(t, "2001:db8:4::a", newNatBind(life), nil, 7043, idle)
	b := startNatNode(t, "2001:db8:4::b", newNatBind(life), nil, 7044, idle)
	pass := func(n *natNode, now time.Time) {
		read, ok := n.tun.readPeers()
		if !ok {
			t.Fatal("could not read a device")
		}
		n.tun.directPass(now, read)
	}
	// silenced reports whether n's device holds the far end's peer with no keepalive and no allowed-ips, which is
	// what the silence after a window writes: the device's retries of the window's handshake end with it.
	silenced := func(n, far *natNode) bool {
		n.tun.peerWrite.Lock()
		defer n.tun.peerWrite.Unlock()
		present, ka, allowed := peerSection(t, n.tun, far.pubHex)
		return present && ka == "0" && len(allowed) == 0
	}
	// expired reports whether the mapping that n's last send towards far opened on n's NAT has run out.
	expired := func(n, far *natNode) bool {
		sends := n.nat.sendsTo(far.endpoint(t))
		return len(sends) > 0 && time.Since(sends[len(sends)-1]) > life
	}
	var base time.Time
	evidence := func() string {
		return fmt.Sprintf("a sent b:%s; b sent a:%s; a received from b:%s; b received from a:%s; "+
			"a's NAT dropped by source %v (b is %s); b's NAT dropped by source %v (a is %s); a: %+v; b: %+v",
			kindsSince(a.nat.sentKindsTo(b.endpoint(t)), base), kindsSince(b.nat.sentKindsTo(a.endpoint(t)), base),
			kindsSince(a.nat.receivedFrom(b.endpoint(t)), base), kindsSince(b.nat.receivedFrom(a.endpoint(t)), base),
			a.nat.droppedBySource(), b.endpoint(t), b.nat.droppedBySource(), a.endpoint(t),
			a.tun.DirectPeers(), b.tun.DirectPeers())
	}

	// a's window opens now and b's half a period later. Each driven pass places its end's send at its own point
	// in its own window: a's is due at once, and b's, on its timer, at its window's instant on the real clock.
	base = time.Now()
	period := 14 * time.Second
	wa := Rendezvous{At: base, Until: base.Add(500 * time.Millisecond), Period: period, Slot: 2000}
	wb := Rendezvous{At: base.Add(7 * time.Second), Until: base.Add(7500 * time.Millisecond), Period: period, Slot: 2000}
	if err := a.tun.SetDirectPeers([]Peer{relayedPeer(t, b, wa)}); err != nil {
		t.Fatal(err)
	}
	if err := b.tun.SetDirectPeers([]Peer{relayedPeer(t, a, wb)}); err != nil {
		t.Fatal(err)
	}

	// a's turn. b has sent nothing towards a, so b's NAT drops a's handshake.
	pass(a, wa.At)
	if !waitFor(liveness, func() bool { return b.nat.droppedFrom(a.endpoint(t)) > 0 }) {
		t.Fatalf("a never punched in its window, or b's NAT let it through: %s", evidence())
	}
	if got := len(b.nat.sendsTo(a.endpoint(t))); got != 0 {
		t.Fatalf("b sent %d packets at a before its own window: %s", got, evidence())
	}
	// a's window is over: the pass at its silence ends the device's retries.
	pass(a, wa.At.Add(retransmitCover))
	if !silenced(a, b) {
		t.Fatalf("a was not silenced after its window: %s", evidence())
	}
	// The windows do not overlap: the mapping a's sending opened runs out before b sends.
	if !waitFor(liveness, func() bool { return expired(a, b) }) {
		t.Fatalf("a's mapping towards b never ran out: %s", evidence())
	}

	// b's turn, half its window on: its handshake reaches a's NAT after a's mapping has gone.
	sendB := wb.At.Add(wb.Until.Sub(wb.At) / 2)
	pass(b, sendB)
	if !waitFor(liveness, func() bool { return a.nat.droppedFrom(b.endpoint(t)) > 0 }) {
		t.Fatalf("b never punched in its window, or a's NAT let it through: %s", evidence())
	}
	pass(b, sendB.Add(retransmitCover))
	if !silenced(b, a) {
		t.Fatalf("b was not silenced after its window: %s", evidence())
	}

	// Each NAT refused the far end's handshake and let nothing from it through, and the pair is relayed.
	if len(a.nat.receivedFrom(b.endpoint(t))) != 0 || len(b.nat.receivedFrom(a.endpoint(t))) != 0 {
		t.Fatalf("a NAT let the far end through, though the windows do not overlap: %s", evidence())
	}
	if a.tun.PathTo(b.addr) != "relayed" || b.tun.PathTo(a.addr) != "relayed" {
		t.Fatalf("two NATs with disjoint windows went direct, so the NAT filter is not filtering: %s", evidence())
	}
}

// TestRelayedPunch_ATimedOutPunchStaysRelayedSilentAndLeaksNothing: the far side never answers. The train
// attends its window, waits out the grace, and silences the device: the peer stays on it with no
// allowed-ips and no keepalive, the relay keeps carrying the /128, and nothing at all is sent at the
// peer outside the windows the train attends. When the advice is withdrawn, the peer goes.
func TestRelayedPunch_ATimedOutPunchStaysRelayedSilentAndLeaksNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-handshake NAT punch test in -short")
	}
	const echoPort = 7045
	farIP := mustAddr(t, "2a04:2a01:4::b")
	// The box carries the far /128, so the relay is a real path to it.
	a := startNatNode(t, "2001:db8:4::a", newNatBind(time.Second), []netip.Addr{farIP}, echoPort, fastOpts())

	dead := netip.AddrPortFrom(mustAddr(t, "::1"), uint16(deadUDPPort(t))).String()
	base := time.Now()
	// The window opens two seconds on, time to read the row first. A host too slow for that joins slot 3001
	// instead, twelve seconds on, which the waits and the bounds below allow for.
	w := Rendezvous{At: base.Add(2 * time.Second), Until: base.Add(2500 * time.Millisecond), Period: 12 * time.Second, Slot: 3000}
	farKey := strings.Repeat("5a", 32)
	peer := Peer{
		Address: farIP, PublicKeyHex: farKey, Endpoint: dead, Path: pathDirectPunch,
		Candidates: []Candidate{{Endpoint: dead, Source: SourceObserved}}, Rendezvous: w,
	}
	if err := a.tun.SetDirectPeers([]Peer{peer}); err != nil {
		t.Fatalf("SetDirectPeers: %v", err)
	}
	if !waitFor(w.Period+liveness, func() bool {
		st := a.tun.DirectPeers()
		return len(st) == 1 && st[0].Punch.Phase == PunchGaveUp
	}) {
		t.Fatalf("the missed window never ended in a give-up: %+v", a.tun.DirectPeers())
	}
	quietSeen := time.Now()
	// Silent and unrouted, on the device's own word. The quiet is written right after the phase moves,
	// so it is waited for rather than read once.
	if !waitFor(liveness, func() bool {
		present, ka, allowed := peerSection(t, a.tun, farKey)
		return present && ka == "0" && len(allowed) == 0
	}) {
		present, ka, allowed := peerSection(t, a.tun, farKey)
		t.Fatalf("after the window: present=%v keepalive=%q allowed=%v, want on the device, silent, unrouted", present, ka, allowed)
	}
	if a.tun.PathTo(farIP) != "relayed" || routedTo(t, a.tun, farKey, farIP) || !boxStillHasDefaultRoute(t, a.tun) {
		t.Fatal("a peer that never answered holds the /128, or the relay lost ::/0")
	}
	if err := echoThroughTunnel(t, a.tun, net.JoinHostPort(farIP.String(), strconv.Itoa(echoPort)), liveness); err != nil {
		t.Fatalf("the relay stopped carrying a peer whose punch timed out: %v", err)
	}

	// Bounded: the window cost the aimed handshake and the device's retry, nothing went out before the
	// window, and after the silence nothing goes out at all. Slot 3001 (at 14 s) is odd, so a train
	// that missed once skips it; the next one it attends is 3002 at 26 s, past this test. A train that joined
	// 3001 instead missed it, so its next is 3002 as well.
	time.Sleep(time.Until(w.At.Add(w.Period + 2*time.Second)))
	sends := a.nat.sendsTo(dead)
	if len(sends) == 0 || len(sends) > 3 {
		t.Fatalf("%d packets went to the peer for one window, want one to three", len(sends))
	}
	for _, at := range sends {
		if at.Before(w.At) || at.After(quietSeen) {
			t.Fatalf("a packet went to the peer at %v from the window's opening, outside the attended window (silenced by %v)",
				at.Sub(w.At), quietSeen.Sub(w.At))
		}
	}

	// The plane stops advising (or the other box answers): an unpromoted peer is removed, entirely.
	listed, _ := ListedPeer(farIP.String(), "")
	if err := a.tun.SetDirectPeers([]Peer{listed}); err != nil {
		t.Fatalf("SetDirectPeers (advice withdrawn): %v", err)
	}
	if present, _, _ := peerSection(t, a.tun, farKey); present || len(a.tun.DirectPeers()) != 0 {
		t.Fatal("an unpromoted peer outlived the advice it was installed from")
	}
}

// TestRelayedPunch_APublicHostAnswersANattedPeerFromTheAdvice is the one-sided PUBLIC pair. The node behind
// the NAT is offered direct-public for the host whose observed endpoint is its declared one, and dials
// it untimed. The public host's row for the NATed node is relayed, and its only
// statement of that node's key is the punch advice. Without it the public host's device does not know
// the key and drops the handshake, which is what this pair did before the advice was read. With it, the
// public host holds the peer silent, answers, and both ends go direct.
func TestRelayedPunch_APublicHostAnswersANattedPeerFromTheAdvice(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-handshake NAT punch test in -short")
	}
	natted := startNatNode(t, "2001:db8:4::a", newNatBind(2*time.Second), nil, 7046, fastOpts())
	public := startNatNode(t, "2001:db8:4::b", nil, nil, 7047, fastOpts())

	// The NATed node's direct-public row: the public host's declared endpoint, untimed.
	if err := natted.tun.SetDirectPeers([]Peer{{
		Address: public.addr, PublicKeyHex: public.pubHex, Endpoint: public.endpoint(t), Path: "direct-public",
		Candidates: []Candidate{{Endpoint: public.endpoint(t), Source: SourcePublic}},
	}}); err != nil {
		t.Fatal(err)
	}
	// The public host has not read the advice yet: it does not know the key, and the pair stays relayed. Read
	// once the NATed node's handshakes have reached it, so the check is of initiations that were dropped and
	// not of ones a starved host had yet to send.
	if !waitFor(liveness, func() bool { return len(natted.nat.sendsTo(public.endpoint(t))) >= 2 }) {
		t.Fatalf("the NATed node never initiated at the public host: %+v", natted.tun.DirectPeers())
	}
	if natted.tun.PathTo(public.addr) != "relayed" {
		t.Fatal("a handshake completed with a host that holds no peer for this key")
	}
	// Now it does, from the relayed row's advice, with a window that is a whole period away. It does not
	// need the window: it is not behind a NAT, so the NATed node's own initiation reaches it and it answers.
	base := time.Now()
	far := Rendezvous{At: base.Add(30 * time.Second), Until: base.Add(31 * time.Second), Period: time.Minute, Slot: 4000}
	if err := public.tun.SetDirectPeers([]Peer{relayedPeer(t, natted, far)}); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool {
		return natted.tun.PathTo(public.addr) == "direct-public" && public.tun.PathTo(natted.addr) == pathDirectPunch
	}) {
		t.Fatalf("the public host never answered: natted=%+v public=%+v", natted.tun.DirectPeers(), public.tun.DirectPeers())
	}
	// Promoted by the far side's handshake while silent, it now keeps the path alive itself.
	if _, ka, _ := peerSection(t, public.tun, natted.pubHex); ka != strconv.Itoa(directKeepalive) {
		t.Fatalf("a silent peer promoted by the far side's handshake has keepalive %q, want %d", ka, directKeepalive)
	}
}

// farWindow is a window that will not open during a test, so a timed peer is armed and tracked and
// sends nothing.
func farWindow() Rendezvous {
	at := time.Now().Add(time.Hour)
	return Rendezvous{At: at, Until: at.Add(6 * time.Second), Period: 2 * time.Hour, Slot: 7}
}

// TestRelayedPunch_ReadsAlternatingBetweenBoxesKeepTheTrainAndItsBackoff: the front door picks a box per
// read, and only the box that observed both tunnels advises the pair, so a timed peer's advice comes and
// goes. A read whose verdict is "unknown" keeps the peer, its place on the window schedule and its
// backoff; ten such reads in a row, a refusal, or a row that is gone removes it.
func TestRelayedPunch_ReadsAlternatingBetweenBoxesKeepTheTrainAndItsBackoff(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the direct-path device test in -short")
	}
	a := startNatNode(t, "2001:db8:4::a", nil, nil, 7050, fastOpts())
	farIP := mustAddr(t, "2a04:2a01:4::b")
	dead := netip.AddrPortFrom(mustAddr(t, "::1"), uint16(deadUDPPort(t))).String()
	key := strings.Repeat("6b", 32)
	advised := Peer{Address: farIP, PublicKeyHex: key, Endpoint: dead, Path: pathDirectPunch,
		Candidates: []Candidate{{Endpoint: dead, Source: SourceObserved}}, Rendezvous: farWindow()}
	unknown, _ := ListedPeer(farIP.String(), "")
	unknown.Hold = true
	refused, _ := ListedPeer(farIP.String(), "") // "unlikely": listed, but not a hold

	if err := a.tun.SetDirectPeers([]Peer{advised}); err != nil {
		t.Fatal(err)
	}
	tracked := func() *directPeer {
		a.tun.mu.Lock()
		defer a.tun.mu.Unlock()
		return a.tun.direct[key]
	}
	first := tracked()
	if first == nil {
		t.Fatal("the advised peer was not installed")
	}
	a.tun.mu.Lock()
	first.punch.missed = 3 // a backoff earned over earlier windows
	a.tun.mu.Unlock()

	for i := 0; i < 40; i++ {
		next := advised
		if i%2 == 1 {
			next = unknown
		}
		if err := a.tun.SetDirectPeers([]Peer{next}); err != nil {
			t.Fatal(err)
		}
		d := tracked()
		if d != first {
			t.Fatalf("read %d: the peer was re-armed or removed by a read from the other box", i)
		}
		a.tun.mu.Lock()
		missed := d.punch.missed
		a.tun.mu.Unlock()
		if missed != 3 {
			t.Fatalf("read %d: the backoff was reset (missed %d) by reads flapping between boxes", i, missed)
		}
	}
	// Bounded: ten reads in a row with no evidence keep it, the eleventh does not. An advised read first,
	// which is what resets the count.
	_ = a.tun.SetDirectPeers([]Peer{advised})
	for i := 1; i <= maxHeldReads; i++ {
		_ = a.tun.SetDirectPeers([]Peer{unknown})
		if tracked() == nil {
			t.Fatalf("removed after %d reads with no evidence, want %d kept", i, maxHeldReads)
		}
	}
	_ = a.tun.SetDirectPeers([]Peer{unknown})
	if present, _, _ := peerSection(t, a.tun, key); present || tracked() != nil {
		t.Fatal("a peer outlived maxHeldReads reads with no evidence")
	}
	// And in time, whatever the refresh interval: held once, then aged past maxHeldAge.
	_ = a.tun.SetDirectPeers([]Peer{advised})
	_ = a.tun.SetDirectPeers([]Peer{unknown})
	a.tun.mu.Lock()
	aged := a.tun.direct[key]
	aged.heldSince = aged.heldSince.Add(-maxHeldAge)
	a.tun.mu.Unlock()
	_ = a.tun.SetDirectPeers([]Peer{unknown})
	if tracked() != nil {
		t.Fatal("a peer outlived maxHeldAge on rows with no evidence")
	}
	// A refusal removes at once.
	_ = a.tun.SetDirectPeers([]Peer{advised})
	_ = a.tun.SetDirectPeers([]Peer{refused})
	if present, _, _ := peerSection(t, a.tun, key); present || tracked() != nil {
		t.Fatal("a peer survived a read that refused the pair")
	}
}

// TestRelayedPunch_APunchedPathThatDiesIsWithdrawnSilencedAndRescheduled: demoting a timed peer withdraws
// the /128 and silences it in one write, and puts it back on the window schedule from the first rung,
// rather than leaving a keepalive initiating every five seconds for ever.
func TestRelayedPunch_APunchedPathThatDiesIsWithdrawnSilencedAndRescheduled(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-handshake punch test in -short")
	}
	opts := fastOpts()
	opts.DirectDeadAfter = 3 * peerSideKeepalive * time.Second
	a := startNatNode(t, "2001:db8:4::9", nil, nil, 7051, opts)
	other := startPeerSide(t, a.pubHex, a.addr) // the far agent, at 2a04:2a01:4::7, which startPeerSide hard-codes

	live := netip.AddrPortFrom(mustAddr(t, "::1"), uint16(other.udpPort)).String()
	base := time.Now()
	w := Rendezvous{At: base.Add(300 * time.Millisecond), Until: base.Add(800 * time.Millisecond), Period: 10 * time.Second, Slot: 6000}
	peer := Peer{Address: mustAddr(t, "2a04:2a01:4::7"), PublicKeyHex: other.pubHex, Endpoint: live, Path: pathDirectPunch,
		Candidates: []Candidate{{Endpoint: live, Source: SourceObserved}}, Rendezvous: w}
	if err := a.tun.SetDirectPeers([]Peer{peer}); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { return a.tun.PathTo(peer.Address) == pathDirectPunch }) {
		t.Fatalf("never went direct: %+v", a.tun.DirectPeers())
	}
	other.dev.Close()
	if !waitFor(liveness, func() bool { return a.tun.PathTo(peer.Address) == "relayed" }) {
		t.Fatalf("a dead punched path was never withdrawn: %+v", a.tun.DirectPeers())
	}
	if !waitFor(liveness, func() bool {
		present, ka, allowed := peerSection(t, a.tun, other.pubHex)
		return present && ka == "0" && len(allowed) == 0
	}) {
		present, ka, allowed := peerSection(t, a.tun, other.pubHex)
		t.Fatalf("after the demotion: present=%v keepalive=%q allowed=%v, want withdrawn and silent", present, ka, allowed)
	}
	a.tun.mu.Lock()
	d := a.tun.direct[other.pubHex]
	missed, attending := d.punch.missed, d.punch.attending
	a.tun.mu.Unlock()
	if missed != 0 || attending {
		t.Fatalf("a demoted timed peer was not put back on the schedule from the first rung: missed %d attending %v", missed, attending)
	}
}

// TestSetDirectPeers_CapsTimedPeersAndRefusesOurOwnKey: a peer map of more advised rows than the cap
// installs the pairs with the lowest pairRank up to it, the same set on every read; a row naming this
// tunnel's own key, or its own address, installs nothing.
func TestSetDirectPeers_CapsTimedPeersAndRefusesOurOwnKey(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the direct-path device test in -short")
	}
	a := startNatNode(t, "2001:db8:4::a", nil, nil, 7052, fastOpts())
	dead := netip.AddrPortFrom(mustAddr(t, "::1"), uint16(deadUDPPort(t))).String()
	var peers []Peer
	for i := maxTimedPeers + 10; i > 0; i-- { // highest address first: the order of the read must not matter
		addr := netip.AddrFrom16([16]byte{0x2a, 0x04, 0x2a, 0x01, 0, 5, 14: byte(i >> 8), 15: byte(i)})
		key := strings.Repeat("0", 60) + strconv.FormatInt(int64(0x1000+i), 16)
		peers = append(peers, Peer{Address: addr, PublicKeyHex: key, Endpoint: dead, Path: pathDirectPunch,
			Candidates: []Candidate{{Endpoint: dead, Source: SourceObserved}}, Rendezvous: farWindow()})
	}
	self := Peer{Address: mustAddr(t, "2001:db8:4::c"), PublicKeyHex: a.pubHex, Endpoint: dead, Path: pathDirectPunch,
		Candidates: []Candidate{{Endpoint: dead, Source: SourceObserved}}, Rendezvous: farWindow()}
	ownAddr := Peer{Address: a.addr, PublicKeyHex: strings.Repeat("7c", 32), Endpoint: dead, Path: pathDirectPunch,
		Candidates: []Candidate{{Endpoint: dead, Source: SourceObserved}}, Rendezvous: farWindow()}
	ranked := append([]Peer(nil), peers...)
	sort.Slice(ranked, func(i, j int) bool { return pairRank(a.addr, ranked[i].Address) < pairRank(a.addr, ranked[j].Address) })
	want := map[netip.Addr]bool{}
	for _, p := range ranked[:maxTimedPeers] {
		want[p.Address] = true
	}
	for round := 0; round < 2; round++ {
		if err := a.tun.SetDirectPeers(append([]Peer{self, ownAddr}, peers...)); err != nil {
			t.Fatal(err)
		}
		st := a.tun.DirectPeers()
		if len(st) != maxTimedPeers {
			t.Fatalf("round %d: %d timed peers installed, want the cap of %d", round, len(st), maxTimedPeers)
		}
		for _, p := range st {
			if p.Address.As16()[15] == 0 && p.Address.As16()[14] == 0 {
				t.Fatalf("round %d: our own key was installed as a peer", round)
			}
			if !want[p.Address] {
				t.Fatalf("round %d: %s is not among the %d pairs with the lowest pair rank", round, p.Address, maxTimedPeers)
			}
		}
	}
	if present, _, _ := peerSection(t, a.tun, a.pubHex); present {
		t.Fatal("a row naming our own key reached the device")
	}
	if present, _, _ := peerSection(t, a.tun, ownAddr.PublicKeyHex); present {
		t.Fatal("a row naming our own address reached the device")
	}
}
