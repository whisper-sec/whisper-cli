// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/whisper-sec/whisper-cli/internal/netstack"
)

// direct_oneway_test.go is a direct path that dies in ONE direction, on real devices.
//
// Every other direct-path harness gives each node a box of its own that answers for the far node's /128
// itself. That cannot show this failure, because the failure is in what the far node does with a packet a
// box delivers to it. So here both nodes terminate on ONE box, which relays between them the way a Whisper
// box does: a packet from one node's /128 to the other's is decrypted, handed to the box's routing, and
// encrypted again to the peer that holds the destination. The far node then applies its own cryptokey
// routing to what the box delivers, and drops a packet from an address it routes to its direct peer
// (wireguard-go's source check), which is the half of the defect a per-node box hides.
//
// Both nodes sit behind the stateful NAT bind of the relayed-punch tests (natBind), and the cut is a filter
// in one node's bind that drops one direction of the pair mid-session, whatever that node sent: a firewall
// rule on one side, or a NAT that lost the mapping.

// routerTUN is the box's TUN: its own addresses go to a netstack (so the in-tunnel resolver address
// answers, refusing what it does not serve, as a box does), and every other packet the device hands it is
// given straight back to the device to route. That turn is a box's whole relay: the device encrypts the
// packet to whichever peer holds its destination, and drops one no peer holds.
type routerTUN struct {
	local tun.Device
	own   map[netip.Addr]bool
	in    chan []byte
	done  chan struct{}
	once  sync.Once
}

func newRouterTUN(t *testing.T, own []netip.Addr) *routerTUN {
	t.Helper()
	local, _, err := netstack.CreateNetTUN(own, nil, defaultMTU)
	if err != nil {
		t.Fatalf("box netstack: %v", err)
	}
	r := &routerTUN{local: local, own: map[netip.Addr]bool{}, in: make(chan []byte, 4096), done: make(chan struct{})}
	for _, a := range own {
		r.own[a] = true
	}
	go r.pump()
	return r
}

// pump moves what the box's own netstack sends into the queue the device reads.
func (r *routerTUN) pump() {
	buf := make([]byte, 65535)
	sizes := []int{0}
	for {
		n, err := r.local.Read([][]byte{buf}, sizes, 0)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		select {
		case r.in <- append([]byte(nil), buf[:sizes[0]]...):
		case <-r.done:
			return
		}
	}
}

func (r *routerTUN) File() *os.File { return nil }

func (r *routerTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-r.in:
		sizes[0] = copy(bufs[0][offset:], pkt)
		return 1, nil
	case <-r.done:
		return 0, os.ErrClosed
	}
}

func (r *routerTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		pkt := b[offset:]
		if len(pkt) < 40 || pkt[0]>>4 != 6 {
			continue
		}
		if r.own[netip.AddrFrom16([16]byte(pkt[24:40]))] {
			_, _ = r.local.Write([][]byte{b}, offset)
			continue
		}
		select {
		case r.in <- append([]byte(nil), pkt...):
		default: // a full queue drops, as a router's would
		}
	}
	return len(bufs), nil
}

func (r *routerTUN) MTU() (int, error)        { return r.local.MTU() }
func (r *routerTUN) Name() (string, error)    { return "box", nil }
func (r *routerTUN) Events() <-chan tun.Event { return r.local.Events() }
func (r *routerTUN) BatchSize() int           { return 1 }

func (r *routerTUN) Close() error {
	r.once.Do(func() { close(r.done) })
	return r.local.Close()
}

// sharedBox is one box both nodes of a pair terminate on.
type sharedBox struct {
	dev      *device.Device
	pubB64   string
	udpPort  int
	serverIP netip.Addr
}

func startSharedBox(t *testing.T) *sharedBox {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("box keypair: %v", err)
	}
	serverIP := mustAddr(t, "2a04:2a01:0:53::1")
	dev := device.NewDevice(newRouterTUN(t, []netip.Addr{serverIP}), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet("private_key=" + kp.PrivateKeyHex + "\n"); err != nil {
		t.Fatalf("box IpcSet: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("box Up: %v", err)
	}
	t.Cleanup(dev.Close)
	return &sharedBox{dev: dev, pubB64: kp.PublicKeyBase64, udpPort: boundListenPort(t, dev), serverIP: serverIP}
}

// startSharedNode brings up one NATed node on the shared box: the box learns its key and its /128, as
// op:connect makes a real box do. It reports a failure rather than ending the test, so two nodes can come
// up at once (a bring-up waits seconds on its resolver probe).
func startSharedNode(box *sharedBox, addr string, opts Options, delay time.Duration) (*natNode, error) {
	kp, err := GenerateKeypair()
	if err != nil {
		return nil, fmt.Errorf("keypair: %w", err)
	}
	pubHex, _ := keyBase64ToHex(kp.PublicKeyBase64)
	self, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, err
	}
	if err := box.dev.IpcSet("public_key=" + pubHex + "\nallowed_ip=" + self.String() + "/128\n"); err != nil {
		return nil, fmt.Errorf("register the node on the box: %w", err)
	}
	cfg, err := FromWgQuick(box.pubB64, netip.AddrPortFrom(netip.IPv6Loopback(), uint16(box.udpPort)).String(),
		self.String(), box.serverIP.String(), "", "", kp.PrivateKeyHex)
	if err != nil {
		return nil, fmt.Errorf("FromWgQuick: %w", err)
	}
	cfg.Keepalive = 1
	nat := newNatBind(30 * time.Second)
	nat.delay = delay
	opts.Listen = holdOn(nat)
	if opts.Listen == nil {
		return nil, errors.New("could not open the NATed bind")
	}
	tn, err := Start(cfg, opts)
	if err != nil {
		return nil, fmt.Errorf("Start: %w", err)
	}
	return &natNode{tun: tn, nat: nat, addr: self, pubHex: pubHex}, nil
}

// onewayOpts are the timings of these tests: the keepalive-to-window ratio of production, compressed. The
// direct keepalive is two seconds and the dead-path window four of them, as in production (five seconds and
// twenty), so the hold is sixteen seconds where production's is forty. The monitor tick and the punch period
// stay fast (fastOpts); one case runs them at production's ratio too.
func onewayOpts(dir string) Options {
	o := fastOpts()
	o.DirectKeepalive = 2 * time.Second
	o.DirectDeadAfter = 8 * time.Second
	// A keepalive below WireGuard's RekeyTimeout (5 s) has a trap production's does not: after two
	// initiations cross, the device's own keepalive fires inside the rate limit, is refused, and is not armed
	// again, so only the train starts the device again, at its rearm (two minutes). Production's keepalive
	// equals RekeyTimeout and keeps retrying. The rearm is compressed with the rest.
	o.DirectRearmAfter = 10 * time.Second
	// A dial through the tunnel is given the liveness bound. The only dials here are the exchanges that
	// assert a path carries (carried), the soak's, and describe's on a failure, so a long bound costs time only
	// on a failure. A short one measured the host: the race detector slows the netstack's data path about a
	// thousandfold, and with the other packages' binaries on the same CPUs a relayed dial has taken more than
	// fifteen seconds and been refused as timed out (SOCKS rep 6) on a path that was carrying.
	o.DialTimeout = liveness
	o.PathStateDir = dir
	return o
}

// sharedPair is two NATed nodes on one box, each serving a tagged echo on its own /128, each publishing a
// record into its own directory, and direct to each other.
type sharedPair struct {
	a, b       *natNode
	dirA, dirB string
	box        *sharedBox

	notesMu sync.Mutex
	notes   []string // what each tunnel said, in order, for a failure message
	began   time.Time
}

// noteFor is a node's Logf: every operational line it says, stamped and kept for describe.
func (p *sharedPair) noteFor(name string) func(string, ...any) {
	return func(format string, args ...any) {
		p.notesMu.Lock()
		defer p.notesMu.Unlock()
		p.notes = append(p.notes, fmt.Sprintf("+%v %s: %s", time.Since(p.began).Round(time.Millisecond), name, fmt.Sprintf(format, args...)))
	}
}

const onewayPort = 7110

func startSharedPair(t *testing.T) *sharedPair {
	t.Helper()
	return startSharedPairWith(t, onewayOpts)
}

// startSharedPairWith is startSharedPair with each node's options built from its record directory.
func startSharedPairWith(t *testing.T, opts func(dir string) Options) *sharedPair {
	t.Helper()
	return startSharedPairDelayed(t, opts, 0)
}

// startSharedPairDelayed is startSharedPairWith with every packet taking delay to arrive at either node.
func startSharedPairDelayed(t *testing.T, opts func(dir string) Options, delay time.Duration) *sharedPair {
	t.Helper()
	box := startSharedBox(t)
	p := &sharedPair{dirA: t.TempDir(), dirB: t.TempDir(), box: box, began: time.Now()}
	oa, ob := opts(p.dirA), opts(p.dirB)
	oa.Logf, ob.Logf = p.noteFor("a"), p.noteFor("b")
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() { defer wg.Done(); p.a, errA = startSharedNode(box, "2001:db8:4::a", oa, delay) }()
	go func() { defer wg.Done(); p.b, errB = startSharedNode(box, "2001:db8:4::b", ob, delay) }()
	wg.Wait()
	for _, n := range []*natNode{p.a, p.b} {
		if n != nil {
			t.Cleanup(n.tun.Stop)
		}
	}
	if errA != nil || errB != nil {
		t.Fatalf("bring-up: a %v, b %v", errA, errB)
	}
	p.a.taggedEchoOn(t, onewayPort, "A|")
	p.b.taggedEchoOn(t, onewayPort, "B|")
	return p
}

// exchangeWithin bounds one exchange: three seconds under the race detector alone, and several times that
// with the other pairs of a parallel run on the same CPUs; past thirty seconds on a loaded host. It is the
// liveness bound: what an exchange proves is which path carried it, not how fast.
const exchangeWithin = liveness

// loudPast is every initiation or transport packet this node sent at anything but its box inside
// [since, until): the two kinds a quiet end must not send. A handshake response (or a cookie) is allowed,
// because answering a handshake the far end starts is how a healed path comes back during a hold.
func (p *sharedPair) loudPast(t *testing.T, n *natNode, since, until time.Time) []sentKind {
	t.Helper()
	box := netip.AddrPortFrom(mustAddr(t, "::1"), uint16(p.box.udpPort)).String()
	n.nat.mu.Lock()
	defer n.nat.mu.Unlock()
	var out []sentKind
	for dst, sent := range n.nat.kinds {
		if dst == box {
			continue
		}
		for _, k := range sent {
			if (k.typ == 1 || k.typ == 4) && k.at.After(since) && k.at.Before(until) {
				out = append(out, k)
			}
		}
	}
	return out
}

// holdEnd is when n's quiet hold towards far ends, read from the tunnel; zero when none is running.
func holdEnd(n, far *natNode) time.Time {
	n.tun.mu.Lock()
	defer n.tun.mu.Unlock()
	return n.tun.holds[far.pubHex]
}

// promotedAt is when n last promoted far.
func promotedAt(n, far *natNode) time.Time {
	n.tun.mu.Lock()
	defer n.tun.mu.Unlock()
	if d := n.tun.direct[far.pubHex]; d != nil {
		return d.promotedAt
	}
	return time.Time{}
}

// countersOf is one peer's tx_bytes and rx_bytes from the device's own dump, zero when the device cannot be
// read. Unlike peerCounters it never ends the test, so a helper goroutine may call it.
func countersOf(tun *Tunnel, peerHex string) (tx, rx uint64) {
	dump, err := tun.dev.IpcGet()
	if err != nil {
		return 0, 0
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
		case in && k == "tx_bytes":
			tx, _ = strconv.ParseUint(v, 10, 64)
		case in && k == "rx_bytes":
			rx, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return tx, rx
}

// silence is a stretch with nothing heard, as these tests simulate it: each end's device read once, and the
// instant of the pass the stretch starts from. A pass at a future instant made from a read of its own would
// count everything that reached the device since the end's last pass (the keepalive the far end sends as it
// promotes, a crossed handshake that completes late, both slow under -race) as heard at that instant, and keep
// the path the test meant to be silent. So the reads are taken once, every end first, and every pass of the
// stretch is made from them.
type silence struct {
	last    time.Time
	tuns    []*Tunnel
	reads   []deviceRead
	early   []string // the direct paths the catch-up pass itself withdrew, for withdrewEarly
	settled []bool   // per end: its catch-up pass withdrew a path, so its read is older than its own write
}

// silenceFrom starts a silence at last, the instant of these ends' last pass. It reads every end's device,
// then passes each at last from its read, which takes in whatever arrived since that pass as heard just after
// it, as the monitor's next pass would have. The instant is the test's, so how long the test took to get here
// never moves a decision. It fails only when a device cannot be read, and never ends the test, so a helper
// goroutine may use it.
func silenceFrom(last time.Time, tuns ...*Tunnel) (*silence, error) {
	s := &silence{last: last, tuns: tuns}
	for _, tun := range tuns {
		read, ok := tun.readPeers()
		if !ok {
			return nil, errors.New("could not read a device")
		}
		s.reads = append(s.reads, read)
	}
	s.settled = make([]bool, len(tuns))
	for i, tun := range tuns {
		before := promotedPeers(tun)
		tun.directPass(last, s.reads[i])
		after := promotedPeers(tun)
		for key, addr := range before {
			if _, still := after[key]; !still {
				s.early = append(s.early, addr.String())
				s.settled[i] = true
			}
		}
	}
	return s, nil
}

// withdrewEarly is an error when the catch-up pass at last already withdrew a path an end routed directly:
// the stretch of silence is then not what withdrew it, and an instant measured from its end is wrong.
func (s *silence) withdrewEarly() error {
	if len(s.early) > 0 {
		return fmt.Errorf("the pass at the start of the silence already withdrew %v", s.early)
	}
	return nil
}

// after is the pass gap after last on every end, from the same reads, which hold nothing the first pass did
// not see: the end of gap with nothing heard. An end whose catch-up pass already withdrew a path is left as it
// is: its read predates that withdrawal's write, and the monitor never decides from a read older than its own
// last write. It returns last+gap.
func (s *silence) after(gap time.Duration) time.Time {
	at := s.last.Add(gap)
	for i, tun := range s.tuns {
		if !s.settled[i] {
			tun.directPass(at, s.reads[i])
		}
	}
	return at
}

// afterSilence is a silence of gap from last on the given ends, every one of them still direct when it
// starts. It returns last+gap.
func afterSilence(last time.Time, gap time.Duration, tuns ...*Tunnel) (time.Time, error) {
	s, err := silenceFrom(last, tuns...)
	if err != nil {
		return time.Time{}, err
	}
	if err := s.withdrewEarly(); err != nil {
		return time.Time{}, err
	}
	return s.after(gap), nil
}

// promotedPeers is the far address of every peer tun routes directly, by key.
func promotedPeers(tun *Tunnel) map[string]netip.Addr {
	tun.mu.Lock()
	defer tun.mu.Unlock()
	out := map[string]netip.Addr{}
	for key, d := range tun.direct {
		if d.promoted {
			out[key] = d.peer.Address
		}
	}
	return out
}

// heardAfterLastPass sends one datagram from from's tunnel at to's /128, over the direct path both ends
// route, and waits until to's device has counted more bytes from from than before: bytes that reach an end
// after its last pass, which is what a keepalive sent at a promotion does when it is slow to arrive. Nothing
// listens on the port; the device counts the datagram all the same, and the far netstack's answer that the
// port is closed comes back the same way.
func heardAfterLastPass(t *testing.T, from, to *natNode) {
	t.Helper()
	_, before := countersOf(to.tun, from.pubHex)
	c, err := from.tun.tnet.DialUDPAddrPort(netip.AddrPortFrom(from.addr, 0), netip.AddrPortFrom(to.addr, 9))
	if err != nil {
		t.Fatalf("dial %s from %s: %v", to.addr, from.addr, err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{0}); err != nil {
		t.Fatalf("send at %s: %v", to.addr, err)
	}
	if !waitFor(exchangeWithin, func() bool { _, rx := countersOf(to.tun, from.pubHex); return rx > before }) {
		t.Fatalf("%s never counted the datagram from %s", to.addr, from.addr)
	}
}

// heavyPairs bounds how many of this file's running pairs run at once. Each is two tunnels and a box under
// the race detector, which slows the netstack about a thousandfold; eight at once, beside the other
// packages' test binaries that go test ./... runs alongside, starved exchanges past thirty seconds on an
// eight-core box. Four at a time does not.
var heavyPairs = make(chan struct{}, 4)

// heavy takes a slot for a parallel test's pair until the test ends.
func heavy(t *testing.T) {
	t.Helper()
	heavyPairs <- struct{}{}
	t.Cleanup(func() { <-heavyPairs })
}

// onewaySize is one exchange here: a sixth of dataSize, still twice what the other path may carry as
// noise, because under the race detector the netstack moves each packet about a thousand times slower and
// these tests run several pairs at once.
const onewaySize = 8 << 10

// goDirectWith installs the two rows, b's a second after a's, and waits for both ends to route each other
// directly. The stagger keeps these tests about what they test: two untimed trains armed in step cross
// their first handshakes and spend an interval or two recovering (untimedKeepalive), which
// TestFirstArm_TwoUntimedTrainsArmedTogetherMeet covers on its own.
func (p *sharedPair) goDirectWith(t *testing.T, forA, forB Peer) {
	t.Helper()
	if err := p.a.tun.SetDirectPeers([]Peer{forA}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // a stagger between the two arms (see goDirectWith), an ordering and not a wait
	if err := p.b.tun.SetDirectPeers([]Peer{forB}); err != nil {
		t.Fatal(err)
	}
	// A row with no window goes direct on its first attempts. A windowed one meets only in windows both ends
	// attend, and each window one end misses backs it off, as far as every sixteenth (attends).
	// The base is liveness: a handshake on a starved host can miss several of WireGuard's five-second retries.
	if !waitFor(directBound(liveness, forA), func() bool { return p.directEverywhere(t) }) {
		t.Fatalf("the pair never went direct: %s", p.describe(t))
	}
}

// heardSincePromotion reports whether n routes far directly and has received something from it at least a
// kick interval after the promotion: a later pass saw its bytes grow, or a newer handshake (lastSeen moves past
// promotedAt only then), late enough that it is the far end's own sending (its keepalive or the kick keepHeard
// sends for it) and not a packet left over from the handshake.
func heardSincePromotion(n, far *natNode) bool {
	n.tun.mu.Lock()
	defer n.tun.mu.Unlock()
	d := n.tun.direct[far.pubHex]
	return d != nil && d.promoted && d.routed && d.lastSeen.Sub(d.promotedAt) >= n.tun.kickEvery()
}

// peerTimes is n's bookkeeping for far, for a failure message and a flap's log line.
func peerTimes(n, far *natNode) (demotes int, demotedAt, promotedAt, lastSeen time.Time) {
	n.tun.mu.Lock()
	defer n.tun.mu.Unlock()
	if d := n.tun.direct[far.pubHex]; d != nil {
		return d.demotes, d.demotedAt, d.promotedAt, d.lastSeen
	}
	return 0, time.Time{}, time.Time{}, time.Time{}
}

// lostRoute is whether n's device has ever dropped a /128 n had routed to far (the monitor's lostNoted).
func lostRoute(n, far *natNode) bool {
	n.tun.mu.Lock()
	defer n.tun.mu.Unlock()
	d := n.tun.direct[far.pubHex]
	return d != nil && d.lostNoted
}

// countKinds counts the entries of log at or after from and before until whose type is one of types.
func countKinds(log []sentKind, from, until time.Time, types ...byte) int {
	n := 0
	for _, k := range log {
		if k.at.Before(from) || !k.at.Before(until) {
			continue
		}
		for _, typ := range types {
			if k.typ == typ {
				n++
				break
			}
		}
	}
	return n
}

// judgeWithdrawal measures a withdrawal that came between a pair going direct and settling, so a settle can
// never wait through a fault. A withdrawal is the design's answer to silence: nothing counted from the far end
// for the dead window. Two records say it was not silence, each for a span early enough in the window (more
// than half of it before the withdrawal) that no processing delay explains it:
//
//   - n's NAT handed n's device an initiation or transport packet from far: n failed to count what arrived (a
//     keypair it cannot use). A response is not counted on purpose when it answers nothing, so it is left out;
//   - far sent initiations or transport packets to an endpoint that is neither n's nor its box's: far was
//     sending, at the wrong place.
//
// Either is a one-way blackhole. Otherwise it is reported as silence, with the far end's own send record.
func (p *sharedPair) judgeWithdrawal(t *testing.T, n, far *natNode) (blackhole bool, why string) {
	t.Helper()
	n.tun.mu.Lock()
	dead := orDur(n.tun.directDead, directDeadAfter)
	n.tun.mu.Unlock()
	demotes, at, _, _ := peerTimes(n, far)
	from, until := at.Add(-dead), at.Add(-dead/2)
	near := n.endpoint(t)
	box := netip.AddrPortFrom(netip.IPv6Loopback(), uint16(p.box.udpPort)).String()
	n.nat.mu.Lock()
	reached := countKinds(n.nat.recvd[far.endpoint(t)], from, until, 1, 4)
	n.nat.mu.Unlock()
	far.nat.mu.Lock()
	sent := countKinds(far.nat.kinds[near], from, at, 1, 4)
	misplaced, where := 0, ""
	for dst, log := range far.nat.kinds {
		if dst == near || dst == box {
			continue
		}
		if c := countKinds(log, from, until, 1, 4); c > 0 {
			misplaced, where = misplaced+c, dst
		}
	}
	far.nat.mu.Unlock()
	switch {
	case reached > 0:
		return true, fmt.Sprintf("%s withdrew its direct path to %s (withdrawal %d) although its device was handed %d "+
			"packet(s) from it between %v and %v before the withdrawal: not silence but a one-way blackhole",
			n.addr, far.addr, demotes, reached, dead, dead/2)
	case misplaced > 0:
		return true, fmt.Sprintf("%s withdrew its direct path to %s (withdrawal %d) while %s sent %d packet(s) to %s, "+
			"neither this end nor its box, between %v and %v before the withdrawal: a one-way blackhole at the wrong endpoint",
			n.addr, far.addr, demotes, far.addr, misplaced, where, dead, dead/2)
	}
	return false, fmt.Sprintf("%s withdrew the path (withdrawal %d): nothing from %s reached it in the first half of the "+
		"dead window before (the far end recorded %d send(s) to it in the whole window), so it was the silence the design "+
		"falls back on", n.addr, demotes, far.addr, sent)
}

// withdrawalEvidenceAt says whether the records judgeWithdrawal reads already hold its evidence for a withdrawal
// made at now: far sent n an initiation or transport packet, or sent one somewhere that is neither n nor its box,
// in the first half of the dead window before now, and if any went to n, n's NAT has disposed of at least one
// initiation or transport packet from far (let it through or dropped it) in that half. One is enough: a packet
// let through decides a blackhole, and in silence the NAT drops them all. Every term is a recorded event. It holds for silence and
// for both blackholes alike, so a test that makes the deciding pass wait on it lets the judge read what the
// fault did, not what the scheduler let happen: on a starved box the far end's own sends, or this end's
// receive loop, can stall for the whole half, and a judge handed an empty half rightly calls it silence.
func (p *sharedPair) withdrawalEvidenceAt(t *testing.T, n, far *natNode, now time.Time, dead time.Duration) bool {
	t.Helper()
	from, until := now.Add(-dead), now.Add(-dead/2)
	near := n.endpoint(t)
	src := far.endpoint(t)
	box := netip.AddrPortFrom(netip.IPv6Loopback(), uint16(p.box.udpPort)).String()
	far.nat.mu.Lock()
	atNear, elsewhere := countKinds(far.nat.kinds[near], from, until, 1, 4), 0
	for dst, log := range far.nat.kinds {
		if dst != near && dst != box {
			elsewhere += countKinds(log, from, until, 1, 4)
		}
	}
	far.nat.mu.Unlock()
	if atNear == 0 {
		return elsewhere > 0
	}
	n.nat.mu.Lock()
	defer n.nat.mu.Unlock()
	return countKinds(n.nat.recvd[src], from, until, 1, 4)+countKinds(n.nat.droppedAt[src], from, until, 1, 4) > 0
}

// settledDirect waits until the pair routes each other directly AND each end has heard the other since its
// promotion: the path has carried traffic both ways, so a check that follows measures a path that is up,
// not one a moment from its first keepalive. It waits on that state rather than for a time.
//
// Why a promotion alone is not enough (a race run at load 17 on eight CPUs): a promotion is a
// handshake, and an end whose own keepalive keeps losing the race to the far end's sends nothing until its
// monitor kicks a keepalive (keepHeard, kickEvery: four seconds at these test timers), so the far end must
// hear that kick within its eight-second dead window. With every goroutine starved for seconds the kick came
// too late: one end withdrew a path it had promoted 8.5 s earlier, and the exchange that followed the
// promotion straight away was cut. That is the design falling back to the relay, as it should, when a
// path goes unheard for a dead window; production's window is twenty seconds against a five-second kick. A
// path that never carries both ways never satisfies this, so a real fault still fails here, at the bound,
// with both devices' state in the message; and a withdrawal on the way is measured (judgeWithdrawal), so the
// wait can pass through the fallback the design makes and never through a blackhole.
func (p *sharedPair) settledDirect(t *testing.T, step string, within time.Duration) {
	t.Helper()
	ends := []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}}
	before := map[*natNode]int{}
	for _, e := range ends {
		before[e.self], _, _, _ = peerTimes(e.self, e.far)
	}
	counted := sampleReceived(p)
	settled := waitFor(within, func() bool {
		return p.directEverywhere(t) && heardSincePromotion(p.a, p.b) && heardSincePromotion(p.b, p.a)
	})
	samples := counted.stop()
	for _, e := range ends {
		if demotes, _, _, _ := peerTimes(e.self, e.far); demotes > before[e.self] {
			demotes, _, _, _ := peerTimes(e.self, e.far)
			blackhole, why := p.judgeWithdrawalFrom(t, e.self, e.far, samples, demotes)
			if blackhole {
				t.Fatalf("%s: %s: %s", step, why, p.describe(t))
			}
			t.Logf("%s: %s", step, why)
		}
	}
	if !settled {
		t.Fatalf("%s: the pair did not settle direct, heard both ways since its promotion, within %v: %s",
			step, within, p.describe(t))
	}
}

// rxSample is what one end's device had counted from the far end at one moment.
type rxSample struct {
	at time.Time
	rx uint64
}

// withdrawalStamps is the monitor's own bookkeeping for one withdrawal, read under the tunnel's lock at the
// first sample that showed it: when the pass withdrew, and the last evidence it had seen then. The tunnel
// keeps only the latest of each, and a pair that settles after a fallback promotes again (moving lastSeen),
// so the pair is captured as it happens rather than read back at the end.
type withdrawalStamps struct {
	at, lastSeen time.Time
	// lost: by then the device had dropped a /128 this end had routed to the far peer. Every write of ours that
	// resets a peer's counters leaves the peer without its /128, so this is the one trace a reset leaves that a
	// reader who missed the reset can still see.
	lost bool
}

// traceOwners is, per tunnel, the sampler whose trace is the one installed, so a sampler stopped out of order
// knows not to put back a trace that a later sampler has chained onto.
var (
	traceOwnersMu sync.Mutex
	traceOwners   = map[*Tunnel]*rxSampler{}
)

// rxSampler reads, for each end of a pair, the far peer's rx_bytes from its device on a short period, and the
// monitor's stamps for each withdrawal, for rejudgeOnTheDevice. Nothing here decides anything; it records what
// the device had counted and what the monitor had seen, and when.
type rxSampler struct {
	stopCh      chan struct{}
	done        chan struct{}
	samples     map[*natNode][]rxSample
	withdrawals map[*natNode]map[int]withdrawalStamps
	once        sync.Once
	// passes is every monitor pass of each end over the far peer, by the pass's own clock, from the
	// keepHeardTrace seam (keepHeard is called on every pass). The sampler chains onto whatever trace a test
	// installed and puts it back on stop.
	passMu  sync.Mutex
	passes  map[*natNode][]time.Time
	kicks   map[*natNode][]time.Time // the passes that decided a keepalive kick, by the instant they judged it at
	stopped bool
	undo    []func()
}

func sampleReceived(p *sharedPair) *rxSampler {
	r := &rxSampler{stopCh: make(chan struct{}), done: make(chan struct{}), samples: map[*natNode][]rxSample{},
		withdrawals: map[*natNode]map[int]withdrawalStamps{p.a: {}, p.b: {}}, passes: map[*natNode][]time.Time{},
		kicks: map[*natNode][]time.Time{}}
	for _, e := range []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}} {
		self, farKey := e.self, e.far.pubHex
		self.tun.mu.Lock()
		prev := self.tun.keepHeardTrace
		traceOwnersMu.Lock()
		prevOwner := traceOwners[self.tun]
		traceOwners[self.tun] = r
		traceOwnersMu.Unlock()
		self.tun.keepHeardTrace = func(key string, seen, now time.Time, grew, kicked bool) {
			if prev != nil {
				prev(key, seen, now, grew, kicked)
			}
			if key == farKey {
				r.passMu.Lock()
				if !r.stopped {
					// seen: the instant the pass stamps its path decisions at, the one withdrawalStamps carries
					r.passes[self] = append(r.passes[self], seen)
					if kicked {
						r.kicks[self] = append(r.kicks[self], now)
					}
				}
				r.passMu.Unlock()
			}
		}
		self.tun.mu.Unlock()
		r.undo = append(r.undo, func() {
			self.tun.mu.Lock()
			defer self.tun.mu.Unlock()
			traceOwnersMu.Lock()
			defer traceOwnersMu.Unlock()
			// Put the earlier trace back only if this sampler's is still the one installed. If a later sampler chained
			// onto it, this one's trace stays in that chain, recording nothing now, and passes through to the earlier.
			if traceOwners[self.tun] == r {
				self.tun.keepHeardTrace = prev
				traceOwners[self.tun] = prevOwner
			}
		})
	}
	go func() {
		defer close(r.done)
		// Each sample is two device reads; a tenth of a second keeps dozens of them in the judged half of an
		// eight-second window without adding a reader that competes with the monitor on a busy host.
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		sample := func() {
			for _, e := range []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}} {
				_, rx := countersOf(e.self.tun, e.far.pubHex)
				r.samples[e.self] = append(r.samples[e.self], rxSample{at: time.Now(), rx: rx})
				demotes, at, _, lastSeen := peerTimes(e.self, e.far)
				if _, seen := r.withdrawals[e.self][demotes]; !seen && demotes > 0 {
					r.withdrawals[e.self][demotes] = withdrawalStamps{at: at, lastSeen: lastSeen, lost: lostRoute(e.self, e.far)}
				}
			}
		}
		for {
			sample()
			select {
			case <-r.stopCh:
				// One more, so a withdrawal made just before the stop, between two ticks, is still captured: the
				// caller stops the sampler once it has seen the withdrawal, which can be inside one tick of it.
				sample()
				return
			case <-tick.C:
			}
		}
	}()
	return r
}

// stop ends the sampling and returns what was recorded. A second stop is a no-op.
func (r *rxSampler) stop() *rxSampler {
	r.once.Do(func() {
		close(r.stopCh)
		r.passMu.Lock()
		r.stopped = true
		r.passMu.Unlock()
		for i := len(r.undo) - 1; i >= 0; i-- {
			r.undo[i]()
		}
	})
	<-r.done
	return r
}

// passesOf is a copy of n's recorded monitor passes.
func (r *rxSampler) passesOf(n *natNode) []time.Time {
	r.passMu.Lock()
	defer r.passMu.Unlock()
	return append([]time.Time(nil), r.passes[n]...)
}

// kicksOf is a copy of the instants n's monitor decided a keepalive kick at.
func (r *rxSampler) kicksOf(n *natNode) []time.Time {
	r.passMu.Lock()
	defer r.passMu.Unlock()
	return append([]time.Time(nil), r.kicks[n]...)
}

// kickJoin sets the monitor of the end that went quiet beside what left it, over the dead window (from, at] before
// the other end withdrew, and says which side the silence is on. A monitor that did not run for a kick interval is
// the host's. A monitor that ran and never kicked an idle path, or a kick whose packet never reached the NAT, is
// ours. An end that did not hold the path for the whole window owes no kick (held). It only words a report, and no
// verdict rests on it. passes and kicks are that end's own, sent is how many initiations and transport
// packets it sent the end that withdrew.
func kickJoin(passes, kicks []time.Time, sent int, held bool, from, at time.Time, every time.Duration) string {
	ran, kicked := 0, 0
	gap, last := time.Duration(0), from
	for _, q := range passes {
		if q.After(from) && !q.After(at) {
			ran++
			gap, last = max(gap, q.Sub(last)), q
		}
	}
	gap = max(gap, at.Sub(last))
	for _, k := range kicks {
		if k.After(from) && !k.After(at) {
			kicked++
		}
	}
	side := "it was sending, so the silence is on the path or at the end that withdrew"
	switch {
	case sent > 0:
	case !held:
		side = "it did not hold the path for the whole window, so it owed no kick"
	case kicked > 0:
		side = "a kick was decided and no packet reached the NAT, so it was lost between the monitor and the wire"
	case gap >= every:
		side = "the monitor did not run for a kick interval, so the host starved it"
	default:
		side = "the monitor ran on time and kicked nothing, so the kick rule missed an idle path"
	}
	return fmt.Sprintf("in the dead window the far end's monitor made %d pass(es), the longest gap %v against a kick every %v, "+
		"decided %d kick(s), and %d packet(s) left it: %s", ran, gap.Round(time.Millisecond), every, kicked, sent, side)
}

// joinKicks is kickJoin over the records of one withdrawal of n's, for the end it stopped hearing.
func (p *sharedPair) joinKicks(t *testing.T, n, far *natNode, samples *rxSampler, stamps withdrawalStamps) string {
	t.Helper()
	n.tun.mu.Lock()
	dead := orDur(n.tun.directDead, directDeadAfter)
	n.tun.mu.Unlock()
	from, near := stamps.at.Add(-dead), n.endpoint(t)
	far.nat.mu.Lock()
	sent := countKinds(far.nat.kinds[near], from, stamps.at, 1, 4)
	far.nat.mu.Unlock()
	since := promotedAt(far, n)
	held := !since.IsZero() && !since.After(from)
	for _, w := range samples.withdrawals[far] {
		held = held && (w.at.After(stamps.at) || w.at.Before(since))
	}
	return kickJoin(samples.passesOf(far), samples.kicksOf(far), sent, held, from, stamps.at, kickEveryOf(far.tun))
}

// judgeWithdrawalFrom is judgeWithdrawal, then rejudgeOnTheDevice from the sampler's readings, then one more
// case: a host stalled so hard that neither the sampler nor the monitor read the device inside the dead
// window. The monitor cannot have ignored evidence it never read, and the one read it did make, the deciding
// pass, showed nothing new (a pass that sees growth keeps the path), so with the dead-path rule met on its own
// stamps the withdrawal is the fallback (unreadWindow). Unless the device had lost a /128 routed to the far end:
// that is what a write resetting the peer leaves, and a reset nobody read cannot be told from silence, so the
// verdict stays "cannot tell".
func (p *sharedPair) judgeWithdrawalFrom(t *testing.T, n, far *natNode, samples *rxSampler, demotes int) (bool, string) {
	t.Helper()
	blackhole, why := p.judgeWithdrawal(t, n, far)
	stamps, ok := samples.withdrawals[n][demotes]
	if ok {
		why += "; " + p.joinKicks(t, n, far, samples, stamps)
	}
	if !blackhole {
		return false, why
	}
	blackhole, why = p.rejudgeOnTheDevice(n, far, samples.samples[n], stamps, ok, why)
	if blackhole && ok {
		if note, judged := stalledFallback(n, far.addr, samples.samples[n], samples.passesOf(n), stamps); judged {
			return blackholeUnlessCleared(note), why + "; " + note.text
		}
	}
	return blackhole, why
}

// rejudgeOnTheDevice takes a withdrawal judgeWithdrawal called a blackhole because the far end's packets were
// handed to this end's device in the first half of the dead window, and asks the device. judgeWithdrawal's
// "handed" is the NAT's stamp, before wireguard-go decrypts and counts a packet; its counter is the only thing
// the monitor reads, and on a starved host wireguard-go's workers can sit on a handed packet for seconds. So:
//
//   - the device's counter went DOWN in the window: the peer was written back fresh under the path (one of our
//     own writes), which throws away what was handed. That is a finding, and stays a blackhole.
//   - the device COUNTED bytes from the far end in the first half of the window (growth between two samples
//     that both lie in it), yet the monitor withdrew: the monitor had the evidence and did not keep the path,
//     which is what the judge exists to catch. A blackhole.
//   - otherwise the device had counted nothing from the far end by the time half the window remained: the
//     monitor withdrew on what the device showed it, which is the silence the design falls back on, and the
//     handed packets were still in wireguard-go. Reported, not failed.
//
// The monitor's own stamps are checked first: a withdrawal less than a window after the last evidence it saw
// breaks the dead-path rule whatever the device did.
func (p *sharedPair) rejudgeOnTheDevice(n, far *natNode, samples []rxSample, stamps withdrawalStamps, captured bool,
	why string) (bool, string) {
	n.tun.mu.Lock()
	dead := orDur(n.tun.directDead, directDeadAfter)
	n.tun.mu.Unlock()
	if !captured {
		return true, why + "; and the sampler did not see the withdrawal, so the monitor's stamps for it are unknown"
	}
	at, lastSeen := stamps.at, stamps.lastSeen
	// A handshake between the withdrawal and the sample that caught it moves lastSeen past it; the stamps then
	// say nothing about the withdrawal, and the device's counters below are what is left to judge by.
	if !lastSeen.After(at) && at.Sub(lastSeen) < dead {
		return true, fmt.Sprintf("%s; and the withdrawal came %v after the last evidence the monitor saw, inside the %v window",
			why, at.Sub(lastSeen).Round(time.Millisecond), dead)
	}
	from, half := at.Add(-dead), at.Add(-dead/2)
	var prev *rxSample
	inWindow := 0
	for i := range samples {
		s := &samples[i]
		if s.at.Before(from) || s.at.After(at) {
			prev = nil
			continue
		}
		inWindow++
		if prev != nil {
			if s.rx < prev.rx {
				return true, fmt.Sprintf("%s; and the device's count from %s went down from %d to %d %v before the withdrawal: "+
					"the peer was written back fresh under the path", why, far.addr, prev.rx, s.rx, at.Sub(s.at).Round(time.Millisecond))
			}
			if s.rx > prev.rx && !s.at.After(half) {
				return true, fmt.Sprintf("%s; and the device had counted %d bytes from %s by %v before the withdrawal, so the "+
					"monitor had the evidence", why, s.rx-prev.rx, far.addr, at.Sub(s.at).Round(time.Millisecond))
			}
		}
		prev = s
	}
	if inWindow < 2 {
		// Without two readings of the device inside the window there is nothing to set against the NAT's stamp.
		return true, why + "; and the device was not read inside the window, so the handed packets cannot be told from a blackhole"
	}
	return false, fmt.Sprintf("%s withdrew the path (withdrawal on the dead-path rule, %v after the last evidence the "+
		"monitor saw): packets from %s were handed to its device in the first half of the window, but the device had "+
		"counted none of them there (%d readings), so the monitor withdrew on what the device showed it; the fallback "+
		"the design makes on a host too busy to decrypt them in time", n.addr, at.Sub(lastSeen).Round(time.Millisecond),
		far.addr, inWindow)
}

// directBound is how long a pair given these rows may take to go direct: at once for a row with no window,
// and at the next window both ends attend for the others, which the backoff may push out to every
// sixteenth.
func directBound(base time.Duration, forA Peer) time.Duration {
	for _, w := range []Rendezvous{forA.Rendezvous, forA.Window} {
		if !w.IsZero() {
			return base + (1<<maxWindowBackoff)*w.Period
		}
	}
	return base
}

// leg is one exchange's account, from the sending node's side.
type leg struct {
	directTx, directRx uint64
	boxTx, boxRx       uint64
}

// tryExchange moves onewaySize random bytes from one node's tunnel to the far node's tagged echo and back,
// and says which of the sender's peers carried them. within bounds the exchange after the connection is
// made; the connection itself is bounded by the tunnel's DialTimeout, so the whole can take both. It fails, rather than the test, when nothing comes
// back: a cut pair is a finding here, not a broken harness. Only the far node itself answers at its
// address (the shared box serves nothing there), so an answer always carries the far node's tag.
func tryExchange(t *testing.T, from, to *natNode, tag string, within time.Duration) (leg, error) {
	t.Helper()
	dTx0, dRx0 := countersOf(from.tun, to.pubHex)
	xTx0, xRx0 := countersOf(from.tun, from.tun.cfg.ServerPublicKeyHex)
	c, err := socks5Dial(from.tun.Addr(), net.JoinHostPort(to.addr.String(), strconv.Itoa(onewayPort)))
	if err != nil {
		return leg{}, fmt.Errorf("no connection: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(within))
	payload := make([]byte, onewaySize)
	_, _ = rand.Read(payload)
	go func() { _, _ = c.Write(payload) }()
	got := make([]byte, len(tag)+onewaySize)
	if _, err := io.ReadFull(c, got); err != nil {
		return leg{}, fmt.Errorf("no answer: %w", err)
	}
	if !bytes.Equal(got[:len(tag)], []byte(tag)) || !bytes.Equal(got[len(tag):], payload) {
		return leg{}, errors.New("the answer is not the far node's echo of what was sent")
	}
	dTx1, dRx1 := countersOf(from.tun, to.pubHex)
	xTx1, xRx1 := countersOf(from.tun, from.tun.cfg.ServerPublicKeyHex)
	// A peer written back fresh during the exchange (a timed train silences the device after each window it
	// attends) counts again from zero, so a counter that went down carried what it reads now.
	since := func(before, after uint64) uint64 {
		if after < before {
			return after
		}
		return after - before
	}
	return leg{directTx: since(dTx0, dTx1), directRx: since(dRx0, dRx1), boxTx: since(xTx0, xTx1), boxRx: since(xRx0, xRx1)}, nil
}

func (l leg) direct() bool {
	return l.directTx >= onewaySize && l.directRx >= onewaySize && l.boxTx < 4<<10 && l.boxRx < 4<<10
}

func (l leg) relayed() bool {
	return l.boxTx >= onewaySize && l.boxRx >= onewaySize && l.directTx < 4<<10 && l.directRx < 4<<10
}

// both runs one exchange each way and reports the two accounts.
func (p *sharedPair) both(t *testing.T, within time.Duration) (ab, ba leg, errAB, errBA error) {
	t.Helper()
	ab, errAB = tryExchange(t, p.a, p.b, "B|", within)
	ba, errBA = tryExchange(t, p.b, p.a, "A|", within)
	return ab, ba, errAB, errBA
}

// carried requires one exchange from a to b, within the bound, that the given path carried. One direction
// speaks for both ends: a's request counted on one of its peers and the answer counted on the same peer
// means b took the request from that path (wireguard-go accepts a packet only from the peer that holds its
// source) and routed its answer back the same way. There is no second attempt: a path that carries the
// data at once carries the first one, and a gap of more than the bound in it is a failure, with both
// devices' state and the tunnels' notes in the message. The bound is generous because under the race
// detector, with several pairs on one box's CPUs, one exchange has taken up to thirteen seconds.
func (p *sharedPair) carried(t *testing.T, step string, path func(leg) bool, within time.Duration) {
	t.Helper()
	began := time.Now()
	l, err := tryExchange(t, p.a, p.b, "B|", within)
	if err != nil || !path(l) {
		t.Fatalf("%s: the data was not carried as required: %+v err=%v; %s", step, l, err, p.describe(t))
	}
	t.Logf("%s: carried in %v", step, time.Since(began).Round(time.Millisecond))
}

// devices is each end's view of the other on the device: the routes, the keepalive, the handshake stamp
// and the counters.
func (p *sharedPair) devices(t *testing.T) string {
	t.Helper()
	one := func(n, far *natNode) string {
		dump, _ := n.tun.dev.IpcGet()
		var out []string
		in := false
		for _, line := range strings.Split(dump, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			if k == "public_key" {
				in = v == far.pubHex
				continue
			}
			switch {
			case in && (k == "allowed_ip" || k == "persistent_keepalive_interval" || k == "last_handshake_time_sec" ||
				k == "rx_bytes" || k == "tx_bytes" || k == "endpoint"):
				out = append(out, k+"="+v)
			}
		}
		st, _ := stateOf(n.tun, far.addr)
		return fmt.Sprintf("[%s %s phase=%s]", n.addr, strings.Join(out, " "), st.Punch.Phase)
	}
	return one(p.a, p.b) + " " + one(p.b, p.a)
}

// published is what a node's record says about the far one.
func published(t *testing.T, dir string, self, far netip.Addr) (PathPeerRecord, bool) {
	t.Helper()
	return recordOf(t, dir, self, far)
}

// relayedEverywhere reports whether both ends route each other through the box, on the device and in
// what they publish.
func (p *sharedPair) relayedEverywhere(t *testing.T) bool {
	t.Helper()
	return len(p.notRelayed(t)) == 0
}

// notRelayed is every part of relayedEverywhere that does not hold yet, each end on its device, in its
// tunnel and in its record, read at one moment. A failure message built from it says what was still
// missing at the deadline, rather than what describe finds seconds later after its own exchanges.
func (p *sharedPair) notRelayed(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, e := range []struct {
		name      string
		self, far *natNode
		dir       string
	}{{"a", p.a, p.b, p.dirA}, {"b", p.b, p.a, p.dirB}} {
		if routedTo(t, e.self.tun, e.far.pubHex, e.far.addr) {
			out = append(out, e.name+": the device routes the far /128 directly")
		}
		if got := e.self.tun.PathTo(e.far.addr); got != "relayed" {
			out = append(out, e.name+": the tunnel says "+got)
		}
		r, ok := published(t, e.dir, e.self.addr, e.far.addr)
		switch {
		case !ok:
			out = append(out, e.name+": no record for the far end")
		case r.Promoted || r.RouteEpoch != 0 || r.Path != "relayed":
			out = append(out, fmt.Sprintf("%s: the record says %q promoted=%v epoch=%d", e.name, r.Path, r.Promoted, r.RouteEpoch))
		}
	}
	return out
}

func (p *sharedPair) directEverywhere(t *testing.T) bool {
	t.Helper()
	ra, oka := published(t, p.dirA, p.a.addr, p.b.addr)
	rb, okb := published(t, p.dirB, p.b.addr, p.a.addr)
	return routedTo(t, p.a.tun, p.b.pubHex, p.b.addr) && routedTo(t, p.b.tun, p.a.pubHex, p.a.addr) &&
		oka && okb && ra.Promoted && ra.RouteEpoch != 0 && rb.Promoted && rb.RouteEpoch != 0
}

// describe is the state of the pair, for a failure message.
func (p *sharedPair) describe(t *testing.T) string {
	t.Helper()
	ab, ba, errAB, errBA := p.both(t, 3*time.Second)
	ra, _ := published(t, p.dirA, p.a.addr, p.b.addr)
	rb, _ := published(t, p.dirB, p.b.addr, p.a.addr)
	p.notesMu.Lock()
	notes := strings.Join(p.notes, "\n    ")
	p.notesMu.Unlock()
	times := func(n, far *natNode) string {
		demotes, demotedAt, promotedAt, lastSeen := peerTimes(n, far)
		rel := func(at time.Time) string {
			if at.IsZero() {
				return "-"
			}
			return "+" + at.Sub(p.began).Round(time.Millisecond).String()
		}
		return fmt.Sprintf("%s: withdrawals %d, last at %s, promoted at %s, last heard at %s", n.addr, demotes, rel(demotedAt),
			rel(promotedAt), rel(lastSeen))
	}
	// Why a proxy answered a no-auth greeting 05 FF: which kind of unknown its client was.
	refusals := func(n *natNode) string {
		busy, miss, untrusted := n.tun.proxy.UnidentifiedPeers()
		return fmt.Sprintf("refused %d, unidentified busy %d, miss %d, untrusted %d", n.tun.RefusedPeers(), busy, miss, untrusted)
	}
	return fmt.Sprintf("a routes b direct=%v (record %q promoted=%v), b routes a direct=%v (record %q promoted=%v); "+
		"a->b %+v err=%v; b->a %+v err=%v; a's NAT dropped %d from b, b's NAT dropped %d from a; %s; [%s] [%s]; "+
		"a's proxy: %s; b's proxy: %s\n  the tunnels said:\n    %s",
		routedTo(t, p.a.tun, p.b.pubHex, p.b.addr), ra.Path, ra.Promoted,
		routedTo(t, p.b.tun, p.a.pubHex, p.a.addr), rb.Path, rb.Promoted,
		ab, errAB, ba, errBA, p.a.nat.droppedFrom(p.b.endpoint(t)), p.b.nat.droppedFrom(p.a.endpoint(t)), p.devices(t),
		times(p.a, p.b), times(p.b, p.a), refusals(p.a), refusals(p.b), notes)
}

// holdTracker samples, from a cut on, the two numbers a silence check needs and the tunnel overwrites: the
// end of each end's quiet hold after its first withdrawal since the cut (only ever lengthened while it runs,
// then forgotten) and each end's first promotion after that withdrawal (the tunnel keeps only the last). A
// hold read once the end has withdrawn again belongs to a later period and is not taken. The stamps it records
// are the monitors' own, so a sample taken late still records the right instant; it only has to be taken
// before the value is overwritten, which for a promotion is a whole dead-path window later, and it says so if
// it was not.
type holdTracker struct {
	once   sync.Once
	stopCh chan struct{}
	done   chan struct{}
	holds  map[*natNode]time.Time
	first  map[*natNode]time.Time
	missed []string
}

func trackHolds(p *sharedPair, cut time.Time, cutDemotes map[*natNode]int) *holdTracker {
	h := &holdTracker{stopCh: make(chan struct{}), done: make(chan struct{}), holds: map[*natNode]time.Time{},
		first: map[*natNode]time.Time{}}
	ends := []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}}
	sample := func() {
		for _, e := range ends {
			// One read under the tunnel's lock, so a hold and the demotion count it is judged by agree.
			e.self.tun.mu.Lock()
			end := e.self.tun.holds[e.far.pubHex]
			var demotes int
			var up time.Time
			if d := e.self.tun.direct[e.far.pubHex]; d != nil {
				demotes, up = d.demotes, d.promotedAt
			}
			e.self.tun.mu.Unlock()
			if demotes == cutDemotes[e.self]+1 && end.After(h.holds[e.self]) {
				h.holds[e.self] = end
			}
			if !h.first[e.self].IsZero() || !up.After(cut) {
				continue
			}
			if demotes > cutDemotes[e.self]+1 {
				h.missed = append(h.missed, e.self.addr.String())
			}
			h.first[e.self] = up
		}
	}
	go func() {
		defer close(h.done)
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			sample()
			select {
			case <-h.stopCh:
				sample()
				return
			case <-tick.C:
			}
		}
	}()
	return h
}

// stop ends the sampling and returns each end's hold end and first promotion since the cut (zero if none).
func (h *holdTracker) stop() (holds, first map[*natNode]time.Time, err error) {
	h.once.Do(func() { close(h.stopCh) })
	<-h.done
	if len(h.missed) > 0 {
		return nil, nil, fmt.Errorf("the sampler missed a promotion that was withdrawn again before it looked, at %v", h.missed)
	}
	return h.holds, h.first, nil
}

// rowShape is the kind of row the plane sends for a pair: a direct row with no window (a plane from before
// windows), a direct row with the pair's window (what the plane sends today), or a relayed pair punched
// only inside its windows.
type rowShape int

const (
	untimedRow rowShape = iota
	windowedRow
	relayedRow
)

// rowsFor is the two rows a pair of that shape is given: a's row for b, and b's row for a. Both carry the
// same window, which the plane computes alike for both ends.
func rowsFor(t *testing.T, shape rowShape, p *sharedPair) (forA, forB Peer) {
	t.Helper()
	base := time.Now()
	w := Rendezvous{At: base.Add(time.Second), Until: base.Add(3 * time.Second), Period: 6 * time.Second, Slot: 9000}
	switch shape {
	case windowedRow:
		forA, forB = directRowTo(t, p.b), directRowTo(t, p.a)
		forA.Window, forB.Window = w, w
	case relayedRow:
		forA, forB = relayedPeer(t, p.b, w), relayedPeer(t, p.a, w)
	default:
		forA, forB = directRowTo(t, p.b), directRowTo(t, p.a)
	}
	return forA, forB
}

// TestOneWay_ADirectPathThatDiesOneWayFallsBackOnBothEnds is the failure this file guards against. Each case takes a direct pair on
// one box, cuts one direction (or both) mid-session, and asserts:
//
//   - both ends withdraw the path within the bound, on the device and in the record, and the record never
//     claims a route the device does not hold (the route oracle runs on both ends throughout);
//   - each end, from the moment its quiet write lands, sends no handshake initiation and no transport
//     packet past its box for the whole of its quiet hold (until it promotes again): that silence is what
//     lets the far end's evidence run out. A handshake response is allowed, since answering the far end is
//     how a healed path comes back during a hold. (Between the decision and the write the session is still
//     on the device, and WireGuard's own retry may send an initiation there: that is the old session.)
//   - the data then flows through the box, the request and its answer, and the box is what carried it;
//   - once the cut heals the pair goes direct again, on the plane's schedule for its row, and the data
//     crosses the direct peers.
//
// The end that stopped hearing used to withdraw and go on sending keepalives and handshake initiations at
// the far end, which kept the far end's evidence fresh: the far end kept the path, dropped what the box
// delivered from the first end's /128, and sent its own traffic into the dead direction, so neither
// direction got through and the far end's record said direct for as long as the cut lasted.
func TestOneWay_ADirectPathThatDiesOneWayFallsBackOnBothEnds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	// The production tick ratio: the monitor tick, the punch period and the direct keepalive all equal, as
	// in production (five seconds each), rather than the fast tick the other cases use. It is the case in
	// which a train's first attempt can come a whole tick after its hold, which the order of the two ends'
	// holds has to outlast.
	productionTicks := func(dir string) Options {
		o := onewayOpts(dir)
		o.HealthInterval, o.PunchEvery = o.DirectKeepalive, o.DirectKeepalive
		return o
	}
	for _, tc := range []struct {
		name  string
		shape rowShape
		aToB  bool // drop what a sends to b (b's side refuses it)
		bToA  bool // drop what b sends to a
		opts  func(dir string) Options
	}{
		{name: "a to b dropped", aToB: true},
		{name: "b to a dropped", bToA: true},
		{name: "both directions dropped", aToB: true, bToA: true},
		{name: "both directions dropped, at the production tick ratio", aToB: true, bToA: true, opts: productionTicks},
		{name: "a windowed direct row, b to a dropped", shape: windowedRow, bToA: true},
		{name: "a relayed pair punched in its windows, a to b dropped", shape: relayedRow, aToB: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			heavy(t)
			began := time.Now()
			opts := tc.opts
			if opts == nil {
				opts = onewayOpts
			}
			p := startSharedPairWith(t, opts)
			forA, forB := rowsFor(t, tc.shape, p)
			p.goDirectWith(t, forA, forB)
			t.Logf("direct %v after the pair started", time.Since(began).Round(time.Millisecond))
			p.settledDirect(t, "before the cut", directBound(liveness+3*opts("").DirectDeadAfter, forA))
			p.carried(t, "before the cut", leg.direct, exchangeWithin)
			oa := startRouteOracle(p.a.tun, p.dirA, p.a.addr, p.b.addr)
			ob := startRouteOracle(p.b.tun, p.dirB, p.b.addr, p.a.addr)

			dead, tick := opts("").DirectDeadAfter, opts("").HealthInterval
			cut := time.Now()
			// The control for the silence check further down: while direct, each end's keepalives and data are
			// transport packets to the other, so the check is looking at sends that exist.
			for _, n := range []*natNode{p.a, p.b} {
				if len(p.loudPast(t, n, began, cut)) == 0 {
					t.Fatal("no transport packet was recorded from a direct end, so the silence check would pass on absence")
				}
			}
			// The cut is made under both tunnels' locks, and only while both ends still route each other directly:
			// on a starved host an end can fall back between the settle above and this line (the design's
			// fallback, judged by settledDirect), and a cut made then would count a withdrawal from before it as
			// one of its own. The demotion counts read here are therefore exactly the ones before the cut. The NAT
			// cut takes only the bind's lock, which nothing holding a tunnel's lock waits for.
			aEnd, bEnd := p.a.endpoint(t), p.b.endpoint(t)
			cutDemotes := map[*natNode]int{}
			cutWhileDirect := func() bool {
				p.a.tun.mu.Lock()
				defer p.a.tun.mu.Unlock()
				p.b.tun.mu.Lock()
				defer p.b.tun.mu.Unlock()
				da, db := p.a.tun.direct[p.b.pubHex], p.b.tun.direct[p.a.pubHex]
				if da == nil || db == nil || !da.promoted || !db.promoted {
					return false
				}
				cutDemotes[p.a], cutDemotes[p.b] = da.demotes, db.demotes
				if tc.aToB {
					p.b.nat.cutFrom(aEnd)
				}
				if tc.bToA {
					p.a.nat.cutFrom(bEnd)
				}
				return true
			}
			if !cutWhileDirect() {
				t.Logf("the pair fell back between the settle and the cut; settling it again")
				p.settledDirect(t, "before the cut, again", directBound(liveness+3*opts("").DirectDeadAfter, forA))
				if !cutWhileDirect() {
					t.Fatalf("the pair fell back between the settle and the cut twice: %s", p.describe(t))
				}
			}
			cut = time.Now()
			track := trackHolds(p, cut, cutDemotes)
			t.Cleanup(func() { _, _, _ = track.stop() })

			// The end that stops hearing withdraws first; the far end follows once the first goes quiet. Each
			// notices within the dead-path window and two ticks, after the other's last packet, which is when
			// the other's quiet write lands: two of those, and room for slow writes, on an idle host (design).
			// That sum is a measurement to report, not the bound of the wait. On a host starved of CPU the
			// monitors' passes, the quiet writes and the packets between the ends all run late, and the old
			// wall-clock bound read that as a pair that never fell back. So the wait is on the state, bounded only
			// to tell late from never, and the timing that IS the property is asserted after it on the monitors'
			// own stamps: each end withdrew once, on the dead-path rule, a whole window after the last evidence
			// it saw (never early), and each end then held silent (the check further down), which is what lets
			// the far end's evidence run out. A far end that kept hearing keepalives would never withdraw, and
			// fails the wait; one that withdrew for another reason fails the stamps.
			design := 2*(dead+2*tick) + 6*time.Second
			withdrew := map[*natNode]time.Time{}
			quiet := map[*natNode]time.Time{} // when the peer was seen written back silent on the device
			watch := func() {
				for _, n := range []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}} {
					if _, ok := withdrew[n.self]; !ok && n.self.tun.PathTo(n.far.addr) == "relayed" {
						withdrew[n.self] = time.Now()
					}
					if _, ok := quiet[n.self]; !ok && !withdrew[n.self].IsZero() {
						if present, ka, allowed := peerSection(t, n.self.tun, n.far.pubHex); present && ka == "0" && len(allowed) == 0 {
							quiet[n.self] = time.Now()
						}
					}
				}
			}
			var missing []string
			if !waitFor(liveness, func() bool { watch(); missing = p.notRelayed(t); return len(missing) == 0 }) {
				t.Fatalf("%v after the cut the pair is not relayed on both ends (missing at the deadline: %s): %s",
					time.Since(cut).Round(time.Millisecond), strings.Join(missing, "; "), p.describe(t))
			}
			if !waitFor(liveness, func() bool { watch(); return len(quiet) == 2 }) {
				t.Fatalf("a withdrawal did not write the peer back silent: quiet %v", quiet)
			}
			t.Logf("both ends relayed %v after the cut (a at %v, b at %v; %v by design on an idle host)",
				time.Since(cut).Round(time.Millisecond), withdrew[p.a].Sub(cut).Round(time.Millisecond),
				withdrew[p.b].Sub(cut).Round(time.Millisecond), design)
			demotedAt := map[*natNode]time.Time{}
			for _, e := range []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}} {
				demotes, at, _, lastSeen := peerTimes(e.self, e.far)
				if demotes != cutDemotes[e.self]+1 {
					t.Fatalf("%s withdrew %d times after the cut, want once: %s", e.self.addr, demotes-cutDemotes[e.self], p.describe(t))
				}
				if at.Sub(lastSeen) < dead {
					t.Fatalf("%s withdrew %v after the last evidence it saw, inside the %v dead-path window, so not on the "+
						"silence: %s", e.self.addr, at.Sub(lastSeen).Round(time.Millisecond), dead, p.describe(t))
				}
				demotedAt[e.self] = at
			}

			// The relay carries the data at once, both ways. The holds are short in this test, so the relay
			// is measured before either can end: the cut is still in place, so nothing can be promoted.
			p.carried(t, "after both ends withdrew", leg.relayed, exchangeWithin)
			// Nothing was promoted meanwhile: the cut is still in place, so no handshake can complete.
			if !p.relayedEverywhere(t) || !promotedAt(p.a, p.b).Before(cut) || !promotedAt(p.b, p.a).Before(cut) {
				t.Fatalf("a path was promoted while the cut was in place: %s", p.describe(t))
			}

			// The cut heals; the pair goes direct again once a hold is over, on its row's schedule.
			healed := time.Now()
			p.a.nat.healFrom(p.b.endpoint(t))
			p.b.nat.healFrom(p.a.endpoint(t))
			// The pair goes direct again once a hold is over: at once for a row with no window, and at the next
			// window both ends attend for the others, which the backoff may have pushed out to every sixteenth.
			// The bound is liveness on top of the design's (the hold, then the row's schedule): the property is that
			// the pair goes direct again, and whether it waited out its hold is asserted from the packet log below.
			// Past that bound the wait goes on for as long as the two ends are still trying: on a starved host two
			// untimed trains can cross for several rearms before one lands, which is late, not never. It fails
			// when neither end has sent an initiation at the other for a whole liveness bound (the pair stopped
			// trying), or at exchangeHang, which only keeps a broken run from hanging.
			healBound := directBound(3*dead+liveness, forA)
			if !waitFor(healBound, func() bool { return p.directEverywhere(t) }) &&
				!p.directWhileTrying(t, healed, healed.Add(exchangeHang)) {
				t.Fatalf("the healed path was never promoted again on both ends: %s", p.describe(t))
			}
			// Each end's quiet hold, as the tunnel itself recorded it (the decision's, lengthened when its quiet
			// write returned), and its FIRST promotion since the cut. A handshake inside a hold ends it at once
			// (TestOneWay_AHandshakeInsideTheHoldPromotesAtOnce), and a pair can promote, flap and promote again
			// before it settles; the promotion stamp the tunnel keeps is the last one, so judging the silence up
			// to it would count what an end legitimately sent while promoted in between.
			holds, promoted, err := track.stop()
			if err != nil {
				t.Fatalf("%v: %s", err, p.describe(t))
			}
			for n, end := range holds {
				if end.Sub(demotedAt[n]) < p.a.tun.quietHold() {
					t.Fatalf("a hold ends %v after its withdrawal, want at least %v", end.Sub(demotedAt[n]), p.a.tun.quietHold())
				}
			}
			t.Logf("direct again %v after the heal (holds ended %v / %v after it, promotions %v / %v after it)",
				time.Since(healed).Round(time.Millisecond), holds[p.a].Sub(healed).Round(time.Millisecond),
				holds[p.b].Sub(healed).Round(time.Millisecond), promoted[p.a].Sub(healed).Round(time.Millisecond),
				promoted[p.b].Sub(healed).Round(time.Millisecond))

			// Silence, judged over each end's whole hold: from the moment its quiet write was seen on the device
			// until its hold ended or it promoted again, whichever came first.
			for _, n := range []*natNode{p.a, p.b} {
				until := holds[n]
				if !promoted[n].IsZero() && promoted[n].Before(until) {
					until = promoted[n]
				}
				if loud := p.loudPast(t, n, quiet[n], until); len(loud) > 0 {
					t.Fatalf("an end sent %d initiation or transport packets past its box inside its quiet hold, the first "+
						"(type %d) %v after its quiet write", len(loud), loud[0].typ, loud[0].at.Sub(quiet[n]).Round(time.Millisecond))
				}
			}

			// The healed path must carry the data, measured once it has carried traffic both ways (settledDirect).
			p.settledDirect(t, "after the heal", healBound)
			stA, _ := stateOf(p.a.tun, p.b.addr)
			stB, _ := stateOf(p.b.tun, p.a.addr)
			p.carried(t, "after the heal", leg.direct, exchangeWithin)
			// And the promotion held through the exchange: the same routed period at both ends, no withdrawal.
			nowA, _ := stateOf(p.a.tun, p.b.addr)
			nowB, _ := stateOf(p.b.tun, p.a.addr)
			if nowA.RouteEpoch != stA.RouteEpoch || nowB.RouteEpoch != stB.RouteEpoch || !nowA.Promoted || !nowB.Promoted {
				t.Fatalf("the healed path moved during the exchange (epochs %d->%d, %d->%d): %s",
					stA.RouteEpoch, nowA.RouteEpoch, stB.RouteEpoch, nowB.RouteEpoch, p.describe(t))
			}
			oa.check(t)
			ob.check(t)
		})
	}
}

// TestOneWay_AWithdrawalIsJudgedSilenceOrBlackhole is the control for the settle's judge (judgeWithdrawal):
// a guard nobody has seen fail is not evidence. On real devices with the monitors driven here, the same direct
// pair loses b's direction three ways: as silence (b's packets dropped before they reach a's device, a cut), as
// a blackhole a's device is handed (b's packets damaged, so it cannot count them), and as a blackhole at the wrong
// endpoint (b sending somewhere that is not a). a withdraws every time, on the dead-path rule; the judge must call
// the first silence and the other two blackholes.
func TestOneWay_AWithdrawalIsJudgedSilenceOrBlackhole(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	for _, tc := range []struct {
		name      string
		blackhole bool
	}{{"silence", false}, {"blackhole", true}, {"elsewhere", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			heavy(t)
			idle := func(dir string) Options {
				o := onewayOpts(dir)
				o.HealthInterval = time.Hour // idle monitors: every pass is driven here
				// A three-second window: the judge's half of it still holds several of b's fifth-of-a-second sends,
				// and each case costs a few seconds rather than a dead window of eight.
				o.DirectDeadAfter = 3 * time.Second
				return o
			}
			p := startSharedPairWith(t, idle)
			// The sampler records what the shared judge's stalled-host clause reads (device readings and monitor
			// passes), so the control below can show that clause leaves these withdrawals to the judge.
			passOne := func(n *natNode, now time.Time) {
				if read, ok := n.tun.readPeers(); ok {
					n.tun.directPass(now, read)
				}
			}
			pass := func(now time.Time) {
				for _, n := range []*natNode{p.a, p.b} {
					passOne(n, now)
				}
			}
			if err := p.a.tun.SetDirectPeers([]Peer{directRowTo(t, p.b)}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second) // a stagger between the two arms (see goDirectWith), an ordering and not a wait
			if err := p.b.tun.SetDirectPeers([]Peer{directRowTo(t, p.a)}); err != nil {
				t.Fatal(err)
			}
			if !waitFor(liveness, func() bool { pass(time.Now()); return p.directEverywhere(t) }) {
				t.Fatalf("the pair never went direct: %s", p.devices(t))
			}
			from := p.b.endpoint(t)
			// elsewhere: b's sends go to a port nobody holds, and b stops hearing a, so it cannot roam back.
			elsewhere := ""
			damaged := time.Now() // the fault starts here; nothing recorded before it is evidence about it
			switch tc.name {
			case "silence":
				p.a.nat.cutFrom(from)
			case "blackhole":
				p.a.nat.mu.Lock()
				p.a.nat.mangle[from] = true
				p.a.nat.mu.Unlock()
			case "elsewhere":
				elsewhere = "endpoint=[::1]:9\n"
				p.b.nat.cutFrom(p.a.endpoint(t))
			}
			// b goes on sending while a counts nothing from it: a keepalive every fifth of a second, so the judge's
			// window always holds several, whichever way the two ends' own timers race.
			stop := make(chan struct{})
			sent := make(chan struct{})
			go func() {
				defer close(sent)
				tick := time.NewTicker(200 * time.Millisecond)
				defer tick.Stop()
				for {
					select {
					case <-stop:
						return
					case <-tick.C:
						_ = p.b.tun.dev.IpcSet("public_key=" + p.a.pubHex + "\nupdate_only=true\n" + elsewhere +
							"persistent_keepalive_interval=0\npersistent_keepalive_interval=2\n")
					}
				}
			}()
			dead := orDur(p.a.tun.directDead, directDeadAfter)
			began := time.Now()
			counted := sampleReceived(p)
			defer counted.stop()
			// a's deciding pass waits until the records hold what the judge reads for a withdrawal at that
			// moment (withdrawalEvidenceAt), over a window that starts after the damage: a pass that cannot
			// withdraw yet runs as it comes; one that could is held while the half the judge reads is empty or
			// reaches back before the fault, so a starved sender or receive loop delays the verdict and never
			// decides it, and a packet b sent before the cut (one a loaded device handed on and did not count)
			// is never read as this fault's evidence. The bound is liveness: b sends every fifth of a
			// second.
			held := 0
			if !waitFor(dead+liveness, func() bool {
				now := time.Now()
				passOne(p.b, now)
				_, _, _, last := peerTimes(p.a, p.b)
				if (!last.IsZero() && now.Sub(last) < dead) ||
					(!now.Add(-dead).Before(damaged) && p.withdrawalEvidenceAt(t, p.a, p.b, now, dead)) {
					passOne(p.a, now)
				} else {
					held++
				}
				demotes, _, _, _ := peerTimes(p.a, p.b)
				return demotes > 0
			}) {
				t.Fatalf("a never withdrew a path it could not hear (%d deciding passes held for want of evidence): %s",
					held, p.devices(t))
			}
			if held > 0 {
				t.Logf("%d deciding pass(es) held until the judged half held a record", held)
			}
			close(stop)
			<-sent
			blackhole, why := p.judgeWithdrawal(t, p.a, p.b)
			t.Logf("%v after the damage: %s", time.Since(began).Round(time.Millisecond), why)
			if blackhole != tc.blackhole {
				t.Fatalf("the judge called a %s withdrawal blackhole=%v: %s", tc.name, blackhole, why)
			}
			// The stalled-host clause (unreadWindow) never clears a withdrawal whose window the host read: here a's
			// monitor read the device on every pass up to the deciding one, so the clause must not fire, whatever
			// the verdict above.
			samples := counted.stop()
			demotes, _, _, _ := peerTimes(p.a, p.b)
			stamps, ok := samples.withdrawals[p.a][demotes]
			if !ok {
				t.Fatal("the sampler did not see a's withdrawal")
			}
			if unread, note := unreadWindow(p.a, samples.samples[p.a], samples.passesOf(p.a), stamps); unread {
				t.Fatalf("the stalled-host clause cleared a %s withdrawal whose window a's monitor read: %s", tc.name, note)
			}
		})
	}
}

// TestOneWay_AHandshakeInsideTheHoldPromotesAtOnce: the hold silences this end, but it is not a refusal.
// When the far end starts a handshake during it (its own train, or WireGuard's retry after its data went
// unanswered), the device answers, the handshake completes, and the path is promoted on the next pass,
// hours before the hold would have ended, and the hold is over. a's monitor is idle and each pass is driven
// here on the real clock; its dead-path window is cut to a second so the withdrawal does not take twenty,
// which makes its hold three of its (hour-long) ticks. The far end's handshake is started by writing its
// peer back fresh with a keepalive, which is what its own train does, rather than by waiting out
// WireGuard's fifteen-second retry.
func TestOneWay_AHandshakeInsideTheHoldPromotesAtOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	a, b, _, pump := idlePair(t, 7118, nil)
	a.tun.mu.Lock()
	a.tun.directDead = time.Second
	a.tun.mu.Unlock()
	// b keeps routing a directly for the whole test, so the handshake it starts is the far end's and not a
	// re-punch after its own withdrawal.
	b.tun.mu.Lock()
	b.tun.directDead = time.Hour
	b.tun.mu.Unlock()
	a.nat.cutFrom(b.endpoint(t)) // a stops hearing b
	// Whatever arrived before the cut is counted at the first pass, not as evidence after it: both passes are
	// made from one read, so a packet b sent just before the cut and counted between two reads cannot read as
	// heard at the second.
	quiet, err := silenceFrom(time.Now(), a.tun)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	quiet.after(1500 * time.Millisecond)
	if a.tun.PathTo(b.addr) != "relayed" {
		t.Fatalf("a did not withdraw a path it stopped hearing: %+v", a.tun.DirectPeers())
	}
	if !waitFor(liveness, func() bool { st, _ := stateOf(a.tun, b.addr); return st.Punch.Phase == PunchResting }) {
		t.Fatalf("a withdrawn peer is not resting: %+v", a.tun.DirectPeers())
	}
	// The phase is the decision's. The write that drops the session follows it on the publisher, and a handshake
	// that lands before that write is another case (the test below), so the hold begins here when it is made.
	if !withdrawalWritten(a, b) {
		t.Fatalf("a's withdrawal never reached the device: %+v", a.tun.DirectPeers())
	}
	a.nat.healFrom(b.endpoint(t))

	// b, still routing a directly, starts a handshake; a answers it from inside its hold.
	if err := b.tun.dev.IpcSet("public_key=" + a.pubHex + "\nremove=true\npublic_key=" + a.pubHex + "\nendpoint=" +
		a.endpoint(t) + "\nallowed_ip=" + a.addr.String() + "/128\npersistent_keepalive_interval=1\n"); err != nil {
		t.Fatal(err)
	}
	// a's hold is three hour-long ticks, so however long the handshake takes on a loaded host it completes
	// inside the hold; the wait is only a liveness bound, and the hold cleared below is what proves "at once".
	if !waitFor(liveness, func() bool {
		pump(time.Now())
		return a.tun.PathTo(b.addr) == pathDirectLocal
	}) {
		t.Fatalf("a handshake the far end started inside the hold did not promote the path: %+v", a.tun.DirectPeers())
	}
	a.tun.mu.Lock()
	holdLeft, memory := a.tun.direct[b.pubHex].punch.holdUntil, a.tun.lastHold(b.pubHex, time.Now())
	a.tun.mu.Unlock()
	if !holdLeft.IsZero() || !memory.IsZero() {
		t.Fatalf("a promotion left the hold running (train %v, key %v)", holdLeft, memory)
	}
	if !routedTo(t, a.tun, b.pubHex, b.addr) {
		t.Fatal("the promotion inside the hold did not route the /128")
	}
}

// withdrawalWritten waits until every route-removing write n decided for far has been made on its device: the
// monitor decides one and the publisher makes it, after the record's fsync (unrouteAfterPublish).
func withdrawalWritten(n, far *natNode) bool {
	return waitFor(liveness, func() bool {
		n.tun.mu.Lock()
		defer n.tun.mu.Unlock()
		return n.tun.unroutePending[far.pubHex] == 0
	})
}

// TestOneWay_AnInitiationAnsweredWhileTheWithdrawalWaitsKeepsTheSession is the same far-end handshake with a's
// record write held, so the withdrawal's quiet write is still queued on the publisher when b's initiation
// arrives. A responder's handshake stamp moves only when the initiator's first data packet confirms the keys,
// so here a's answer is cut on its way to b: the initiation has arrived, the stamp has not moved, and the
// queued write must still see the far end and keep the session, taking only the /128. Wiping it would leave
// b, which retries an unanswered initiation, to start again from nothing; keeping it is what lets the retry
// promote the path once a's answers get through.
func TestOneWay_AnInitiationAnsweredWhileTheWithdrawalWaitsKeepsTheSession(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	a, b, _, pump := idlePair(t, 7132, nil)
	a.tun.mu.Lock()
	a.tun.directDead = time.Second
	a.tun.mu.Unlock()
	b.tun.mu.Lock()
	b.tun.directDead = time.Hour
	b.tun.mu.Unlock()

	// Held from here on, as an fsync on a disk that is not answering is. Swapped under a's pubMu, where the
	// publisher reads it.
	release := make(chan struct{})
	a.tun.pubMu.Lock()
	saved := writeRecordFile
	writeRecordFile = func(path string, b []byte) error {
		<-release
		return saved(path, b)
	}
	a.tun.pubMu.Unlock()
	var once sync.Once
	let := func() { once.Do(func() { close(release) }) }
	t.Cleanup(func() {
		a.tun.pubMu.Lock()
		writeRecordFile = saved
		a.tun.pubMu.Unlock()
	})
	t.Cleanup(let)

	a.nat.cutFrom(b.endpoint(t))
	quiet, err := silenceFrom(time.Now(), a.tun)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	quiet.after(1500 * time.Millisecond)
	if a.tun.PathTo(b.addr) != "relayed" {
		t.Fatalf("a did not withdraw a path it stopped hearing: %+v", a.tun.DirectPeers())
	}
	a.tun.mu.Lock()
	pending, decidedHS := a.tun.unroutePending[b.pubHex], a.tun.direct[b.pubHex].lastHS
	a.tun.mu.Unlock()
	if pending != 1 {
		t.Fatalf("the withdrawal is not waiting on the held record write (%d pending), so this test proves nothing", pending)
	}
	rxAt := func() (uint64, time.Time) {
		dump, err := a.tun.dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		return parseReceivedDump(dump)[b.pubHex], parseHandshakeDump(dump)[b.pubHex]
	}
	rx0, _ := rxAt()

	// b's initiation reaches a; a's answer does not reach b.
	b.nat.cutFrom(a.endpoint(t))
	a.nat.healFrom(b.endpoint(t))
	if err := b.tun.dev.IpcSet("public_key=" + a.pubHex + "\nremove=true\npublic_key=" + a.pubHex + "\nendpoint=" +
		a.endpoint(t) + "\nallowed_ip=" + a.addr.String() + "/128\npersistent_keepalive_interval=1\n"); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { rx, _ := rxAt(); return rx > rx0 }) {
		t.Fatal("b's initiation never reached a")
	}
	if _, hs := rxAt(); !hs.Equal(decidedHS) {
		t.Fatalf("a's handshake stamp moved (%v, decided at %v) with its answer cut, so the stamp alone would have caught this", hs, decidedHS)
	}

	let()
	if !withdrawalWritten(a, b) {
		t.Fatalf("a's withdrawal never reached the device: %+v", a.tun.DirectPeers())
	}
	if held, err := a.tun.PresharedKeyPeers(); err != nil || held[b.pubHex] {
		t.Fatalf("the slot the withdrawal shut is not given back (err %v), so no handshake of this pair can complete", err)
	}
	a.tun.mu.Lock()
	holdLeft, memory := a.tun.direct[b.pubHex].punch.holdUntil, a.tun.lastHold(b.pubHex, time.Now())
	a.tun.mu.Unlock()
	if !holdLeft.IsZero() || !memory.IsZero() {
		t.Fatalf("the queued withdrawal wiped a session the far end had opened after the decision (train %v, key %v)", holdLeft, memory)
	}
	if routedTo(t, a.tun, b.pubHex, b.addr) {
		t.Fatal("the withdrawal kept the session but left the /128 on the device")
	}

	// a's answers get through again; b's next try completes, and the path promotes.
	b.nat.healFrom(a.endpoint(t))
	if !waitFor(liveness, func() bool {
		pump(time.Now())
		return a.tun.PathTo(b.addr) == pathDirectLocal
	}) {
		t.Fatalf("the far end's handshake did not promote the path once its answers got through: %+v", a.tun.DirectPeers())
	}
	if !routedTo(t, a.tun, b.pubHex, b.addr) {
		t.Fatal("the promotion did not route the /128")
	}
}

// TestOneWay_NoHandshakeLandsBetweenAWithdrawalsReadAndItsWrite makes the two meet on purpose: a has read its
// device for the last time and has not written the withdrawal yet, and b starts a handshake that a answers. If
// it completed, a's write would wipe the session b has just made, and b would go on routing the pair to it,
// unheard, for its whole dead-path window. It must not complete: b starts another one 5 s later, a answers that
// from the peer it wrote back, and both ends are direct again. So for a pair without a pre-shared key and for
// one with, and each has its own slot back afterwards.
func TestOneWay_NoHandshakeLandsBetweenAWithdrawalsReadAndItsWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	for name, psk := range map[string]string{"no pre-shared key": "", "a pre-shared key": pskA} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			heavy(t)
			handshakeInTheGap(t, psk)
		})
	}
}

func handshakeInTheGap(t *testing.T, psk string) {
	t.Helper()
	p := startSharedPairWith(t, onewayOpts)
	toB, toA := directRowTo(t, p.b), directRowTo(t, p.a)
	toB.PresharedKeyHex, toA.PresharedKeyHex = psk, psk
	p.goDirectWith(t, toB, toA)
	aOnB := func() time.Time {
		dump, err := p.b.tun.dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		return parseHandshakeDump(dump)[p.a.pubHex]
	}
	answers := func() int {
		p.b.nat.mu.Lock()
		defer p.b.nat.mu.Unlock()
		n := 0
		for _, k := range p.b.nat.recvd[p.a.endpoint(t)] {
			if k.typ == 2 {
				n++
			}
		}
		return n
	}

	// a's withdrawal stops between its read and its write until the test lets it go.
	inGap, letGo := make(chan struct{}), make(chan struct{})
	var once, release sync.Once
	let := func() { release.Do(func() { close(letGo) }) }
	t.Cleanup(let) // before the tunnels stop, whose publisher may be the one waiting
	p.a.tun.mu.Lock()
	p.a.tun.quietGap = func() { once.Do(func() { close(inGap); <-letGo }) }
	p.a.tun.mu.Unlock()

	p.a.nat.cutFrom(p.b.endpoint(t))
	select {
	case <-inGap:
	case <-time.After(liveness + onewayOpts("").DirectDeadAfter):
		t.Fatalf("a never withdrew a path it stopped hearing: %s", p.describe(t))
	}
	old, had := aOnB(), answers()
	p.a.nat.healFrom(p.b.endpoint(t))
	var key device.NoisePublicKey
	if err := key.FromHex(p.a.pubHex); err != nil {
		t.Fatal(err)
	}
	peer := p.b.tun.dev.LookupPeer(key)
	if peer == nil {
		t.Fatal("b's device does not have a")
	}
	if err := peer.SendHandshakeInitiation(false); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { return answers() > had }) {
		t.Fatalf("a never answered b inside the gap, so nothing was forced: %s", p.describe(t))
	}
	time.Sleep(300 * time.Millisecond) // b's device takes the answer up, or refuses it
	written := time.Now()              // a's write comes after this, and so does every handshake it cannot wipe
	if hs := aOnB(); !hs.Equal(old) {
		t.Fatalf("b's handshake completed inside the gap (%v), and a's write is about to wipe it: %s", hs, p.describe(t))
	}
	let()
	if !withdrawalWritten(p.a, p.b) {
		t.Fatalf("a's withdrawal never reached the device: %s", p.describe(t))
	}

	if !waitFor(2*liveness, func() bool {
		return aOnB().After(written) && routedTo(t, p.a.tun, p.b.pubHex, p.b.addr) && routedTo(t, p.b.tun, p.a.pubHex, p.a.addr)
	}) {
		t.Fatalf("the pair is not direct at both ends again: %s", p.describe(t))
	}
	t.Logf("direct again at both ends %v after the write", time.Since(written).Round(time.Millisecond))
	for _, end := range []struct{ of, far *natNode }{{p.a, p.b}, {p.b, p.a}} {
		held, err := end.of.tun.PresharedKeyPeers()
		if err != nil || held[end.far.pubHex] != (psk != "") {
			t.Fatalf("a pre-shared key is on the device: %v (err %v), and the pair's own is %q", held[end.far.pubHex], err, psk)
		}
	}
}

// TestOneWay_AfterACutBothWaysTheOpenerRestartsFirst is the order of the two ends' holds, on real devices.
// Both monitors are idle and every pass is driven here, on one clock, so the two ends withdraw in the same
// instant, as both ends of a path cut both ways can. Every packet takes 300 ms to arrive, so two handshake
// initiations sent within that cross: each end answers the other's, neither answer matches, and with the
// production keepalive (five seconds, WireGuard's RekeyTimeout) the retries stay in step. The end that does
// not open the pair's windows holds longer, so when the opener's hold ends it alone tries, and the other
// end, still holding, answers: the pair goes direct within a round trip or two, and the other end has sent
// no initiation of its own. This proves the order; with idle monitors the tick term makes the two holds an
// hour apart, so the margin is TestQuietHold_OutlastsTheFarEndsDetection's to prove.
func TestOneWay_AfterACutBothWaysTheOpenerRestartsFirst(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	idle := func(dir string) Options {
		o := onewayOpts(dir)
		o.DirectKeepalive, o.DirectDeadAfter, o.PunchEvery = 0, 0, 0 // production: 5 s, 20 s, 5 s
		o.HealthInterval = time.Hour                                 // idle monitors: every pass is driven here
		return o
	}
	p := startSharedPairDelayed(t, idle, 300*time.Millisecond)
	var lastPass time.Time
	pass := func(now time.Time) {
		lastPass = now
		for _, n := range []*natNode{p.a, p.b} {
			read, ok := n.tun.readPeers()
			if !ok {
				t.Fatal("could not read a device")
			}
			n.tun.directPass(now, read)
		}
	}
	if err := p.a.tun.SetDirectPeers([]Peer{directRowTo(t, p.b)}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // a stagger between the two arms (see goDirectWith), an ordering and not a wait
	if err := p.b.tun.SetDirectPeers([]Peer{directRowTo(t, p.a)}); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { pass(time.Now()); return p.directEverywhere(t) }) {
		t.Fatalf("the pair never went direct: %s", p.devices(t))
	}

	// Each end hears the other after its last pass. Cut both ways; then an hour of silence on both ends from
	// that pass: both withdraw in that instant.
	heardAfterLastPass(t, p.a, p.b)
	heardAfterLastPass(t, p.b, p.a)
	p.notesMu.Lock()
	before := len(p.notes)
	p.notesMu.Unlock()
	p.a.nat.cutFrom(p.b.endpoint(t))
	p.b.nat.cutFrom(p.a.endpoint(t))
	if _, err := afterSilence(lastPass, time.Hour, p.a.tun, p.b.tun); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { return p.relayedEverywhere(t) }) { // the passes decided; this waits for their writes
		t.Fatalf("the two ends did not both withdraw: %s", p.devices(t))
	}
	// On the silence, not on the backstop: a pass an hour on that still counted the bytes heard before the cut
	// would read the path as live and withdraw it only because no handshake completed in that hour.
	p.notesMu.Lock()
	said := strings.Join(p.notes[before:], "\n")
	p.notesMu.Unlock()
	if strings.Contains(said, "completed no handshake") ||
		strings.Count(said, "stopped answering - falling back to the relay") != 2 {
		t.Fatalf("the two ends did not withdraw on the silence:\n%s", said)
	}
	p.a.nat.healFrom(p.b.endpoint(t))
	p.b.nat.healFrom(p.a.endpoint(t))
	healed := time.Now()

	// Pass both ends the instant the opener's (a's) hold is over, and on from there on the same clock.
	opensAt := holdEnd(p.a, p.b).Add(time.Millisecond)
	// The two holds are an hour apart on this clock, so a slow handshake cannot carry the passes into b's
	// hold end; the order is proved by b's initiations below, and the wait is only a liveness bound.
	if !waitFor(liveness, func() bool {
		pass(opensAt.Add(time.Since(healed)))
		return p.directEverywhere(t)
	}) {
		t.Fatalf("the pair did not go direct after the opener's hold: %s", p.devices(t))
	}
	p.b.nat.mu.Lock()
	defer p.b.nat.mu.Unlock()
	for _, k := range p.b.nat.kinds[p.a.endpoint(t)] {
		if k.typ == 1 && k.at.After(healed) {
			t.Fatalf("the end still holding sent an initiation %v after the heal; it should only have answered", k.at.Sub(healed))
		}
	}
}

// TestOneWay_AShortLivedPathWaitsForItsWindowItDoesNotGiveUp is the reading a live check caught on v0.268.1, on
// real devices and through the monitor's own pass: a windowed direct pair whose path dies within a rekey of
// coming up, while the untimed train that opened it is inside directRearmAfter, goes back to the pair's
// window (restartFor with fresh=false). Between the end of the quiet hold and the first window it attends
// it is waiting, not spent: it must read punching with no attempt, never gave-up, in the tunnel's state and
// in the record `whale ping` reads. Once a window it attended has produced no handshake, gave-up is the
// finding, with that attempt counted. Production timers, idle monitors, every pass driven here; the hold,
// which would run seventy seconds of wall clock from the pass's future instant, is ended by hand.
func TestOneWay_AShortLivedPathWaitsForItsWindowItDoesNotGiveUp(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	t.Parallel()
	heavy(t)
	idle := func(dir string) Options {
		o := onewayOpts(dir)
		o.DirectKeepalive, o.DirectDeadAfter, o.PunchEvery, o.DirectRearmAfter = 0, 0, 0, 0 // production: 5 s, 20 s, 5 s, 2 min
		o.HealthInterval = time.Hour                                                        // idle monitors: every pass is driven here
		return o
	}
	p := startSharedPairWith(t, idle)
	var lastPass time.Time
	pass := func(now time.Time) {
		lastPass = now
		for _, n := range []*natNode{p.a, p.b} {
			read, ok := n.tun.readPeers()
			if !ok {
				t.Fatal("could not read a device")
			}
			n.tun.directPass(now, read)
		}
	}
	forA, forB := rowsFor(t, windowedRow, p)
	if err := p.a.tun.SetDirectPeers([]Peer{forA}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // a stagger between the two arms (see goDirectWith), an ordering and not a wait
	if err := p.b.tun.SetDirectPeers([]Peer{forB}); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { pass(time.Now()); return p.directEverywhere(t) }) {
		t.Fatalf("the pair never went direct: %s", p.devices(t))
	}

	// Each end hears the other after its last pass, as when the keepalive the far end sent at its promotion
	// is still on its way at that pass. Cut both ways; then thirty seconds of silence on each end from that
	// pass: past the dead-path window, well inside a rekey of the promotion and inside directRearmAfter of the
	// untimed train, so both rows go back to the window. What was heard before the cut is heard before the
	// silence, and the silence runs on the test's clock, so a slow run cannot stretch it.
	heardAfterLastPass(t, p.a, p.b)
	heardAfterLastPass(t, p.b, p.a)
	p.a.nat.cutFrom(p.b.endpoint(t))
	p.b.nat.cutFrom(p.a.endpoint(t))
	if _, err := afterSilence(lastPass, 30*time.Second, p.a.tun, p.b.tun); err != nil {
		t.Fatal(err)
	}
	if !waitFor(liveness, func() bool { return p.relayedEverywhere(t) }) { // the passes decided; this waits for their writes
		t.Fatalf("the two ends did not both withdraw: %s", p.devices(t))
	}
	ends := []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}}
	for _, e := range ends {
		st, _ := stateOf(e.self.tun, e.far.addr)
		if st.Punch.Phase != PunchResting || !st.Punch.Timed || st.Punch.Attempts != 0 {
			t.Fatalf("%s in its hold reads %+v, want resting, back on the window, no attempt", e.self.addr, st.Punch)
		}
	}

	// The hold is over and the first window has not been attended yet.
	for _, e := range ends {
		e.self.tun.mu.Lock()
		if d := e.self.tun.direct[e.far.pubHex]; d != nil && d.punch != nil {
			d.punch.holdUntil = time.Now().Add(-time.Millisecond)
		}
		e.self.tun.mu.Unlock()
		e.self.tun.publishPaths()
		dir := p.dirA
		if e.self == p.b {
			dir = p.dirB
		}
		st, _ := stateOf(e.self.tun, e.far.addr)
		rec, ok := published(t, dir, e.self.addr, e.far.addr)
		if st.Punch.Phase != PunchTrying || st.Punch.Attempts != 0 || !st.Punch.Timed {
			t.Fatalf("%s after its hold, before its window, reads %+v, want punching with no attempt", e.self.addr, st.Punch)
		}
		if !ok || rec.Punch.Phase != string(PunchTrying) || rec.Punch.Attempts != 0 {
			t.Fatalf("%s published %+v after its hold, want punching with no attempt", e.self.addr, rec.Punch)
		}
	}

	// The window: each end joins it, and with the cut still in place nothing comes back. Once it is over the
	// miss is the finding, gave-up with the attempt behind it.
	pass(time.Now())
	for _, e := range ends {
		if st, _ := stateOf(e.self.tun, e.far.addr); st.Punch.Phase != PunchTrying || st.Punch.Attempts != 1 {
			t.Fatalf("%s in its window reads %+v, want punching with its one attempt", e.self.addr, st.Punch)
		}
	}
	// The phase is the state under test; how long the window lasts is the tunnel's, so the wait is only a
	// liveness bound.
	if !waitFor(liveness, func() bool {
		pass(time.Now())
		for _, e := range ends {
			if st, _ := stateOf(e.self.tun, e.far.addr); st.Punch.Phase != PunchGaveUp {
				return false
			}
		}
		return true
	}) {
		t.Fatalf("an attended window with no handshake did not end as a finding: %s", p.devices(t))
	}
	for _, e := range ends {
		if st, _ := stateOf(e.self.tun, e.far.addr); st.Punch.Attempts < 1 {
			t.Fatalf("%s reads gave-up with no attempt: %+v", e.self.addr, st.Punch)
		}
	}
}

// TestOneWay_AnEndWhoseKeepaliveNeverFiresIsStillHeard: WireGuard re-arms a peer's persistent keepalive on
// every packet it receives, so an end whose timer keeps losing the race to the far end's keepalives sends
// nothing on an idle path, and the far end, which keeps the path on what it hears, withdraws a path that
// works. Here b's keepalive for a is switched off, which is that end as the far end sees it, and the
// pair is left idle for three dead-path windows: b must still be heard (keepHeard), neither end may withdraw,
// and every kick b's monitor makes must come on the pass its rule names, with a send on the wire for each.
// Once with the fast test tick, and once at production's ratio, where the tick is a keepalive interval and a
// send can be seen a whole tick late.
//
// The kick rule is judged on b's own passes, recorded by the keepHeardTrace seam, not on the wall-clock gap
// between two sends: that gap is kickEvery plus however late b's monitor ticked plus however long the
// kick took to reach the socket, and a starved runner stretched it to 6.07 s against a bound of 4.95 s while
// every decision was on time. judgeKicks replays the rule over the recorded passes, so a kick made a pass late,
// or one made early, fails on any machine, and a slow machine fails nothing.
func TestOneWay_AnEndWhoseKeepaliveNeverFiresIsStillHeard(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	for _, tc := range []struct {
		name string
		opts func(dir string) Options
	}{
		{"the fast tick", onewayOpts},
		{"production's tick ratio", func(dir string) Options {
			o := onewayOpts(dir)
			o.HealthInterval = o.DirectKeepalive
			return o
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			heavy(t)
			p := startSharedPairWith(t, tc.opts)
			p.goDirectWith(t, directRowTo(t, p.b), directRowTo(t, p.a))
			o := tc.opts("")
			var trMu sync.Mutex
			var trace []keepHeardPass
			p.b.tun.mu.Lock()
			p.b.tun.keepHeardTrace = func(key string, seen, now time.Time, grew, kicked bool) {
				if key != p.a.pubHex {
					return
				}
				trMu.Lock()
				trace = append(trace, keepHeardPass{seen: seen, now: now, grew: grew, kicked: kicked})
				trMu.Unlock()
			}
			p.b.tun.mu.Unlock()
			// b's own timer is switched off once, here, and nothing may switch it on again: a kick is the device's
			// SendKeepalive and writes no configuration, and the path stays promoted, so no arm or demotion writes
			// the peer either. With the interval at zero wireguard-go's persistent-keepalive timer cannot send,
			// whenever it expires, so on the idle path b's transport sends to a are its monitor's kicks and what
			// wireguard-go sends on its own (a rekey's confirmation, a passive keepalive after data), none of them the
			// persistent timer. This used to be re-written every 300 ms, after a kick had switched the timer
			// back on; a starved writer let it fire, and the gap control below read a send 1.26 s after another.
			switchOff := func() {
				if err := p.b.tun.dev.IpcSet("public_key=" + p.a.pubHex + "\nupdate_only=true\npersistent_keepalive_interval=0\n"); err != nil {
					t.Fatalf("switch b's keepalive for a off: %v", err)
				}
			}
			switchOff()
			began := time.Now()
			until := began.Add(3 * o.DirectDeadAfter)
			// The path is held for three windows AND until the records hold the evidence the judgments below
			// read (three traced kicks, four transport sends to a): on a starved box b's monitor makes fewer
			// passes in three windows, so the evidence is waited for, never assumed from the time.
			// The liveness bound only stops a monitor that never kicks from hanging the test.
			giveUp := began.Add(12 * o.DirectDeadAfter)
			// A withdrawal in the hold is judged, not taken as the failure: on a host starved for whole seconds b's
			// kick can reach a's device later than a's dead window, and a withdrawing then is the fallback the
			// design makes on silence. It fails when it was not silence (judgeWithdrawal, then the device's own
			// count), or when b's monitor broke the kick rule on its own passes, which is what this test is about.
			// Otherwise the pair is settled direct again and the hold starts over, a bounded number of times.
			counted := sampleReceived(p)
			defer func() { counted.stop() }()
			fallbacks := 0
			perEnd := func() map[*natNode]int {
				da, _, _, _ := peerTimes(p.a, p.b)
				db, _, _, _ := peerTimes(p.b, p.a)
				return map[*natNode]int{p.a: da, p.b: db}
			}
			demotes := func() int { m := perEnd(); return m[p.a] + m[p.b] }
			heldEnds := perEnd()
			heldFrom := demotes()
			for time.Now().Before(until) || !p.keepaliveEvidence(t, &trMu, &trace, began) {
				// A withdrawal first: its own writes change b's keepalive, so the control below reads only a hold
				// in which neither end has withdrawn.
				withdrawn := demotes() > heldFrom || !p.directEverywhere(t)
				// The control, read from b's device on every poll: its keepalive for a is still off, so its own timer
				// cannot have sent anything and this is an end whose timer never fires.
				if present, ka, _ := peerSection(t, p.b.tun, p.a.pubHex); !present {
					t.Fatalf("%v in, b's device no longer holds a peer for a: %s", time.Since(began).Round(time.Millisecond), p.describe(t))
				} else if ka != "0" && !withdrawn && demotes() == heldFrom {
					t.Fatalf("%v in, b's keepalive for a reads %q, so something switched its own timer back on and this no longer tests an end whose timer never fires",
						time.Since(began).Round(time.Millisecond), ka)
				}
				if withdrawn {
					if demotes() == heldFrom {
						// Not a withdrawal the monitor decided: something else took the path away.
						t.Fatalf("%v in, a path whose one end is never sent a keepalive by its own timer was withdrawn: %s",
							time.Since(began).Round(time.Millisecond), p.describe(t))
					}
					p.judgeHoldWithdrawal(t, counted, time.Since(began).Round(time.Millisecond), heldEnds)
					trMu.Lock()
					passes := append([]keepHeardPass(nil), trace...)
					trMu.Unlock()
					if err := judgeKicks(passes, kickEveryOf(p.b.tun)); err != nil && !strings.HasPrefix(err.Error(), "no traced pass kicked") {
						t.Fatalf("%v in, the path was withdrawn and b's monitor had broken the kick rule: %v: %s",
							time.Since(began).Round(time.Millisecond), err, p.describe(t))
					}
					if fallbacks++; fallbacks > 3 {
						t.Fatalf("the pair fell back on silence %d times in the hold, so the host never let it be held: %s", fallbacks, p.describe(t))
					}
					t.Logf("%v in, the pair fell back on silence (b's kicks on their rule); settled again and held anew",
						time.Since(began).Round(time.Millisecond))
					p.settledDirect(t, "after a fallback in the hold", liveness)
					trMu.Lock()
					trace = nil
					trMu.Unlock()
					switchOff()
					counted = sampleReceived(p)
					heldEnds, heldFrom = perEnd(), demotes()
					began = time.Now()
					until, giveUp = began.Add(3*o.DirectDeadAfter), began.Add(12*o.DirectDeadAfter)
					continue
				}
				if time.Now().After(giveUp) {
					break // the count check below names what is missing
				}
				time.Sleep(100 * time.Millisecond)
			}
			counted.stop() // puts b's trace back as the test installed it, before the test takes it away
			// b's kicks stop here: every kick takes the peer-write lock before it sends, so with it held nothing new is
			// queued and the wait below sees only the backlog. A pass that traced its kick and is now blocked on the lock
			// owes exactly one packet, the one the judgment allows. Released once the count is read, and on any failure.
			p.b.tun.peerWrite.Lock()
			held := true
			release := func() {
				if held {
					held = false
					p.b.tun.peerWrite.Unlock()
				}
			}
			defer release()
			p.b.tun.mu.Lock()
			every := p.b.tun.kickEvery()
			p.b.tun.keepHeardTrace = nil
			p.b.tun.mu.Unlock()
			trMu.Lock()
			passes := append([]keepHeardPass(nil), trace...)
			trMu.Unlock()
			var gaps []time.Duration
			var last, firstKick time.Time
			kicks, sentAfter := 0, 0
			for _, q := range passes {
				if q.kicked {
					kicks++
					if firstKick.IsZero() {
						firstKick = q.now
					}
				}
			}
			// A kick's packet leaves through wireguard-go's encryption and send routines, which run on their own and on a
			// starved box can hold several queued kicks' packets at once (seen: seven kicks, five on the wire when read).
			// So the count is read once that backlog has drained: when b has sent a packet for every traced kick but the
			// one a blocked pass may owe (a rekey's confirmation counts too, at most one per rekey), or when nothing more
			// has left for a in exchangeQuiet. No new kick can add to it while the lock above is held. The judgment below
			// is unchanged.
			// One rule decides which of b's packets count, for the wait and for the judgment alike, so the wait ends
			// exactly when the judgment could pass.
			counts := func(k sentKind) bool {
				return k.typ == 4 && !k.at.Before(began.Add(time.Second)) && !firstKick.IsZero() && !k.at.Before(firstKick)
			}
			sentSince := func() int {
				n := 0
				p.b.nat.mu.Lock()
				defer p.b.nat.mu.Unlock()
				for _, k := range p.b.nat.kinds[p.a.endpoint(t)] {
					if counts(k) {
						n++
					}
				}
				return n
			}
			for seen, at := sentSince(), time.Now(); seen < kicks-1 && time.Since(at) < exchangeQuiet; time.Sleep(100 * time.Millisecond) {
				if n := sentSince(); n != seen {
					seen, at = n, time.Now()
				}
			}
			p.b.nat.mu.Lock()
			for _, k := range p.b.nat.kinds[p.a.endpoint(t)] {
				if k.typ != 4 || k.at.Before(began.Add(time.Second)) {
					continue
				}
				if counts(k) {
					sentAfter++
				}
				if !last.IsZero() {
					gaps = append(gaps, k.at.Sub(last))
				}
				last = k.at
			}
			p.b.nat.mu.Unlock()
			release()
			if len(gaps) < 3 || kicks < 3 {
				t.Fatalf("b sent a %d times and kicked %d times in %v, so a stayed promoted on something else",
					len(gaps)+1, kicks, time.Since(began).Round(time.Millisecond))
			}
			lo, hi := gaps[0], gaps[0]
			for _, g := range gaps {
				lo, hi = min(lo, g), max(hi, g)
			}
			// the wall-clock gaps are reported, never judged: the kick rule is judged on b's own passes
			t.Logf("b's sends to a: %d, %v to %v apart; %d passes, %d kicks (kickEvery %v, tick %v, window %v)",
				len(gaps)+1, lo.Round(time.Millisecond), hi.Round(time.Millisecond), len(passes), kicks, every,
				o.HealthInterval, o.DirectDeadAfter)
			if err := judgeKicks(passes, every); err != nil {
				t.Fatalf("b's monitor broke the kick rule: %v", err)
			}
			// every kick but the last, whose packet may still be on its way, reached the wire
			if sentAfter < kicks-1 {
				t.Fatalf("b's monitor kicked %d times and only %d transport packets left for a from the first kick on",
					kicks, sentAfter)
			}
			// The control is the device read in the hold loop above, made on every poll, once more here at the end.
			// The gaps between b's sends used to stand in for it, and they measure the scheduler as well: a kick a
			// pass late and a rekey's confirmation can both put two sends closer than kickEvery with b's timer off.
			if _, ka, _ := peerSection(t, p.b.tun, p.a.pubHex); ka != "0" {
				t.Fatalf("b's keepalive for a reads %q at the end of the window, so its own timer was switched back on", ka)
			}
		})
	}
}

// keepHeardPass is one keepHeard decision for one peer, as the keepHeardTrace seam reports it: the pass's read lies
// between seen, the instant its stamps take, and now, the instant its kick is judged at.
type keepHeardPass struct {
	seen, now    time.Time
	grew, kicked bool
}

// directWhileTrying waits for the pair to route each other directly for as long as at least one end has sent
// the other a handshake initiation within the last liveness bound, and no later than hang. It reports whether
// the pair went direct; a false names, in the log, which of the two ran out.
func (p *sharedPair) directWhileTrying(t *testing.T, since, hang time.Time) bool {
	t.Helper()
	lastInit := func() time.Time {
		var last time.Time
		for _, e := range []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}} {
			for _, k := range e.self.nat.sentKindsTo(e.far.endpoint(t)) {
				if k.typ == 1 && k.at.After(last) {
					last = k.at
				}
			}
		}
		return last
	}
	for {
		if p.directEverywhere(t) {
			t.Logf("direct again %v after %v, both ends still trying", time.Since(since).Round(time.Millisecond), since.Format("15:04:05.000"))
			return true
		}
		now := time.Now()
		if last := lastInit(); now.Sub(last) > liveness {
			t.Logf("neither end has initiated at the other since %v (%v ago): the pair stopped trying",
				last.Format("15:04:05.000"), now.Sub(last).Round(time.Millisecond))
			return p.directEverywhere(t)
		}
		if now.After(hang) {
			t.Logf("still trying %v after %v, past the hang bound", now.Sub(since).Round(time.Millisecond), since.Format("15:04:05.000"))
			return p.directEverywhere(t)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// unreadWindow reports whether nobody read n's device inside the dead window before a withdrawal: fewer than two
// sampler readings in it, and no monitor pass in it but the deciding one, while the monitor's stamps keep the
// dead-path rule. Then the withdrawal was made on the deciding read alone, which showed nothing new.
func unreadWindow(n *natNode, samples []rxSample, passes []time.Time, stamps withdrawalStamps) (bool, string) {
	n.tun.mu.Lock()
	dead := orDur(n.tun.directDead, directDeadAfter)
	n.tun.mu.Unlock()
	at, from := stamps.at, stamps.at.Add(-dead)
	if at.Sub(stamps.lastSeen) < dead {
		return false, ""
	}
	read := 0
	for _, s := range samples {
		if !s.at.Before(from) && !s.at.After(at) {
			read++
		}
	}
	if read >= 2 {
		return false, ""
	}
	var prev time.Time
	for _, q := range passes {
		if q.Before(at) && q.After(prev) {
			prev = q
		}
		if q.After(from) && q.Before(at) {
			return false, ""
		}
	}
	if prev.IsZero() {
		return false, ""
	}
	return true, fmt.Sprintf("stalled-host clause: the host read nothing inside the window: the monitor's pass before the deciding one was %v earlier, "+
		"so the withdrawal rests on the deciding read alone, which showed nothing new: the fallback on a stalled host",
		at.Sub(prev).Round(time.Millisecond))
}

// stalledNote is what the stalled-host clause found: whether it clears the withdrawal, and why.
type stalledNote struct {
	cleared bool
	text    string
}

func blackholeUnlessCleared(n stalledNote) bool { return !n.cleared }

// stalledFallback is the stalled-host clause of judgeWithdrawalFrom. It has something to say only when nobody read
// the window (unreadWindow). Then it clears the withdrawal as the fallback, unless the device had lost a /128
// routed to far: a write that resets the peer leaves that, and a reset nobody read cannot be told from silence,
// so the verdict stays "cannot tell".
func stalledFallback(n *natNode, far netip.Addr, samples []rxSample, passes []time.Time, stamps withdrawalStamps) (stalledNote, bool) {
	unread, note := unreadWindow(n, samples, passes, stamps)
	if !unread {
		return stalledNote{}, false
	}
	if stamps.lost {
		return stalledNote{text: note + ", but the device had lost a /128 routed to " + far.String() +
			", which a write that resets the peer leaves, and a reset nobody read cannot be told from silence"}, true
	}
	return stalledNote{cleared: true, text: note}, true
}

// kickEveryOf is the tunnel's kick interval, read under its lock.
func kickEveryOf(tun *Tunnel) time.Duration {
	tun.mu.Lock()
	defer tun.mu.Unlock()
	return tun.kickEvery()
}

// judgeHoldWithdrawal fails the test when an end that withdrew during a hold did so on anything but silence,
// judged exactly as settledDirect judges a withdrawal on its way (judgeWithdrawalFrom).
func (p *sharedPair) judgeHoldWithdrawal(t *testing.T, counted *rxSampler, in time.Duration, before map[*natNode]int) {
	t.Helper()
	samples := counted.stop()
	for _, e := range []struct{ self, far *natNode }{{p.a, p.b}, {p.b, p.a}} {
		demotes, _, _, _ := peerTimes(e.self, e.far)
		if demotes <= before[e.self] {
			continue
		}
		blackhole, why := p.judgeWithdrawalFrom(t, e.self, e.far, samples, demotes)
		if blackhole {
			t.Fatalf("%v in, a path whose one end is never sent a keepalive by its own timer was withdrawn: %s: %s", in, why, p.describe(t))
		}
		t.Logf("%v in: %s", in, why)
	}
}

// keepaliveEvidence says whether the keepalive test's records already hold what it judges: three passes of b's
// monitor that kicked a, and four transport packets b sent a from a second after the test began.
func (p *sharedPair) keepaliveEvidence(t *testing.T, mu *sync.Mutex, trace *[]keepHeardPass, began time.Time) bool {
	t.Helper()
	kicks := 0
	mu.Lock()
	for _, q := range *trace {
		if q.kicked {
			kicks++
		}
	}
	mu.Unlock()
	if kicks < 3 {
		return false
	}
	sent := 0
	ep := p.a.endpoint(t)
	p.b.nat.mu.Lock()
	defer p.b.nat.mu.Unlock()
	for _, k := range p.b.nat.kinds[ep] {
		if k.typ == 4 && !k.at.Before(began.Add(time.Second)) {
			sent++
		}
	}
	return sent >= 4
}

// judgeKicks replays keepHeard's rule over the passes a monitor made for one routed, promoted peer, from the
// passes alone: a send is counted from the read before the one that saw it (the earliest it can have left), the
// growth that follows a kick is the kick's own and moves nothing, and a pass kicks exactly when kickEvery has
// passed since the count began. A pass that saw growth never kicks. Judging begins at the first traced kick, so
// the passes before it are not judged. Every term is a recorded pass, so a starved scheduler can make
// the passes late but can never make this fail; a kick made a pass early or a pass late fails it on any machine.
func judgeKicks(passes []keepHeardPass, every time.Duration) error {
	// Judging starts at the first traced kick. The trace is installed on a pair that is already direct, so
	// production's anchor before then (its last read, or a kick from before the trace) is not in the trace;
	// a kick is the one pass whose anchor is unambiguous: the count restarts at the kick's own clock.
	var anchor, prev time.Time
	started, kicked := false, false
	for i, q := range passes {
		if q.grew && q.kicked {
			return fmt.Errorf("pass %d at %v both saw growth and kicked", i, q.now)
		}
		switch {
		case !started:
			if q.kicked {
				anchor, kicked, started = q.now, true, true
			}
		case q.grew:
			// growth counts from the read before it, unless a kick is outstanding: then it is the kick's
			// own bytes arriving and the count stays where the kick put it
			if !kicked {
				anchor = prev // the seen of the read before: the earliest the send can have left
			}
			kicked = false
		case q.kicked && q.now.Sub(anchor) < every:
			return fmt.Errorf("pass %d kicked %v after the count began, before kickEvery (%v)", i, q.now.Sub(anchor), every)
		case !q.kicked && q.now.Sub(anchor) >= every:
			return fmt.Errorf("pass %d did not kick %v after the count began, past kickEvery (%v)", i, q.now.Sub(anchor), every)
		case q.kicked:
			anchor, kicked = q.now, true
		}
		prev = q.seen
	}
	if !started {
		return fmt.Errorf("no traced pass kicked in %d passes", len(passes))
	}
	return nil
}

// TestOneWay_AFarEndThatKeepsInitiatingCannotHoldAPathOpen is the backstop. The far end here does not go
// quiet when it stops hearing (an older whisper, or a node that restarted and lost its hold): it keeps
// initiating a handshake (WireGuard sends one every five seconds), nothing completes, and every initiation
// counts as received bytes on this end. Received bytes alone would keep the path forever. A session
// WireGuard refuses after RejectAfterTime cannot carry anything, so a promoted peer with no completed
// handshake for that long, and a dead-path window more, is withdrawn whatever arrives from it, and stays
// withdrawn while the initiations go on arriving: only a handshake observed since the withdrawal promotes.
// The test shortens the bound once the cut is in, so it does not wait three minutes.
func TestOneWay_AFarEndThatKeepsInitiatingCannotHoldAPathOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	t.Parallel()
	heavy(t)
	// WireGuard sends at most one initiation per RekeyTimeout (5 s), and the dead-path window (8 s) is longer
	// than that, so initiations alone keep b's evidence fresh.
	p := startSharedPair(t)
	p.goDirectWith(t, directRowTo(t, p.b), directRowTo(t, p.a))
	dead := onewayOpts("").DirectDeadAfter
	// b's own window is three RekeyTimeouts, not the eight seconds a judges by. The control below rests on a's
	// initiations alone keeping b fresh, and an initiation can come late on a loaded host: against eight seconds a
	// retry three seconds late read as silence, which is the host and not the property. Fifteen leaves ten.
	bDead := 3 * device.RekeyTimeout
	p.b.tun.mu.Lock()
	p.b.tun.directDead = bDead
	p.b.tun.mu.Unlock()

	// b's packets stop reaching a. a withdraws; then a behaves like a far end that never goes quiet.
	p.a.nat.cutFrom(p.b.endpoint(t))
	if !waitFor(liveness, func() bool { return p.a.tun.PathTo(p.b.addr) == "relayed" }) {
		t.Fatalf("a never withdrew a path it stopped hearing: %s", p.describe(t))
	}
	if _, demotedAt, _, lastSeen := peerTimes(p.a, p.b); demotedAt.Sub(lastSeen) < dead {
		t.Fatalf("a withdrew %v after the last evidence it saw, inside the %v window: %s", demotedAt.Sub(lastSeen), dead, p.describe(t))
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_ = p.a.tun.dev.IpcSet("public_key=" + p.b.pubHex + "\nupdate_only=true\npersistent_keepalive_interval=1\n")
			select {
			case <-stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}()
	defer func() { close(stop); <-done }()

	// The control: more than one of b's dead-path windows on, the initiations alone have kept b's evidence fresh.
	// This sleep is the property's own window, not a wait for something to happen, so it stays on the wall clock;
	// its margin is an initiation every RekeyTimeout (5 s) against b's fifteen-second dead window.
	time.Sleep(bDead + device.RekeyTimeout)
	if p.b.tun.PathTo(p.a.addr) != "direct-local" {
		t.Fatalf("b withdrew before the backstop was shortened, so this proves nothing about it: %s", p.describe(t))
	}
	// WireGuard sends at most one initiation per RekeyTimeout (5 s); the wait is for one to arrive, bounded
	// only to tell a slow sender from none.
	_, rxBefore := peerCounters(t, p.b.tun, p.a.pubHex)
	if !waitFor(liveness, func() bool {
		_, rx := peerCounters(t, p.b.tun, p.a.pubHex)
		return rx > rxBefore
	}) {
		t.Fatal("nothing arrived at b from a, so the far end was not sending and this proves nothing")
	}

	p.b.tun.mu.Lock()
	p.b.tun.directProof = 3 * time.Second
	p.b.tun.mu.Unlock()
	// b's next pass is past the shortened bound already, so it withdraws there. The wait is for that pass and
	// its write, bounded only to tell late from never; that it was the backstop and not silence that withdrew
	// the path is asserted from b's own note at the end.
	var missing []string
	if !waitFor(liveness, func() bool { missing = p.notRelayed(t); return len(missing) == 0 }) {
		t.Fatalf("a path with no completed handshake for longer than the bound was kept (missing at the deadline: %s): %s",
			strings.Join(missing, "; "), p.describe(t))
	}

	// And it stays withdrawn, tick after tick, for a dead-path window and an initiation more of them arriving:
	// the bytes that were still fresh at the withdrawal are not a handshake, so they cannot promote it again.
	demotes := func() int {
		p.b.tun.mu.Lock()
		defer p.b.tun.mu.Unlock()
		return p.b.tun.direct[p.a.pubHex].demotes
	}
	// The stretch is at least the window and an initiation, and it lasts until an initiation has actually
	// arrived since the withdrawal: on a starved host the next one can come later than RekeyTimeout, and a
	// stretch with nothing arriving would prove nothing. Bounded by liveness to tell a slow sender from none.
	_, rxAtWithdrawal := peerCounters(t, p.b.tun, p.a.pubHex)
	from := time.Now()
	arrived := false
	for !arrived || time.Since(from) < bDead+device.RekeyTimeout {
		if routedTo(t, p.b.tun, p.a.pubHex, p.a.addr) || p.b.tun.PathTo(p.a.addr) != "relayed" || demotes() != 1 {
			t.Fatalf("the withdrawn path came back with no handshake (demotes %d): %s", demotes(), p.describe(t))
		}
		if _, rx := peerCounters(t, p.b.tun, p.a.pubHex); rx > rxAtWithdrawal {
			arrived = true
		}
		if time.Since(from) > liveness {
			t.Fatal("nothing arrived from a after b withdrew, so staying withdrawn proves nothing")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// And the withdrawal was the backstop's, not a gap in the initiations long enough to read as silence.
	p.notesMu.Lock()
	said := strings.Join(p.notes, "\n")
	p.notesMu.Unlock()
	if !strings.Contains(said, "b: whisper: the direct path to far has completed no handshake") {
		t.Fatalf("b withdrew, but not by the backstop; the tunnels said:\n%s", said)
	}
	p.carried(t, "after the backstop", leg.relayed, exchangeWithin)
}

// TestOneWay_AHandshakeStampedByAClockThatSteppedBackStillCounts: the device stamps a handshake with the
// wall clock, so after the clock steps back a new handshake carries an OLDER stamp than the last one. It
// is a handshake all the same (the device writes the stamp only when one completes), and a promoted path
// that saw one is proven: the backstop must not withdraw it. Driven from real device reads of a promoted
// pair, with the handshake stamps rewritten as a stepped clock would have written them.
func TestOneWay_AHandshakeStampedByAClockThatSteppedBackStillCounts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	a, b, _, _ := idlePair(t, 7116, nil)
	a.tun.mu.Lock()
	a.tun.directProof = 3 * time.Second
	d := a.tun.direct[b.pubHex]
	last, rx := d.lastHS, d.rx
	a.tun.mu.Unlock()
	pass := func(now time.Time, hs time.Time) {
		read, ok := a.tun.readPeers()
		if !ok {
			t.Fatal("could not read the device")
		}
		rx += 100 // the far end's keepalives keep arriving throughout
		a.tun.reconcileDirectPeers(now, map[string]time.Time{b.pubHex: hs}, map[string]uint64{b.pubHex: rx}, read.allowed)
	}
	// The promotion was observed just before start. At start+2s the session rekeys under a clock that went
	// back an hour; at start+4s the promotion's own handshake is past the 3 s bound, and only the stepped one
	// observed at start+2s keeps the path proven.
	start := time.Now()
	stepped := last.Add(-time.Hour)
	for i, at := range []struct {
		after time.Duration
		hs    time.Time
	}{{0, last}, {2 * time.Second, stepped}, {4 * time.Second, stepped}} {
		pass(start.Add(at.after), at.hs)
		if a.tun.PathTo(b.addr) != pathDirectLocal {
			t.Fatalf("pass %d: a healthy path whose handshake was stamped by a stepped-back clock was withdrawn: %+v", i, a.tun.DirectPeers())
		}
	}
	// The control: the same passes with no new handshake at all are withdrawn by the shortened bound.
	pass(start.Add(20*time.Second), stepped)
	if a.tun.PathTo(b.addr) != "relayed" {
		t.Fatalf("a path with no handshake past the bound was kept, so the passes above prove nothing: %+v", a.tun.DirectPeers())
	}
}

// TestOneWay_TheQuietHoldSurvivesAReArmAndAReinstall: a refresh inside the hold that re-arms the row (its
// declared endpoints changed) or removes and installs it again, or a peer that vanished from the device and
// is armed again, must not make this end send at the far end, which may still be routing the pair directly;
// the punch inside the hold sends nothing either; and once the hold is over the train resumes. a's monitor
// is idle and every pass is driven here. The hold runs on the clock of the pass that withdrew (an hour
// ahead), so the re-arm, re-install and re-create steps, which read the real clock, prove the hold is
// carried to them. This test proves where the hold reaches, not its length: an idle monitor's hour-long
// tick makes the hold hours long. TestQuietHold_OutlastsTheFarEndsDetection pins the length, and the
// scenario checks it on running tunnels.
func TestOneWay_TheQuietHoldSurvivesAReArmAndAReinstall(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	a, b, _, pump := idlePair(t, 7115, nil)
	far := b.endpoint(t)
	silentSince := func(at time.Time) bool {
		for _, s := range a.nat.sendsTo(far) {
			if s.After(at) {
				return false
			}
		}
		return true
	}
	assertSilent := func(step string) {
		t.Helper()
		if present, ka, allowed := peerSection(t, a.tun, b.pubHex); !present || ka != "0" || len(allowed) != 0 {
			t.Fatalf("%s: present=%v keepalive=%q allowed=%v, want armed silent with nothing routed", step, present, ka, allowed)
		}
		st, _ := stateOf(a.tun, b.addr)
		if st.Punch.Phase != PunchResting || st.Punch.Attempts != 0 || st.Promoted {
			t.Fatalf("%s: the held peer reports %+v, want relayed and resting", step, st)
		}
	}

	// An hour with nothing from b: a withdraws, and its hold runs from that pass's clock.
	withdrawnAt, err := afterSilence(time.Now(), time.Hour, a.tun)
	if err != nil {
		t.Fatal(err)
	}
	if a.tun.PathTo(b.addr) != "relayed" {
		t.Fatalf("a did not withdraw: %+v", a.tun.DirectPeers())
	}
	hold := a.tun.quietHold()
	// The quiet write lands under the peer-write lock after the pass: wait for the device to show it.
	if !waitFor(liveness, func() bool {
		present, ka, allowed := peerSection(t, a.tun, b.pubHex)
		return present && ka == "0" && len(allowed) == 0
	}) {
		t.Fatal("the withdrawal never wrote the peer back silent")
	}
	mark := time.Now()
	assertSilent("after the withdrawal")

	// A pass inside the hold sends nothing.
	pump(withdrawnAt.Add(hold / 2))
	assertSilent("a pass inside the hold")

	// A refresh whose declared endpoints changed re-arms the row from scratch: still silent.
	moved := directRowTo(t, b)
	moved.Candidates = append(moved.Candidates, Candidate{Endpoint: "[::1]:9", Source: SourcePublic})
	if err := a.tun.SetDirectPeers([]Peer{moved}); err != nil {
		t.Fatal(err)
	}
	assertSilent("a re-arm inside the hold")

	// The row goes and comes back: the hold is the key's, so still silent.
	if err := a.tun.SetDirectPeers(nil); err != nil {
		t.Fatal(err)
	}
	if err := a.tun.SetDirectPeers([]Peer{directRowTo(t, b)}); err != nil {
		t.Fatal(err)
	}
	assertSilent("a re-install inside the hold")

	// The peer vanishes from the device behind the tunnel's back; the next pass arms it again, silent.
	if err := a.tun.dev.IpcSet("public_key=" + b.pubHex + "\nremove=true\n"); err != nil {
		t.Fatal(err)
	}
	pump(withdrawnAt.Add(hold / 2))
	assertSilent("a re-create inside the hold")
	// A grace for anything the device had already queued to show up in the log. A starved host can only
	// shorten what it shows, so this can let a send slip past, never fail a silent end.
	time.Sleep(300 * time.Millisecond)
	if !silentSince(mark) {
		t.Fatal("a sent at the far end inside its quiet hold")
	}

	// Past the hold, the train resumes: an attempt is aimed at b.
	resume := time.Now()
	pump(time.Now().Add(time.Hour + 2*hold))
	if !waitFor(liveness, func() bool { return !silentSince(resume) }) {
		t.Fatalf("the train never resumed after the hold: %+v", a.tun.DirectPeers())
	}
}

// TestOneWay_TheBackstopLeavesEveryRekeyPatternAlone drives a promoted pair's decision through fifteen
// minutes of synthetic passes at the production bound, with the far end's keepalives arriving throughout
// and the session re-handshaking the way WireGuard does: the initiator on its next send after
// RekeyAfterTime (every 120 to 125 s), or, when the far end's keepalives keep resetting its own, on a
// receive after 165 s. Neither may be withdrawn. The control, a session that never re-handshakes, is
// withdrawn once the bound has passed and not before. The clock is the test's, so it runs in seconds.
func TestOneWay_TheBackstopLeavesEveryRekeyPatternAlone(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	a, b, _, _ := idlePair(t, 7117, nil)
	proof := a.tun.sessionProof()
	if proof != device.RejectAfterTime+fastOpts().DirectDeadAfter {
		t.Fatalf("not at the production bound: %v", proof)
	}
	a.tun.mu.Lock()
	stamp, rx, now := a.tun.direct[b.pubHex].lastHS, a.tun.direct[b.pubHex].rx, a.tun.direct[b.pubHex].provenAt
	a.tun.mu.Unlock()
	read, ok := a.tun.readPeers()
	if !ok {
		t.Fatal("could not read the device")
	}
	// One pair, its clock run on through each pattern in turn: the two healthy ones, then the control,
	// which ends the path. lastRekey is the last handshake the device stamped, whichever pattern made it.
	lastRekey := now
	for _, tc := range []struct {
		name  string
		every time.Duration // zero: the session never re-handshakes
	}{
		{"the initiator rekeys on a send", 123 * time.Second},
		{"the initiator rekeys only on a receive", 166 * time.Second},
		{"the control: no rekey at all", 0},
	} {
		began := now
		for at := time.Duration(0); at <= 15*time.Minute; at += 5 * time.Second {
			now = began.Add(at)
			if tc.every > 0 && now.Sub(lastRekey) >= tc.every {
				lastRekey = now
				stamp = stamp.Add(tc.every) // a handshake completed: the device stamps it anew
			}
			rx += 32 // a keepalive from the far end every pass
			a.tun.reconcileDirectPeers(now, map[string]time.Time{b.pubHex: stamp}, map[string]uint64{b.pubHex: rx}, read.allowed)
			withdrawn := a.tun.PathTo(b.addr) != pathDirectLocal
			sinceProof := now.Sub(lastRekey)
			switch {
			case tc.every > 0 && withdrawn:
				t.Fatalf("%s: a healthy session rekeying every %v was withdrawn %v in", tc.name, tc.every, at)
			case tc.every == 0 && withdrawn && sinceProof < proof:
				t.Fatalf("%s: a session was withdrawn %v after its last handshake, before the %v bound", tc.name, sinceProof, proof)
			case tc.every == 0 && !withdrawn && sinceProof >= proof+5*time.Second:
				t.Fatalf("%s: a session with no handshake for %v was kept past the %v bound", tc.name, sinceProof, proof)
			case tc.every == 0 && withdrawn:
				return
			}
		}
		if tc.every == 0 {
			t.Fatal("the control was never withdrawn")
		}
	}
}

// TestOneWay_HealthyPathsOutliveTheBackstop is the control the backstop owes the fleet: a bound wrong by a
// little would withdraw every healthy direct pair every few minutes, and no shortened bound can show it
// right, because any bound under RejectAfterTime withdraws a healthy session too. So two pairs run at the
// PRODUCTION bound for two of its lengths and more, across at least two rekeys: one idle (keepalives only),
// one carrying data the whole time. Neither end of either pair may withdraw once. It takes about seven
// minutes, so it runs only when WHISPER_DIRECT_SOAK=1.
func TestOneWay_HealthyPathsOutliveTheBackstop(t *testing.T) {
	if testing.Short() || os.Getenv("WHISPER_DIRECT_SOAK") != "1" {
		t.Skip("set WHISPER_DIRECT_SOAK=1 to run the seven-minute healthy-path soak at the production bound")
	}
	// Production timing throughout (the five-second keepalive and its twenty-second window), so a monitor
	// starved for a few seconds on a loaded box cannot pass for the backstop.
	production := func(dir string) Options {
		o := onewayOpts(dir)
		o.DirectKeepalive, o.DirectDeadAfter = 0, 0
		return o
	}
	idle, busy := startSharedPairWith(t, production), startSharedPairWith(t, production)
	idle.goDirectWith(t, directRowTo(t, idle.b), directRowTo(t, idle.a))
	busy.goDirectWith(t, directRowTo(t, busy.b), directRowTo(t, busy.a))
	proof := idle.a.tun.sessionProof()
	if proof != device.RejectAfterTime+directDeadAfter {
		t.Fatalf("the soak is not at the production bound: %v", proof)
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	var exchanged int
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := tryExchange(t, busy.a, busy.b, "B|", exchangeWithin); err == nil { // never ends the test
				exchanged++
			}
			time.Sleep(time.Second) // the busy pair's pacing, not a wait for state
		}
	}()

	type end struct {
		name      string
		self, far *natNode
	}
	ends := []end{{"idle a", idle.a, idle.b}, {"idle b", idle.b, idle.a}, {"busy a", busy.a, busy.b}, {"busy b", busy.b, busy.a}}
	proofs := map[string]map[time.Time]bool{}
	began := time.Now()
	until := began.Add(2*proof + 30*time.Second)
	for time.Now().Before(until) {
		for _, e := range ends {
			e.self.tun.mu.Lock()
			d := e.self.tun.direct[e.far.pubHex]
			demotes, proven := d.demotes, d.provenAt
			e.self.tun.mu.Unlock()
			if demotes != 0 || !routedTo(t, e.self.tun, e.far.pubHex, e.far.addr) {
				t.Fatalf("%s withdrew a healthy path %v into the soak (demotes %d)", e.name, time.Since(began).Round(time.Second), demotes)
			}
			if proofs[e.name] == nil {
				proofs[e.name] = map[time.Time]bool{}
			}
			proofs[e.name][proven] = true
		}
		time.Sleep(500 * time.Millisecond) // the soak's sampling period; the soak's length is the property
	}
	close(stop)
	<-done
	for _, e := range ends {
		if n := len(proofs[e.name]); n < 3 {
			t.Fatalf("%s observed %d handshakes, want the promotion and at least two rekeys", e.name, n)
		}
	}
	if exchanged < 10 {
		t.Fatalf("the busy pair completed only %d exchanges, so it was not carrying data", exchanged)
	}
	t.Logf("no withdrawal in %v at a bound of %v; handshakes observed %d/%d/%d/%d; %d exchanges on the busy pair",
		2*proof+30*time.Second, proof, len(proofs["idle a"]), len(proofs["idle b"]), len(proofs["busy a"]), len(proofs["busy b"]), exchanged)
}

// TestOneWay_ALoudReArmIsNotPromotedOnTheOldSessionsHandshake: a re-arm that is not silent (a promoted
// key's row moved to another address) keeps the device's peer and the stamp of its last handshake. The new
// entry starts from that stamp, so it is promoted only by a handshake that completes after the re-arm, not
// on the next pass by the old session's, which proved nothing about the new address.
func TestOneWay_ALoudReArmIsNotPromotedOnTheOldSessionsHandshake(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping the real-device one-way failure test in -short")
	}
	a, b, _, pump := idlePair(t, 7119, nil)
	moved := directRowTo(t, b)
	moved.Address = mustAddr(t, "2001:db8:4::bb")
	if err := a.tun.SetDirectPeers([]Peer{moved}); err != nil {
		t.Fatal(err)
	}
	if present, _, _ := peerSection(t, a.tun, b.pubHex); !present {
		t.Fatal("the re-armed peer is not on the device")
	}
	pump(time.Now())
	if a.tun.PathTo(moved.Address) != "relayed" || routedTo(t, a.tun, b.pubHex, moved.Address) {
		t.Fatalf("a re-armed entry was promoted on the old session's handshake: %+v", a.tun.DirectPeers())
	}
}

// TestKickJoin_NamesTheSideASilenceIsOn: the join blames the host only for a monitor that did not run, and the
// product only for one that ran on a path it had held for the whole window.
func TestKickJoin_NamesTheSideASilenceIsOn(t *testing.T) {
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	from, every := at.Add(-8*time.Second), 4*time.Second
	ago := func(secs ...float64) (out []time.Time) {
		for _, s := range secs {
			out = append(out, at.Add(-time.Duration(s*float64(time.Second))))
		}
		return out
	}
	steady := ago(7.5, 6, 4.5, 3, 1.5, 0)
	for _, tc := range []struct {
		name          string
		passes, kicks []time.Time
		sent          int
		lapsed        bool
		want          string
	}{
		{"a stalled monitor", ago(7.5, 1), nil, 0, false, "the host starved it"},
		{"no pass at all", ago(9), nil, 0, false, "0 pass(es), the longest gap 8s"},
		{"a stall that runs into the withdrawal", ago(7.5, 6, 4.5), nil, 0, false, "the host starved it"},
		{"a kick that never left", steady, ago(3), 0, false, "lost between the monitor and the wire"},
		{"a kick from before the window is not one in it", steady, ago(8, 9), 0, false, "the kick rule missed an idle path"},
		{"no kick on time", steady, nil, 0, false, "the kick rule missed an idle path"},
		{"an end that had withdrawn too", steady, nil, 0, true, "it owed no kick"},
		{"an end that was sending", steady, ago(3), 2, false, "the silence is on the path or at the end that withdrew"},
	} {
		if got := kickJoin(tc.passes, tc.kicks, tc.sent, !tc.lapsed, from, at, every); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want it to say %q", tc.name, got, tc.want)
		}
	}
}

// TestUnreadWindow_ClearsOnlyAWithdrawalNobodyRead pins the stalled-host clause of the shared judge on recorded
// data: it clears a withdrawal only when the sampler read the device fewer than twice in the dead window, no
// monitor pass but the deciding one fell inside it, a pass before it exists, and the monitor's own stamps keep
// the dead-path rule. Each negative below is one of those conditions broken, and each must leave the verdict to
// the judge.
func TestUnreadWindow_ClearsOnlyAWithdrawalNobodyRead(t *testing.T) {
	const dead = 8 * time.Second
	n := &natNode{tun: &Tunnel{directDead: dead}}
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	stalled := withdrawalStamps{at: at, lastSeen: at.Add(-dead - time.Second)}
	before := []rxSample{{at: at.Add(-dead - 500*time.Millisecond), rx: 100}}
	passes := []time.Time{at.Add(-dead - time.Second), at}
	if unread, note := unreadWindow(n, before, passes, stalled); !unread || note == "" {
		t.Fatal("a withdrawal nobody read the device for, on the dead-path rule, was not cleared")
	}
	// The edges that still clear: one reading inside the window is fewer than two, and a pass exactly at the
	// window's start is not inside it.
	one := append(append([]rxSample(nil), before...), rxSample{at: at.Add(-4 * time.Second), rx: 100})
	if unread, _ := unreadWindow(n, one, passes, stalled); !unread {
		t.Error("a single device reading inside the window was counted as the host having read it")
	}
	if unread, _ := unreadWindow(n, before, []time.Time{at.Add(-dead), at}, stalled); !unread {
		t.Error("a monitor pass exactly at the window's start was counted as inside it")
	}
	// A handshake stamped after the withdrawal is the dead-path rule broken from the other side: a lastSeen at the
	// withdrawal itself must not clear either.
	if unread, _ := unreadWindow(n, before, passes, withdrawalStamps{at: at, lastSeen: at}); unread {
		t.Error("evidence stamped at the withdrawal itself cleared it")
	}
	// The residual: a device that had lost a /128 routed to the far end is what a resetting write of ours leaves,
	// so the clause still speaks (nobody read the window) but does not clear it.
	far := netip.MustParseAddr("2001:db8:4::b")
	if note, judged := stalledFallback(n, far, before, passes, stalled); !judged || !note.cleared {
		t.Errorf("the clause did not clear an unread withdrawal with the route intact: judged=%v %+v", judged, note)
	}
	lost := stalled
	lost.lost = true
	if note, judged := stalledFallback(n, far, before, passes, lost); !judged || note.cleared || !strings.Contains(note.text, "cannot be told from silence") {
		t.Errorf("the clause cleared an unread withdrawal on a device that had lost the far end's /128: judged=%v %+v", judged, note)
	}
	if _, judged := stalledFallback(n, far, before, []time.Time{at.Add(-dead - time.Second), at.Add(-3 * time.Second), at}, lost); judged {
		t.Error("the clause spoke on a window the monitor read")
	}
	for _, tc := range []struct {
		name    string
		samples []rxSample
		passes  []time.Time
		stamps  withdrawalStamps
	}{
		{"a monitor pass inside the window", before, []time.Time{at.Add(-dead - time.Second), at.Add(-3 * time.Second), at}, stalled},
		{"two device readings inside the window", append(append([]rxSample(nil), before...),
			rxSample{at: at.Add(-6 * time.Second), rx: 100}, rxSample{at: at.Add(-2 * time.Second), rx: 100}), passes, stalled},
		{"the monitor's stamps break the dead-path rule", before, passes, withdrawalStamps{at: at, lastSeen: at.Add(-5 * time.Second)}},
		{"a handshake stamped after the withdrawal", before, passes, withdrawalStamps{at: at, lastSeen: at.Add(time.Second)}},
		{"no monitor pass before the deciding one", before, []time.Time{at}, stalled},
	} {
		if unread, note := unreadWindow(n, tc.samples, tc.passes, tc.stamps); unread {
			t.Errorf("%s: the clause cleared the withdrawal: %s", tc.name, note)
		}
	}
}
