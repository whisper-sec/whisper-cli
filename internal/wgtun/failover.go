// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import "time"

// failover.go moves a silent Tier-1 tunnel to a surviving node within 15 s, with no
// op:connect. Every node holds the agent's peer, so all the tunnel has to do is notice its
// box went quiet and hand-shake with the next one. The 210 s dead-tunnel path and the renewal
// after it are the last resort, for the case this cannot fix (no node answers, or the peer is
// gone everywhere); that path keeps trying every node in turn, through Rotate.
//
// Why the handshake age alone cannot be the trigger: an idle, healthy tunnel can read a
// handshake up to about 190 s old (defaultDeadAfter), so a 15 s bound has to start from
// something else. It starts from the agent's own traffic. A box that is carrying answers what
// the agent sends: TCP acknowledges, DNS replies. So data sent with nothing received for
// SilentAfter is a suspicion. The suspicion is settled by the handshake: the peer is installed
// afresh, which drops its session, and a keepalive is queued, which with no session is a
// handshake initiation. A live box completes it in one round trip and the new peer's handshake
// time stops being zero. A box that does not complete it within ProbeWait (WireGuard's own
// REKEY_TIMEOUT) is silent, and the tunnel is pointed at the next node, which has to complete
// its handshake within the same window or be passed over in turn.
//
// Worst case with the defaults and a 1 s tick: the first unanswered byte is seen within 1 s,
// the probe goes out SilentAfter (4 s) later, the move ProbeWait (5 s) plus a tick after that,
// and the survivor hand-shakes in one round trip: about 11 s plus an RTT.
//
// An idle tunnel sends only keepalives, which a box never answers, so it is never suspected:
// nobody is waiting on it, and its first real packet starts the clock. A one-way flow (an
// upload with no replies) is suspected at most once per ProbeEvery, at the cost of one
// handshake, and stays where it is.

const (
	// FailoverEvery is the tick a tunnel with more than one node runs its failover step on.
	FailoverEvery = time.Second
	// defaultSilentAfter is how long sent data may go unanswered before the box is probed.
	defaultSilentAfter = 4 * time.Second
	// defaultProbeWait is how long a fresh handshake is given: WireGuard's REKEY_TIMEOUT.
	defaultProbeWait = 5 * time.Second
	// defaultProbeEvery spaces probes of a node that answered its last one, so a one-way flow
	// costs one handshake per window rather than one per tick.
	defaultProbeEvery = 20 * time.Second
)

// FailoverSample is one read of the active node's peer from the device.
type FailoverSample struct {
	Handshake time.Time // the peer's last handshake; zero is "none since it was installed"
	Rx, Tx    uint64    // the peer's byte counters
}

// FailoverDevice is what the failover drives: the tunnel's own device in production, a fake in
// the tests. Neither method may block for long; both run on the tunnel's health goroutine.
type FailoverDevice interface {
	// Sample reads the peer for n. ok is false when the device cannot be read.
	Sample(n Node) (s FailoverSample, ok bool)
	// Handshake installs n as the box peer afresh (dropping any session, so its handshake time
	// reads zero until a new one completes) and asks for a handshake now.
	Handshake(n Node) error
}

// FailoverOptions tunes the windows. The zero value is the production defaults.
type FailoverOptions struct {
	SilentAfter time.Duration
	ProbeWait   time.Duration
	ProbeEvery  time.Duration
	// Logf receives one line per probe outcome and per move (never a key).
	Logf func(string, ...any)
}

// Failover is the per-tunnel failover state. It is not safe for concurrent use: one goroutine,
// the tunnel's health loop, owns it.
type Failover struct {
	nodes  []Node
	active int
	opt    FailoverOptions

	primed     bool
	lastHS     time.Time
	lastRx     uint64
	lastTx     uint64
	unanswered time.Time // when sent data first went unanswered; zero when nothing is waiting
	probing    bool      // a fresh handshake is outstanding on the active node
	probeAt    time.Time // when it was asked for
	lastProbe  time.Time // when the active node last answered a probe
	moves      int
}

// NewFailover starts the failover on nodes[0]. With fewer than two nodes it never does
// anything, which is the single-endpoint tunnel exactly as before.
func NewFailover(nodes []Node, opt FailoverOptions) *Failover {
	if opt.SilentAfter <= 0 {
		opt.SilentAfter = defaultSilentAfter
	}
	if opt.ProbeWait <= 0 {
		opt.ProbeWait = defaultProbeWait
	}
	if opt.ProbeEvery <= 0 {
		opt.ProbeEvery = defaultProbeEvery
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	return &Failover{nodes: append([]Node(nil), nodes...), opt: opt}
}

// Enabled reports whether there is anywhere to fail over to.
func (f *Failover) Enabled() bool { return f != nil && len(f.nodes) > 1 }

// Active is the node the tunnel is on now.
func (f *Failover) Active() Node {
	if f == nil || len(f.nodes) == 0 {
		return Node{}
	}
	return f.nodes[f.active]
}

// Moves is how many times the tunnel has moved to another node.
func (f *Failover) Moves() int {
	if f == nil {
		return 0
	}
	return f.moves
}

// Follow points the failover at n without touching the device, after something else (a
// check-in, a renewal) installed it. A node outside the list is added at the end.
func (f *Failover) Follow(n Node) {
	if f == nil || !n.valid() {
		return
	}
	for i, m := range f.nodes {
		if m == n {
			f.active = i
			f.reset()
			return
		}
	}
	f.nodes = append(f.nodes, n)
	f.active = len(f.nodes) - 1
	f.reset()
}

func (f *Failover) reset() {
	f.primed, f.probing, f.unanswered, f.lastProbe = false, false, time.Time{}, time.Time{}
}

// Step is one failover pass at now. It returns the node moved to and true when it moved the
// tunnel; the caller then points the rest of its state (its config, its dead-tunnel watch) at it.
func (f *Failover) Step(now time.Time, dev FailoverDevice) (Node, bool) {
	if !f.Enabled() {
		return Node{}, false
	}
	cur := f.nodes[f.active]
	s, ok := dev.Sample(cur)
	if !ok {
		return Node{}, false
	}
	if !f.primed {
		f.primed, f.lastHS, f.lastRx, f.lastTx = true, s.Handshake, s.Rx, s.Tx
		return Node{}, false
	}
	// A peer installed afresh starts its counters at zero; take the new baseline.
	if s.Rx < f.lastRx || s.Tx < f.lastTx {
		f.lastRx, f.lastTx = s.Rx, s.Tx
	}
	// Anything from the box, a handshake or a byte, is the box carrying.
	if (!s.Handshake.IsZero() && !s.Handshake.Equal(f.lastHS)) || s.Rx != f.lastRx {
		if f.probing {
			f.lastProbe = now
		}
		f.lastHS, f.lastRx, f.lastTx = s.Handshake, s.Rx, s.Tx
		f.probing, f.unanswered = false, time.Time{}
		return Node{}, false
	}
	sent := s.Tx - f.lastTx
	f.lastTx = s.Tx
	if f.probing {
		if now.Sub(f.probeAt) < f.opt.ProbeWait {
			return Node{}, false
		}
		return f.move(now, dev)
	}
	if dataBytes(sent) > 0 && f.unanswered.IsZero() {
		f.unanswered = now
	}
	if f.unanswered.IsZero() || now.Sub(f.unanswered) < f.opt.SilentAfter {
		return Node{}, false
	}
	if !f.lastProbe.IsZero() && now.Sub(f.lastProbe) < f.opt.ProbeEvery {
		return Node{}, false
	}
	f.probe(now, dev, cur)
	return Node{}, false
}

// Rotate moves the tunnel to the next node now, with no suspicion to settle first, and asks it
// for a handshake. It is for a tunnel already called dead, whose filter lets nothing out: Step
// waits for the agent's traffic to go unanswered, and there is none. Repeated calls walk every
// node in turn, so a node that is up is always tried. The next Step starts from a new baseline.
func (f *Failover) Rotate(dev FailoverDevice) (Node, bool) {
	if !f.Enabled() {
		return Node{}, false
	}
	f.active = (f.active + 1) % len(f.nodes)
	f.moves++
	f.reset()
	next := f.nodes[f.active]
	if err := dev.Handshake(next); err != nil {
		f.opt.Logf("whisper: could not ask the next Whisper box for a handshake; trying another shortly")
	}
	return next, true
}

// probe asks the active node for a fresh handshake.
func (f *Failover) probe(now time.Time, dev FailoverDevice, n Node) {
	f.probing, f.probeAt, f.unanswered = true, now, time.Time{}
	f.lastHS = time.Time{} // the fresh peer reads zero until it answers
	if err := dev.Handshake(n); err != nil {
		f.opt.Logf("whisper: could not ask the Whisper box for a fresh handshake; retrying")
	}
}

// move points the tunnel at the next node and asks it for a handshake at once.
func (f *Failover) move(now time.Time, dev FailoverDevice) (Node, bool) {
	f.active = (f.active + 1) % len(f.nodes)
	f.moves++
	next := f.nodes[f.active]
	f.lastProbe = time.Time{}
	f.probe(now, dev, next)
	f.opt.Logf("whisper: the Whisper box stopped answering; the tunnel moved to another node (move %d)", f.moves)
	return next, true
}

// dataBytes is how many of sent bytes were the agent's own traffic rather than WireGuard's
// housekeeping. tx_bytes counts every message the device sent. Transport messages, keepalives
// included, are 32 bytes of header and tag plus a payload padded to 16, so always a multiple of
// 16; a handshake initiation is 148 bytes and a response 92, which leave remainders of 4 and 12.
// The smallest set of handshake messages that explains the remainder is taken off, then one
// keepalive (32): any transport bytes left are data. A tick is far shorter than the 25 s
// keepalive, so it holds at most one. Getting this wrong either way is cheap: a missed packet
// waits for the next one, a spurious one costs a single handshake.
func dataBytes(sent uint64) uint64 {
	var hs uint64
	switch sent % 16 {
	case 0:
	case 4:
		hs = 148 // one initiation
	case 8:
		hs = 184 // two responses (cheaper than two initiations, 296)
	case 12:
		hs = 92 // one response
	default:
		return sent // no WireGuard message leaves this remainder: count it as data
	}
	if sent < hs {
		return 0
	}
	t := sent - hs
	if t <= 32 {
		return 0
	}
	return t - 32
}
