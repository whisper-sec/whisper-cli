// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// monitor is the tunnel health loop (robustness - a stale WG is frustrating, the
// same philosophy as the server-side reaper). Every healthEvery it reads the device's
// last-handshake; if the tunnel has had NO successful handshake for deadAfter (default
// defaultDeadAfter, 210 s), it forces a reconnect: re-assert the peer endpoint via the UAPI,
// which nudges wireguard-go to send a fresh handshake initiation. Backoff is capped exponential
// so a box that is genuinely down is retried calmly, not hammered. The local SOCKS5 endpoint
// NEVER changes - the tunnel heals underneath live tools. The loop exits on Stop() (t.stop
// closed).
func (t *Tunnel) monitor() {
	tick := time.NewTicker(t.healthEvery)
	defer tick.Stop()
	// The monitor decides the published path record (pathstate.go): it is the only place that has
	// just read the device, so it is the only place entitled to say what the paths ARE. The
	// publisher goroutine writes it (publishSoon), and makes the monitor's route-removing writes
	// after it (unrouteAfterPublish), so no fsync holds up a pass. The monitor still removes
	// the record when the tunnel goes away.
	defer func() {
		if t.monitorExit != nil {
			t.monitorExit()
		}
		t.clearPaths()
	}()

	// Backoff between forced reconnects when the tunnel stays dead. Reset to base on recovery.
	const baseBackoff = 2 * time.Second
	const maxBackoff = 60 * time.Second
	backoff := baseBackoff
	var nextReconnect time.Time // earliest time we may force the next reconnect
	var stall stallTracker      // counts consecutive failed re-handshakes, so the note can step up

	// Consecutive forced reconnects that have not produced a handshake. Re-pointing the peer
	// endpoint cannot fix a dead UDP SOCKET, and on a laptop that is the common case: sleep, or
	// a change of network, leaves the device with sockets that will never carry another packet.
	// Observed on 2026-09-03, a session reached re-handshake attempt 183 over two hours without
	// once recovering, because every attempt was IpcSet(update_only) against the same dead bind.
	// After rebindAfter fruitless attempts we step up to BindUpdate, which closes and re-opens
	// the sockets and clears each peer's cached source address, then let the backoff continue.
	const rebindAfter = rebindAfterAttempts
	sinceRebind := 0
	var sleep suspendWatch // the host's suspends, which the monotonic clock does not count

	for {
		select {
		case <-t.stop:
			return
		case <-tick.C:
			woke := time.Now()
			if slept := sleep.slept(woke.Round(0), woke); slept > 0 {
				t.ageDirectEvidence(slept)
				if !nextReconnect.IsZero() {
					nextReconnect = nextReconnect.Add(-slept) // the backoff ran in wall time too
				}
			}
			now, read, ok := t.observeAndPass(time.Now, t.readPeers)
			last := read.handshakes[t.cfg.ServerPublicKeyHex]
			// Healthy: a handshake within deadAfter. Reset the backoff and move on.
			if ok && !last.IsZero() && now.Sub(last) < t.deadAfter {
				backoff = baseBackoff
				nextReconnect = time.Time{}
				sinceRebind = 0
				stall.recovered()
				t.noteRecovered()
				continue
			}
			// Dead (or never handshaked past the grace window): force a reconnect, throttled by
			// the backoff so a down box isn't hammered. The very first dead observation fires
			// immediately (nextReconnect zero), then we back off.
			if !nextReconnect.IsZero() && now.Before(nextReconnect) {
				continue
			}
			// Step up before trying the same thing a fourth time. A re-pointed endpoint on a
			// dead socket is the same non-answer however many times it is repeated.
			sinceRebind = t.rebindIfStuck(sinceRebind, rebindAfter)
			if err := t.setPeerEndpoint(); err != nil {
				t.note("whisper: WireGuard tunnel re-handshake failed, retrying…")
			} else {
				t.mu.Lock()
				t.reconnects++
				n := t.reconnects
				t.mu.Unlock()
				t.note("whisper: WireGuard tunnel idle - re-handshaking (attempt %d)…", n)
			}
			// Counting attempts is a symptom, and after a few of them repeating the count is
			// just the same non-answer in a louder voice. Say the two things it actually is,
			// once, and what to do about each. See stallTracker.
			if say, ok := stall.attemptFailed(); ok {
				t.note("%s", say)
			}
			// The last rung, after re-pointing and re-opening have both had their turn: ask the
			// holder for a fresh session. See noteFruitless.
			t.noteFruitless(stall.consecutive, now)
			nextReconnect = now.Add(backoff)
			if backoff < maxBackoff {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}
		}
	}
}

// suspendMin is the least gap between the wall clock and the monotonic clock, across one monitor tick, that is read
// as the host having slept. Go's monotonic clock is CLOCK_MONOTONIC on Linux, which stops while the system
// is suspended (golang/go), so every interval wgtun measures across a sleep is short by the whole sleep, while
// the far end, which kept running, measured it in full. A descheduled or stalled process moves both clocks alike and
// reads as no gap. An NTP step of the wall clock forward by more than this reads as a sleep: the cost is a direct
// path re-proved early (traffic falls back to the box meanwhile, nothing is lost), where a sleep left unread costs a
// path routed into a far end that has let go. chrony and ntpd slew offsets this small rather than step them.
const suspendMin = 5 * time.Second

// suspendWatch finds the host's suspends from two clocks read together each tick: the wall clock, which a suspend
// moves on, and the monotonic clock, which it does not. The zero value is ready.
type suspendWatch struct {
	wall, mono time.Time
}

// slept is how long the host slept since the previous call, or 0. wall is the wall reading (no monotonic part) and
// mono the same instant with its monotonic reading: production passes n.Round(0) and n for one time.Now n. The
// first call only takes the readings.
func (w *suspendWatch) slept(wall, mono time.Time) time.Duration {
	if w.mono.IsZero() {
		w.wall, w.mono = wall, mono
		return 0
	}
	gap := wall.Sub(w.wall) - mono.Sub(w.mono)
	w.wall, w.mono = wall, mono
	if gap < suspendMin {
		return 0
	}
	return gap
}

// ageDirectEvidence makes every direct peer's evidence older by the length of the sleep the host has just ended: the last
// sign of the far end (lastSeen), the last handshake seen (provenAt), the last kick (armedAt) and this end's last
// send (txAt). The far end measured the sleep in full, so a path it let go of during the sleep is withdrawn on the
// next pass instead of up to one dead window later, a proof that aged out must be renewed before the path routes
// again, and a kick that came due during the sleep goes out at once. demotedAt is left alone, so a peer withdrawn
// before the sleep still needs a handshake from after it to promote. The punch train's own schedule (its holds and
// timed windows) still runs on the monotonic clock: after a sleep it is late, which errs on the side of silence.
func (t *Tunnel) ageDirectEvidence(slept time.Duration) {
	if slept <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, d := range t.direct {
		d.lastSeen = olderBy(d.lastSeen, slept)
		d.provenAt = olderBy(d.provenAt, slept)
		d.armedAt = olderBy(d.armedAt, slept)
		d.txAt = olderBy(d.txAt, slept)
	}
}

// olderBy is ts moved back by d, and the zero time (never) left as it is.
func olderBy(ts time.Time, d time.Duration) time.Time {
	if ts.IsZero() {
		return ts
	}
	return ts.Add(-d)
}

// observe is one monitor observation: the clock, the device, and the clock again, so the read is known to have
// been taken somewhere between before and after. A stall on either side of the read (the device's lock, or a host
// that stopped running the process) only widens that interval, and each decision of the pass takes the end of it
// that cannot act on the stall:
//
//   - Silence ends a path: the last evidence from the far end, stamped at after (it can have arrived while the
//     read waited), judged at before. Judged at after, a stall would hold a stale read against a later clock, and
//     stamped at before, evidence would read older than it is: either withdraws a path whose packets arrived in
//     time. As it is, a stall can only keep a path a moment longer. The box's own silence is judged at before too.
//   - Silence from this end starts a kick: now minus the last send from here, judged at after, with every send
//     stamped at a before (the earliest it can have left). At before, a stall would put off a kick that was due
//     by the whole stall; at after, it can only make a kick a moment early.
func observe(clock func() time.Time, read func() (deviceRead, bool)) (before, after time.Time, r deviceRead, ok bool) {
	before = clock()
	r, ok = read()
	after = clock()
	return before, after, r, ok
}

// observeAndPass is the device half of one monitor pass: one observation, the box's handshake noted from it,
// and the direct-path pass made from the same read. One loop, one observation: two loops could disagree about
// what the device said. A test that drives the monitor's own pass calls this with its own clock and read.
// It hands back before, the instant the monitor judges the box's silence at, for the same reason a path's silence
// is judged there.
func (t *Tunnel) observeAndPass(clock func() time.Time, read func() (deviceRead, bool)) (time.Time, deviceRead, bool) {
	before, after, r, ok := observe(clock, read)
	if ok {
		t.mu.Lock()
		t.lastH = r.handshakes[t.cfg.ServerPublicKeyHex]
		t.mu.Unlock()
		t.directPassAt(before, after, r)
	}
	return before, r, ok
}

// readHandshakes reads the last-handshake time of EVERY peer from the device's UAPI dump, keyed
// by that peer's public key in hex. It returns (nil,false) when the device cannot be read;
// otherwise (map,true), where a peer that has never handshaked carries the ZERO time - which is
// an answer ("not yet"), not an absence.
//
// It is per-peer rather than whole-dump because direct paths put a second peer on this device. The
// dump is a flat list of key=value lines with each peer's section introduced by its own
// `public_key=`, so a scan that ignored those boundaries would report the LAST peer's handshake
// as the tunnel's - which for a healthy box and a dead direct peer would read as a dead tunnel
// and drive a pointless reconnect of a link that was fine.
//
// The dump names public keys (not secrets) and DOES carry `private_key=`; we key on the former
// and parse only the two handshake-time fields, so no private material is retained or logged.
func (t *Tunnel) readHandshakes() (map[string]time.Time, bool) {
	dump, err := t.dev.IpcGet()
	if err != nil {
		return nil, false
	}
	return parseHandshakeDump(dump), true
}

// deviceRead is one read of the device for the monitor: each peer's last handshake, its rx_bytes,
// and the allowed-ips the device actually holds for it, all from the SAME dump.
type deviceRead struct {
	handshakes map[string]time.Time
	received   map[string]uint64
	sent       map[string]uint64
	allowed    map[string][]netip.Prefix
}

// directPass is the direct-path half of one monitor pass, from one read of the device taken at now: the promote
// and demote decision, then keeping this end heard on every routed path. A test that drives passes itself calls
// this, so its passes are the monitor's.
func (t *Tunnel) directPass(now time.Time, read deviceRead) {
	t.directPassAt(now, now, read)
}

// directPassAt is directPass for a read known only to lie between before and after (see observe). Each silence
// is measured from the side of the read that cannot make it longer than it was: the far end's evidence is
// stamped at after and judged at before, this end's sends are stamped at before and judged at after. What this
// end does on the pass (promote, hold, punch, kick) follows it, and is stamped and scheduled at after.
func (t *Tunnel) directPassAt(before, after time.Time, read deviceRead) {
	t.reconcileDirectPeersAt(before, after, read.handshakes, read.received, read.allowed)
	// Leases expire after the reconcile, so a handshake this very read observed renews the lease before it is judged.
	t.expireLeases(after)
	t.keepHeard(before, after, read.sent)
}

// readPeers is readHandshakes plus each peer's rx_bytes and allowed-ips, from the SAME dump, for the
// monitor: the direct-path decision needs all three and must not read the device twice. The
// published path rests on the allowed-ips. wireguard-go picks a peer for every packet by longest-prefix
// match over them, so they, not our bookkeeping, are where a packet goes.
func (t *Tunnel) readPeers() (deviceRead, bool) {
	dump, err := t.dev.IpcGet()
	if err != nil {
		return deviceRead{}, false
	}
	return deviceRead{
		handshakes: parseHandshakeDump(dump),
		received:   parseReceivedDump(dump),
		sent:       parseCounterDump(dump, "tx_bytes"),
		allowed:    parseAllowedDump(dump),
	}, true
}

// parseAllowedDump reads each peer's allowed_ip lines, keyed by its hex public key. A peer with none
// is present with an empty list, so "holds nothing" and "not on the device" stay different answers.
// Like the other parses it keys on public_key= boundaries and reads one field, so nothing secret is
// retained; a line that is not a prefix is skipped rather than guessed at.
func parseAllowedDump(dump string) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	var cur string
	for _, line := range strings.Split(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			cur = strings.TrimSpace(v)
			if _, seen := out[cur]; !seen {
				out[cur] = nil
			}
		case "allowed_ip":
			if cur == "" {
				continue
			}
			if p, err := netip.ParsePrefix(strings.TrimSpace(v)); err == nil {
				out[cur] = append(out[cur], p)
			}
		}
	}
	return out
}

// holdsHost reports whether a peer's allowed-ips include addr as a host route, which is the one
// entry a direct peer is ever given (promoteDirectPeer).
func holdsHost(allowed []netip.Prefix, addr netip.Addr) bool {
	for _, p := range allowed {
		if p.Bits() == addr.BitLen() && p.Addr() == addr {
			return true
		}
	}
	return false
}

// parseReceivedDump reads each peer's rx_bytes, keyed by its hex public key: the bytes of every
// AUTHENTICATED packet the device has taken from that peer (handshake messages and transport
// packets, keepalives included). Like parseHandshakeDump it keys on public_key= boundaries and
// reads one numeric field, so nothing secret is retained.
func parseReceivedDump(dump string) map[string]uint64 { return parseCounterDump(dump, "rx_bytes") }

// parseCounterDump reads one per-peer byte counter (rx_bytes or tx_bytes), keyed by the peer's hex public
// key, on the same public_key= boundaries as the other parses.
func parseCounterDump(dump, field string) map[string]uint64 {
	out := map[string]uint64{}
	var cur string
	for _, line := range strings.Split(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			cur = strings.TrimSpace(v)
			out[cur] = 0
		case field:
			if cur != "" {
				n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
				out[cur] = n
			}
		}
	}
	return out
}

// parseHandshakeDump is the parse itself, separated from the device read so it can be tested
// against a recorded dump rather than only against a live tunnel: a test that needs a real
// device to run is a test nobody runs.
func parseHandshakeDump(dump string) map[string]time.Time {
	out := map[string]time.Time{}
	var cur string
	var secs, nsec int64
	flush := func() {
		if cur == "" {
			return
		}
		if secs == 0 && nsec == 0 {
			out[cur] = time.Time{}
		} else {
			out[cur] = time.Unix(secs, nsec)
		}
	}
	for _, line := range strings.Split(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush() // close the section we were in before starting the next one
			cur, secs, nsec = strings.TrimSpace(v), 0, 0
		case "last_handshake_time_sec":
			secs, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	flush()
	return out
}

// readHandshake is the box peer's handshake alone - the one the tunnel's own health rides on. A
// direct peer going quiet must never look like the tunnel going quiet.
func (t *Tunnel) readHandshake() (time.Time, bool) {
	all, ok := t.readHandshakes()
	if !ok {
		return time.Time{}, false
	}
	return all[t.cfg.ServerPublicKeyHex], true
}

// waitFirstHandshake blocks until the box peer has completed a handshake or ctx ends, and reports
// which. Bring-up uses it to ask a silent resolver again once the tunnel can carry the question.
// It polls the same UAPI read the monitor uses, so the two cannot disagree about what a
// handshake is.
func (t *Tunnel) waitFirstHandshake(ctx context.Context) bool {
	return waitForHandshake(ctx, t.readHandshake, 50*time.Millisecond)
}

// waitForHandshake polls read every interval until it reports a non-zero handshake or ctx ends.
func waitForHandshake(ctx context.Context, read func() (time.Time, bool), every time.Duration) bool {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if last, ok := read(); ok && !last.IsZero() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

// settleSilentNames is the background half of bring-up when the first probe heard nothing: wait
// for the first handshake, ask again, publish the answer, and say the final verdict once. It is
// bounded by firstHandshakeWait plus one probe, and gives up at once when the tunnel stops.
func (t *Tunnel) settleSilentNames(first *nameService) {
	ctx, cancel := context.WithTimeout(context.Background(),
		firstHandshakeWait+secondRetryAfter+2*nameServiceProbeTimeout)
	defer cancel()
	go func() {
		select {
		case <-t.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	final := retrySilentNameService(ctx, first, t.tnet, t.cfg.DNS, t.cfg.NAT64Prefix, t.waitFirstHandshake, t.cfg.SecondDNS)
	t.nameState.settle(final)
	if final.verdict != "" {
		// Marked as a late status line: by now the child may be writing to the same terminal.
		t.note("whisper (name check settled): %s", final.verdict)
	}
}

// note emits a safe one-line operational message via the configured logger (nil ⇒ silent).
// It is used ONLY for reconnect chatter and never carries a key, endpoint, or target.
func (t *Tunnel) note(format string, args ...any) {
	if t.logf != nil {
		t.logf(format, args...)
	}
}

// stallNoteAfter is how many consecutive failed re-handshakes go by before the monitor stops
// counting and starts explaining. Three is the first count at which "it will probably come
// back" has stopped being a fair reading: with the capped backoff below that is roughly the
// first ten seconds, so the sentence arrives while the person is still watching, and not so
// early that a single lost handshake triggers it.
const stallNoteAfter = 3

// stallTracker turns a run of failed re-handshakes into ONE sentence, and it is separate from
// the monitor loop so the rebind can be tested without a live WireGuard device.
//
// What a person saw when the tunnel could not come up was "WireGuard tunnel idle -
// re-handshaking (attempt 1…2…3…)" and then, from the verify step, a line about their session
// token. Both were symptoms. The two things it really is:
// UDP to the endpoint is not getting through, or another `whisper connect` for the SAME
// address has taken the tunnel over - the box binds one WireGuard key to one /128, so the
// newest connect wins and the older session is left with a local proxy that still accepts
// connections and a tunnel that will never carry another packet. Neither is guessable from a
// counter, and both are actionable once named.
//
// It speaks once per stall (said), and re-arms only after the tunnel genuinely recovers, so a
// long outage is one sentence rather than a scroll.
type stallTracker struct {
	consecutive int
	said        bool
}

// attemptFailed records one more failed re-handshake and returns the note the first time the
// run crosses stallNoteAfter. Every later attempt in the same run returns ok=false: the
// sentence has already been said and repeating it adds nothing.
func (s *stallTracker) attemptFailed() (string, bool) {
	s.consecutive++
	if s.said || s.consecutive < stallNoteAfter {
		return "", false
	}
	s.said = true
	return "whisper: the WireGuard tunnel still has no handshake after " +
		strconv.Itoa(s.consecutive) + " attempts, so this session is not carrying traffic. " +
		"Either UDP to the Whisper endpoint is blocked on this network, or another `whisper connect` " +
		"for the same address has taken the tunnel over - one address holds one tunnel, and the newest " +
		"connect wins. Run `whisper connect` again to take it back, or stop the other session.", true
}

// recovered resets the run. A tunnel that handshakes again has earned the right to be counted
// from zero, and to be explained again if it stalls a second time.
func (s *stallTracker) recovered() {
	s.consecutive, s.said = 0, false
}

// rebindIfStuck counts one more fruitless forced reconnect and, once repeating the same
// re-point has clearly stopped helping, re-opens the device's UDP sockets. It returns the new
// counter, reset to zero on the tick that rebound so the next rebind is another full run
// away rather than every tick.
//
// Separate from the monitor loop for the same reason stallTracker is: the rebind can then be
// driven by a test without a live WireGuard device, which is the only way anyone can show it
// actually fires. The defect it exists for went two hours and 183 attempts without firing at all.
func (t *Tunnel) rebindIfStuck(sinceRebind, threshold int) int {
	sinceRebind++
	if sinceRebind <= threshold {
		return sinceRebind
	}
	t.mu.Lock()
	t.rebinds++
	t.stallRebinds++
	t.mu.Unlock()
	if err := t.rebind(); err != nil {
		t.note("whisper: could not re-open the tunnel's UDP socket, still retrying…")
	} else {
		t.note("whisper: re-opening the tunnel's UDP socket (the network moved, or this host slept)…")
	}
	return 0
}

// defaultDeadAfter is how long the box peer may go without a handshake before the monitor calls
// the tunnel dead: 210 s, WireGuard's REJECT_AFTER_TIME (180 s) plus one 25 s keepalive plus
// REKEY_TIMEOUT (5 s). The handshake time moves on a re-key, never on a keepalive, and only the
// initiator of a session re-keys it on time. A session this node initiated re-keys on its first
// keepalive after 120 s. One the box initiated (it had a packet for this node, or its own retry
// timer fired) re-keys only on a packet the box receives between 165 s and 180 s, and with no
// traffic the 25 s keepalives can step over that window: the session then expires, and this node
// initiates again on its next keepalive. So a live, idle tunnel can read a handshake of up to
// about 190 s here. 180 s used to call that dead, nudge it and say so. The box judges its side of
// the tunnel against the same 210 s.
const defaultDeadAfter = 210 * time.Second

// rebindAfterAttempts is how many fruitless forced re-handshakes go by before the monitor
// re-opens the device's UDP sockets.
const rebindAfterAttempts = 3

// renewAfterSilence is how long the tunnel has to have gone without a handshake before it asks
// its holder for a fresh session. The box reaps a peer once its last handshake is 210 s old and
// nothing has arrived from it for a minute, sweeping every 60 s. Packets from a live tunnel stop
// reaching the box at most about 190 s after its last handshake (a session the box initiated, see
// defaultDeadAfter), so the box has dropped a silent peer by 310 s; 330 s leaves a margin for the
// two clocks. A tunnel whose initiations still reach the box while its answers are lost is held
// until no handshake has completed for 300 s, plus a sweep; asking a little before that re-binds
// the same key, which the box treats as the peer it already holds, and the next ask, after the
// holder's backoff, lands once it has gone. Keying on the age of the last handshake rather than
// on a count of our own attempts is what makes a host that wakes from a long sleep ask at once:
// its count restarts at one, but its last handshake is as old as the sleep.
//
// Why a holder has to act at all: when the box has dropped this tunnel's peer (a re-key, a
// restart, a reaper), every handshake initiation reaches a box that does not know the key and
// answers nothing. Re-pointing and re-opening are the right answers to a broken path and no
// answer to a missing peer, so they were repeated for hours while the session still looked up.
// Only a fresh connect puts the peer back, and the tunnel holds no client to run one.
const renewAfterSilence = 330 * time.Second

// renewMinAttempts is the floor on fruitless re-handshakes in a stall before the request, so one
// unlucky observation never costs a control-plane call.
const renewMinAttempts = 2

// noteFruitless records one more fruitless re-handshake and raises the fresh-session request
// once the box must have reaped the peer, at least renewMinAttempts have failed, and a socket
// re-open was tried in an EARLIER attempt (one made in this same attempt has not had its chance).
// The request is a latch: only a handshake lowers it.
func (t *Tunnel) noteFruitless(consecutive int, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rebound := t.reboundBefore
	t.reboundBefore = t.stallRebinds > 0
	if consecutive >= renewMinAttempts && rebound && t.handshakeAgeLocked(now) >= renewAfterSilence {
		t.needFresh = true
	}
}

// noteRecovered lowers the request and forgets the stall: a tunnel that handshakes again needs
// nothing from its holder, and its next stall has to earn the request again.
func (t *Tunnel) noteRecovered() {
	t.mu.Lock()
	t.needFresh, t.stallRebinds, t.reboundBefore = false, 0, false
	t.mu.Unlock()
}

// NeedsFreshSession reports whether the tunnel has stalled for long enough that only a fresh
// connect can be expected to bring it back. The holder of the session reads it and acts; the
// tunnel keeps re-handshaking meanwhile, so a box that comes back on its own still wins.
func (t *Tunnel) NeedsFreshSession() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.needFresh
}

// HandshakeAge is how long ago the tunnel last handshaked with the box, or how long it has been
// up when it never has. Zero for a nil tunnel.
func (t *Tunnel) HandshakeAge() time.Duration {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.handshakeAgeLocked(time.Now())
}

func (t *Tunnel) handshakeAgeLocked(now time.Time) time.Duration {
	from := t.lastH
	if from.IsZero() {
		from = t.started
	}
	return now.Sub(from)
}

// Rebinds is how many times the monitor has re-opened the tunnel's UDP socket. It only grows; a
// change is what a moved network looks like from above.
func (t *Tunnel) Rebinds() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.rebinds
}

// rebind re-opens the device's UDP sockets, through the seam so a test can observe it. A tunnel
// built without one (a unit test's zero value) reports success and changes nothing, which keeps
// the rebind from being the reason an unrelated test panics.
func (t *Tunnel) rebind() error {
	if t.rebindUDP == nil {
		return nil
	}
	return t.rebindUDP()
}
