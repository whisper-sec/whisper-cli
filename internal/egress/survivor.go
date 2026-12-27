// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package egress

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// survivor.go makes the local egress proxy active/active over every Whisper egress node.
// The connect answer names the egress as a host, or as a list in the list form of the answer; each
// host resolves to one address per node. Before this, one dial went to whatever the resolver
// handed back first, under one 30 s budget, so a stopped node cost a stream its whole budget
// and then failed it. Now every address of every host is a candidate:
//
//   - the node that carried the last stream is tried first (sticky, so a healthy session
//     does not spray its streams across nodes for no reason);
//   - a node that failed is put at the back for a cooldown, so the next streams go straight
//     to a survivor instead of re-learning that it is down;
//   - a failure that says the NODE is gone (no TCP connect, no TLS, a hang-up before the
//     CONNECT answer, a 503) moves the same stream on to the next candidate. A failure that
//     is the egress's verdict (a 407 for the token, a refusal, a target that did not answer)
//     is returned at once: another node would say the same, only later.
//
// When no node carries the stream because none is ready yet, door.go waits and asks again.
//
// A stream that breaks after bytes have flowed cannot be re-dialled without corrupting it, so
// it is counted instead (Proxy.MidStreamBreaks) and the client sees the close it would have
// seen anyway. Its next stream goes to a survivor.

const (
	// connectAttempt bounds the TCP connect to one candidate. A stopped node that drops SYNs
	// would otherwise hold the stream for the whole dial budget; four seconds covers a lost SYN
	// and its first retransmit on any path a person would use.
	connectAttempt = 4 * time.Second
	// nodeCooldown is how long a failed candidate waits at the back of the list.
	nodeCooldown = 30 * time.Second
	// connectionAttemptDelay is how long one TCP connect runs alone before the next candidate is
	// started beside it (RFC 8305 section 5; 300 ms is what net.Dialer's own fallback used). A
	// blackholed IPv6 path therefore costs a stream 300 ms, not a whole connect budget.
	connectionAttemptDelay = 300 * time.Millisecond
)

// candidate is one address to dial and the TLS name to present to it.
type candidate struct {
	addr       string // ip:port, or host:port when the name could not be resolved here
	serverName string
}

// retryableError marks a dial failure that is the node's, not the egress's verdict.
type retryableError struct {
	err   error
	after time.Duration // when the node said to come back, from now; 0 when it did not say
}

func (r retryableError) Error() string { return r.err.Error() }
func (r retryableError) Unwrap() error { return r.err }

func retryable(err error) error { return retryableError{err: err} }

// certificateError marks a node whose certificate did not verify. Another node can still be
// tried, because the bearer is sent only after a verified handshake; the reason is reported
// only when no node carried the stream, since one node with a bad renewal says nothing
// about the rest.
type certificateError struct{ err error }

func (c certificateError) Error() string { return c.err.Error() }
func (c certificateError) Unwrap() error { return c.err }

func isCertificateFailure(err error) bool {
	var c certificateError
	return errors.As(err, &c)
}

func isRetryable(err error) bool {
	var r retryableError
	return errors.As(err, &r)
}

// nodeHealth is the per-proxy memory of which candidates failed recently and which one last
// carried a stream. It is shared by every stream of the proxy.
type nodeHealth struct {
	mu       sync.Mutex
	failedAt map[string]time.Time
	lastGood string
	redials  atomic.Uint64 // streams that succeeded on a candidate after an earlier one failed
	now      func() time.Time
}

func (h *nodeHealth) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

// order is cands with the last good one first and the ones still cooling down last, each
// group in the order given.
func (h *nodeHealth) order(cands []candidate) []candidate {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	var first, fresh, cooling []candidate
	for _, c := range cands {
		switch at, failed := h.failedAt[c.addr]; {
		case failed && now.Sub(at) < nodeCooldown:
			cooling = append(cooling, c)
		case c.addr == h.lastGood:
			first = append(first, c)
		default:
			fresh = append(fresh, c)
		}
	}
	return append(append(first, fresh...), cooling...)
}

func (h *nodeHealth) failed(addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failedAt == nil {
		h.failedAt = map[string]time.Time{}
	}
	h.failedAt[addr] = h.clock()
	if h.lastGood == addr {
		h.lastGood = ""
	}
}

func (h *nodeHealth) good(addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.failedAt, addr)
	h.lastGood = addr
}

// candidates is every address of every egress host, each once, the hosts in the order the
// connect answer gave them. Within one host the address families alternate, starting with the
// family the resolver put first (RFC 8305 section 4), so the race in Dial reaches the other
// family after one attempt delay however many addresses the first family has. A host that does
// not resolve here is kept as a name, so the dial fails or succeeds on its own terms exactly as
// it did before.
func (u *upstream) candidates(ctx context.Context) []candidate {
	lookup := u.lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	var out []candidate
	seen := map[string]bool{}
	for _, hp := range u.hosts() {
		host, port, err := net.SplitHostPort(hp)
		if err != nil {
			continue
		}
		name := u.serverNameFor(host)
		// A resolver that never answers must not hold the stream past one connect budget.
		lctx, cancel := context.WithTimeout(ctx, connectAttempt)
		addrs, err := lookup(lctx, host)
		cancel()
		if err != nil || len(addrs) == 0 {
			addrs = []string{host}
		}
		for _, a := range interleaveFamilies(addrs) {
			c := candidate{addr: net.JoinHostPort(a, port), serverName: name}
			if !seen[c.addr] {
				seen[c.addr] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// interleaveFamilies alternates IPv6 and IPv4 addresses, starting with the family of the first,
// each family keeping the resolver's order. A name or anything else that is not an address
// counts as the first address's family.
func interleaveFamilies(addrs []string) []string {
	if len(addrs) < 2 {
		return addrs
	}
	isV6 := func(a string) bool { return strings.Contains(a, ":") }
	first := isV6(addrs[0])
	var same, other []string
	for _, a := range addrs {
		if isV6(a) == first {
			same = append(same, a)
		} else {
			other = append(other, a)
		}
	}
	out := make([]string, 0, len(addrs))
	for i := 0; i < len(same) || i < len(other); i++ {
		if i < len(same) {
			out = append(out, same[i])
		}
		if i < len(other) {
			out = append(out, other[i])
		}
	}
	return out
}

// raceResult is what one Happy Eyeballs race over the candidates left.
type raceResult struct {
	conn   net.Conn    // the TCP connection that won; nil when none connected
	won    candidate   // the candidate it belongs to
	rest   []candidate // the candidates still to try if the winner fails later, in order
	failed []candidate // the candidates whose TCP connect failed in this race
	closed bool        // at least one of them failed at the node, in a way that waiting may cure
	err    error       // the last connect failure, or the stream's own end
}

// race connects to cands in order, Happy Eyeballs style (RFC 8305 section 5): the first attempt
// runs alone for one attempt delay, then the next starts beside it, and so on; an attempt that
// fails starts the next one at once. The first connection wins and every other attempt is
// cancelled; one that connects anyway is closed. Attempts that were cancelled say nothing about
// their node, so they go back into rest, not into failed. Each attempt keeps its own connect
// budget, so a wedged node still costs no more than that.
func (u *upstream) race(ctx context.Context, cands []candidate) raceResult {
	delay := u.attemptDelay
	if delay <= 0 {
		delay = connectionAttemptDelay
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type attempt struct {
		i    int
		conn net.Conn
		err  error
	}
	results := make(chan attempt, len(cands))
	started, running := 0, 0
	done := make([]bool, len(cands))
	start := func() {
		i := started
		started++
		running++
		go func() {
			conn, err := u.tcpConnect(rctx, cands[i])
			results <- attempt{i, conn, err}
		}()
	}
	var res raceResult
	timer := time.NewTimer(delay)
	defer timer.Stop()
	start()
	for running > 0 {
		select {
		case a := <-results:
			running--
			done[a.i] = true
			if a.err == nil {
				cancel()
				// Losers still in flight are closed when they land; the buffered channel lets
				// every attempt finish without a reader.
				if running > 0 {
					go func(n int) {
						for ; n > 0; n-- {
							if l := <-results; l.conn != nil {
								_ = l.conn.Close()
							}
						}
					}(running)
				}
				res.conn, res.won = a.conn, cands[a.i]
				for i, c := range cands {
					if !done[i] {
						res.rest = append(res.rest, c)
					}
				}
				return res
			}
			if ctx.Err() != nil {
				// The stream was stopped: that is no verdict on the node.
				res.err = a.err
				continue
			}
			res.failed = append(res.failed, cands[a.i])
			res.closed = res.closed || !isLasting(a.err)
			res.err = a.err
			if started < len(cands) {
				start()
				timer.Reset(delay)
			}
		case <-timer.C:
			if started < len(cands) && ctx.Err() == nil {
				start()
				timer.Reset(delay)
			}
		}
	}
	if ctx.Err() != nil && res.err == nil {
		res.err = ctx.Err()
	}
	return res
}

func (u *upstream) hosts() []string {
	return append([]string{u.host}, u.alternates...)
}

// serverNameFor is the TLS name for host: the one a caller's TLS config pins, else the host.
func (u *upstream) serverNameFor(host string) string {
	if u.pinnedName != "" {
		return u.pinnedName
	}
	return host
}

func (u *upstream) tlsFor(c candidate) *tls.Config {
	if u.tlsConf.ServerName == c.serverName {
		return u.tlsConf
	}
	conf := u.tlsConf.Clone()
	conf.ServerName = c.serverName
	return conf
}

// Redials is how many streams were carried by another node after their first one failed.
func (u *upstream) Redials() uint64 { return u.health.redials.Load() }

// ParseUpstreams reads a list of egress endpoints from a connect answer liberally: a list of
// strings, of objects naming "endpoint", "host", "url" or "proxy", the same as JSON text, or a
// comma- or space-separated string. Schemes and user-info are stripped (the bearer is never
// taken from here) and a missing port is 443. Anything unusable is skipped.
func ParseUpstreams(raw any) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = stripScheme(strings.TrimSpace(s))
		if s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "443")
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			t := strings.TrimSpace(x)
			if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && strings.ContainsAny(t, "\"{") {
				var list []any
				if json.Unmarshal([]byte(t), &list) == nil {
					walk(list)
				}
				return
			}
			for _, f := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
				add(f)
			}
		case []string:
			for _, s := range x {
				add(s)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, k := range []string{"endpoint", "host", "url", "proxy"} {
				if s, ok := x[k].(string); ok && strings.TrimSpace(s) != "" {
					add(s)
					return
				}
			}
		}
	}
	walk(raw)
	return out
}

// breakConn records an upstream leg's read and write errors, so the splice can tell a stream
// the node broke from one that ended.
type breakConn struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (b *breakConn) Read(p []byte) (int, error) {
	n, err := b.Conn.Read(p)
	b.note(err)
	return n, err
}

func (b *breakConn) Write(p []byte) (int, error) {
	n, err := b.Conn.Write(p)
	b.note(err)
	return n, err
}

func (b *breakConn) note(err error) {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return
	}
	b.mu.Lock()
	if b.err == nil {
		b.err = err
	}
	b.mu.Unlock()
}

func (b *breakConn) broken() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err != nil
}

// CloseWrite passes the half-close through, so wrapping the leg changes nothing about it.
func (b *breakConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return b.Conn.Close()
}
