// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

// Package egress is the PURE-GO, in-process local forward proxy that turns the
// Whisper egress (an upstream HTTPS-CONNECT proxy, source-bound to the agent's
// /128) into a plain, bearer-free LOCAL endpoint a user/agent points its tools at.
//
// The design, and it is the decisive, already-de-risked path:
//
//	user's tool ──socks5/http──▶ 127.0.0.1:<freeport> (this proxy; the holder's user, or the session credential)
//	                                     │
//	                            TLS to egress.whisper.online:443
//	                                     │ HTTP CONNECT <target>
//	                                     │ Proxy-Authorization: Basic w:<et_bearer>
//	                                     ▼
//	                            Whisper egress ──▶ internet, sourced from the agent /128
//
// Why this shape (and NOT wireproxy / WireGuard): the upstream egress ALREADY
// mints a working et_ bearer bound to the /128 and speaks the HTTPS-CONNECT proxy
// form on :443 (proven live). So this path needs no external binary and no WG peer
// issuance - just this small goroutine-based listener. It is byte-identical across
// Linux / macOS / Windows (pure net + crypto/tls, no cgo, no privilege, no TUN).
//
// BEARER HYGIENE (THE load-bearing security property): the et_ bearer is held ONLY
// in this process's memory (the upstream dialer closure). It is NEVER logged, never
// printed, never placed in the local endpoint string, and never put in the child
// environment - the child only ever sees socks5h://127.0.0.1:<port>. A tool, a
// shell history, a `ps`, or an env dump can never observe it.
//
// Postel: we accept BOTH SOCKS5 and HTTP-CONNECT from the local client (liberal in),
// and we always send a hostname (not a pre-resolved IP) up to the egress so the
// EGRESS resolves it - no local DNS stall, and the agent's /128 is the resolver
// source too (conservative, deterministic out).
package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
	"github.com/whisper-sec/whisper-cli/internal/peerid"
)

// Dialer opens ONE upstream byte-pipe to target ("host:port") on behalf of an accepted
// local client. It is the ONE seam the generic front-end (SOCKS5 / HTTP-CONNECT accept,
// splice, lifetime) is parameterised over: the egress tier dials the HTTPS-CONNECT egress
// (upstream below); the WireGuard tier (internal/wgtun) dials straight through the
// userspace tunnel's netstack. Both reuse the SAME battle-tested front-end (half-close
// Stop-drain, Background-rooted lifetime ) - DRY, so every fix lands once.
//
// target is always a NAME or IP literal as the local client gave it; a Dialer that egresses
// remotely (the egress) forwards the NAME so the far side resolves it from the /128 (no
// local DNS); a Dialer that owns the resolver path (the WG netstack) resolves it over the
// tunnel. connect MUST NOT log target or any secret it holds.
type Dialer interface {
	// Dial is EXPORTED so a Dialer implemented in ANOTHER package (internal/wgtun) can
	// satisfy this interface - Go only lets the defining package satisfy an interface with
	// an unexported method, so the cross-package WG dialer requires an exported method here.
	Dial(ctx context.Context, target string) (net.Conn, error)
}

// Proxy is a running local forward proxy. Its zero value is not usable; build one
// with StartLocalProxy (egress tier) or StartWithDialer (any Dialer, e.g. the WG tunnel).
// Stop() is idempotent and blocks until the listener is shut.
//
// LIFETIME, and this is the load-bearing part: the proxy's serving loop is keyed off its
// OWN context (life/cancel below), cancelled ONLY by Stop(). It is deliberately NOT tied
// to the short-lived control-plane context the caller used for op:connect + verify - that
// context is cancelled the instant the control call returns, so binding the proxy to it
// would hand every persistent path (whisper run / connect / the guided hold) a DEAD proxy.
// The owner (run = child lifetime, connect/guided = until SIGINT) calls Stop() when the
// SESSION ends; the control ctx never reaches the accept loop or the per-tunnel dials.
type Proxy struct {
	endpoint string // socks5h://127.0.0.1:<port> - the ONLY value a caller may surface
	addr     string // 127.0.0.1:<port> - the bare host:port, for an HTTP-proxy client
	ln       net.Listener
	life     context.Context    // the proxy's OWN context - outlives the control ctx
	cancel   context.CancelFunc // cancels life; called by Stop() (and only Stop())
	stopOnce sync.Once
	wg       sync.WaitGroup
	osMu     sync.Mutex
	onStop   func() // optional extra teardown (e.g. the WG device) - run once, under Stop()
	dialer   Dialer
	dialObs  atomic.Pointer[DialObserver] // optional per-dial tap - see SetDialObserver

	// failMu guards the record of why the LAST upstream dial failed. It exists because
	// neither wire protocol this front-end speaks can carry a reason: SOCKS5 answers with a
	// one-byte REP code and has no text field at all, and the CONNECT path answers a bodiless
	// 502. The dialer underneath already works out WHICH layer failed and says so in a
	// sentence written for a person, and until this record existed that sentence was dropped
	// on the floor, leaving the CLI to guess. It guessed the same thing every time - that the
	// session token had been rejected - which on a Mac whose firewall was dropping UDP to the
	// WireGuard endpoint was the wrong cause AND a remedy that could not possibly work.
	// Keeping the last one costs a mutex and a string.
	failMu  sync.Mutex
	failWhy string
	failAt  time.Time

	// access is the admission rule (access.go); nil is the strictest state, owner only with no
	// credential accepted. gate is the per-proxy admission bookkeeping.
	access atomic.Pointer[Access]
	gate   gate

	// breaks counts streams whose upstream leg failed after they were established.
	breaks atomic.Uint64
}

// MidStreamBreaks is how many established streams the upstream broke (a reset, a node that
// went away) rather than closed. Such a stream cannot be re-dialled without corrupting it; its
// client sees the close, and its next stream goes to a surviving node.
func (p *Proxy) MidStreamBreaks() uint64 { return p.breaks.Load() }

// Redials is how many streams a surviving egress node carried after the first node tried for
// them failed. Zero for a dialer that has only one way out.
func (p *Proxy) Redials() uint64 {
	if r, ok := p.dialer.(interface{ Redials() uint64 }); ok {
		return r.Redials()
	}
	return 0
}

func (p *Proxy) countBreak(broke bool) {
	if broke {
		p.breaks.Add(1)
	}
}

// Endpoint is the load-bearing connection string: socks5h://127.0.0.1:<port>.
// (socks5h ⇒ the client hands us the hostname and WE forward it remotely - the
// egress resolves it, sourced from the /128, never the local box.)
func (p *Proxy) Endpoint() string { return p.endpoint }

// Addr is the bare 127.0.0.1:<port> the proxy listens on (for an http.Transport
// that wants a Proxy URL, or for a direct dial in tests).
func (p *Proxy) Addr() string { return p.addr }

// Listening reports whether the proxy's own listener is still open: false once Stop has closed
// it. It asks the listener rather than its port. A port that has been let go belongs to nobody,
// so a dial to it can reach whatever bound it next, which is how "after Stop nothing answers"
// checks used to pass or fail for reasons outside the proxy.
func (p *Proxy) Listening() bool {
	if p.ln == nil {
		return false
	}
	// Clearing a deadline the accept loop never sets changes nothing on an open listener; on a
	// closed one it fails with net.ErrClosed.
	if d, ok := p.ln.(interface{ SetDeadline(time.Time) error }); ok {
		return !errors.Is(d.SetDeadline(time.Time{}), net.ErrClosed)
	}
	return p.life.Err() == nil
}

// Stop shuts the listener, cancels the proxy's own lifetime context (tearing any
// in-flight tunnels), and waits for in-flight conns to drain. Idempotent. This is the
// SOLE thing that ends a proxy's life - the control ctx never does.
func (p *Proxy) Stop() {
	p.stopOnce.Do(func() {
		if p.cancel != nil {
			p.cancel()
		}
		if p.ln != nil {
			_ = p.ln.Close()
		}
	})
	p.wg.Wait()
	// Run any owner teardown (the WG device/health goroutine) AFTER the accept loop and all
	// tunnels have drained, so no splice can still be dialing the netstack when it closes.
	// Guarded by stopOnce-effect: onStop is cleared after the first run so a second Stop is a
	// no-op (Stop is idempotent). wg.Wait is outside stopOnce so concurrent Stops both block.
	if f := p.takeOnStop(); f != nil {
		f()
	}
}

// takeOnStop atomically returns p.onStop once and nils it, so the teardown runs exactly
// once even if Stop is called concurrently. (stopOnce already guards listener close/cancel;
// this guards the heavier device teardown the same way without widening the Once's body.)
func (p *Proxy) takeOnStop() func() {
	p.osMu.Lock()
	defer p.osMu.Unlock()
	f := p.onStop
	p.onStop = nil
	return f
}

// upstream holds everything needed to open ONE tunnel to the HTTPS-CONNECT egress.
// The bearer lives here, in memory only - never logged, never surfaced.
type upstream struct {
	host    string        // egress host:port, e.g. egress.whisper.online:443
	auth    string        // the full Proxy-Authorization header value (Basic w:<bearer>)
	tlsConf *tls.Config   // SNI/roots for the TLS leg to the egress
	dialTO  time.Duration // the whole budget of one Dial, every node and every new try (door.go); 0 is none, and one try

	// onWait hears why a Dial is about to wait and try again (door.go); nil is nobody.
	onWait func(error)
	// waiting is how many streams wait for a door now (door.go).
	waiting atomic.Int64
	// alternates are the other egress endpoints the connect answer named (survivor.go).
	alternates []string
	// pinnedName is the TLS name a caller's own TLS config pins; "" presents each host's name.
	pinnedName string
	// lookup resolves an egress host to its node addresses; nil is the system resolver.
	lookup func(ctx context.Context, host string) ([]string, error)
	// connectTO bounds the TCP connect to one candidate; 0 is connectAttempt.
	connectTO time.Duration
	// dialTCP opens the TCP leg to one candidate; nil is a net.Dialer. A seam for tests that
	// need a path that drops SYNs (a blackholed IPv6) without touching the host's network.
	dialTCP func(ctx context.Context, network, addr string) (net.Conn, error)
	// attemptDelay is the Happy Eyeballs connection attempt delay; 0 is connectionAttemptDelay.
	attemptDelay time.Duration
	health       nodeHealth
}

// Options tunes a local proxy. The zero value is sensible (TLS verify on, dials of up to 90s).
type Options struct {
	// TLSConfig overrides the TLS config for the leg to the egress (tests use this to
	// point at a fake CONNECT server with its own roots). nil ⇒ a default with the
	// egress hostname as ServerName and the system/embedded roots.
	TLSConfig *tls.Config
	// DialTimeout bounds one upstream dial+CONNECT, with every new try at a node whose door is
	// not open yet (door.go). 0 ⇒ DoorBudget, 90s.
	DialTimeout time.Duration
	// Port pins the LOCAL loopback port the proxy listens on. 0 ⇒ pick a free port
	// (the zero-config default, every persistent connect today). `whisper init` sets a
	// DETERMINISTIC per-project port here so the same project always reuses the same
	// 127.0.0.1:<port> across runs (and Claude Code's settings env can point at it).
	Port int
	// Alternates are further egress endpoints (host:port) beside the primary, from the connect
	// answer. Every address of the primary and of each alternate is a candidate for
	// every stream (survivor.go). Empty is the primary's addresses alone.
	Alternates []string
}

// StartLocalProxy starts the in-process forward proxy on 127.0.0.1:<free port> and
// returns a running *Proxy. upstreamHostPort is the egress (e.g.
// "egress.whisper.online:443"); bearer is the et_ token (held in memory only).
//
// LIFETIME CONTRACT: the returned Proxy serves until Stop() - and
// ONLY Stop(). The ctx passed here is NOT a lifetime signal: it is used solely as the
// parent for input validation/setup. It is the caller's short-lived control-plane ctx
// (cancelled the moment op:connect + verify return), so tying the proxy's accept loop or
// its upstream dials to it would kill the proxy right after verify - handing every
// persistent path (whisper run / connect / the guided hold) a DEAD endpoint. Instead the
// proxy derives its OWN context from context.Background(), cancelled only by Stop(). The
// owner Stop()s it when the SESSION ends (the child exits, or SIGINT/SIGTERM arrives).
//
// The local endpoint is bearer-free; the caller surfaces ONLY Proxy.Endpoint().
func StartLocalProxy(ctx context.Context, upstreamHostPort, bearer string, opts Options) (*Proxy, error) {
	host := strings.TrimSpace(upstreamHostPort)
	if host == "" {
		return nil, errors.New("egress: empty upstream host")
	}
	// Liberal-accept a scheme/userinfo a caller might have left on the value.
	host = stripScheme(host)
	if !strings.Contains(host, ":") {
		host += ":443" // sensible default - the egress speaks TLS on 443
	}
	tok := strings.TrimSpace(bearer)
	if tok == "" {
		return nil, errors.New("egress: empty bearer")
	}

	serverName := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		serverName = h
	}
	tlsConf := opts.TLSConfig
	pinned := ""
	if tlsConf != nil {
		pinned = tlsConf.ServerName
	}
	if tlsConf == nil {
		tlsConf = &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	}
	dialTO := opts.DialTimeout
	if dialTO <= 0 {
		dialTO = DoorBudget
	}

	_ = ctx // accepted for API symmetry + setup, but deliberately NOT the lifetime signal
	var alts []string
	for _, a := range ParseUpstreams(opts.Alternates) {
		if a != host {
			alts = append(alts, a)
		}
	}
	for _, h := range append([]string{host}, alts...) {
		name, _, err := net.SplitHostPort(h)
		if err == nil {
			err = instcfg.Current().Refuses(name)
		}
		if err != nil {
			return nil, fmt.Errorf("egress: %w", err)
		}
	}
	up := &upstream{
		host:       host,
		auth:       "Basic " + base64.StdEncoding.EncodeToString([]byte("w:"+tok)),
		tlsConf:    tlsConf,
		dialTO:     dialTO,
		alternates: alts,
		pinnedName: pinned,
	}
	var self atomic.Pointer[Proxy] // the proxy serves before its constructor returns
	up.onWait = func(err error) {
		if p := self.Load(); p != nil {
			p.noteDialFailure(err)
		}
	}
	p, err := startWithDialer(up, nil, opts.Port)
	if err == nil {
		self.Store(p)
	}
	return p, err
}

// StartWithDialer starts the SAME local forward proxy front-end (SOCKS5 + HTTP-CONNECT,
// half-close splice, Background-rooted lifetime, Stop-drain) over an arbitrary Dialer.
// It is how the WireGuard tier (internal/wgtun) reuses every hardened front-end property
// without re-implementing it: the WG side supplies a Dialer that dials through the userspace
// tunnel's netstack. onStop (may be nil) runs ONCE under Stop() AFTER the accept loop and all
// tunnels have drained - the seam to tear down the WG device + its health goroutine cleanly.
//
// The returned proxy's lifetime is Stop() ONLY (never a caller ctx), exactly like the egress
// path - so a persistent connect/run/guided hold gets a live endpoint, not a dead one.
func StartWithDialer(d Dialer, onStop func()) (*Proxy, error) {
	return StartWithDialerPort(d, onStop, 0)
}

// StartWithDialerPort is StartWithDialer with an explicit local loopback port (0 ⇒ a free
// port). `whisper init --tier wireguard` threads the project's DETERMINISTIC port through
// here so the WG tier listens on the same fixed 127.0.0.1:<port> the egress tier would -
// the two tiers stay byte-identical on the local surface (only the upstream leg differs).
func StartWithDialerPort(d Dialer, onStop func(), port int) (*Proxy, error) {
	if d == nil {
		return nil, errors.New("egress: nil dialer")
	}
	return startWithDialer(d, onStop, port)
}

// startWithDialer is the shared constructor both StartLocalProxy and StartWithDialer use:
// open a loopback port, root the proxy's OWN lifetime at Background (NOT a control ctx), and
// launch the accept loop. This is the ONE place the front-end is wired, so the egress and WG
// tiers can never drift on the lifetime/drain contract. wantPort pins the loopback port
// (0 ⇒ a free one); a pinned port already in use is a clean, non-leaky error.
func startWithDialer(d Dialer, onStop func(), wantPort int) (*Proxy, error) {
	ln, err := listenLoopback(wantPort)
	if err != nil {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// The proxy's OWN lifetime - rooted at Background, NOT at the caller's control ctx.
	// Cancelled only by Stop(). This is what every accept + per-tunnel dial keys off, so
	// the proxy keeps serving long after the (short-lived) control ctx has been cancelled.
	life, cancel := context.WithCancel(context.Background())

	p := &Proxy{
		endpoint: "socks5h://127.0.0.1:" + port,
		addr:     "127.0.0.1:" + port,
		ln:       ln,
		life:     life,
		cancel:   cancel,
		onStop:   onStop,
		dialer:   d,
	}
	p.gate.holder = peerid.Self()
	p.gate.lookupFn = startLookup
	p.gate.selfTesting = true // until selfTest decides: its own dials are not a load signal

	p.wg.Add(1)
	go p.serve()
	p.selfTest()
	return p, nil
}

// listenLoopback opens a TCP listener on 127.0.0.1. wantPort 0 ⇒ the OS picks a free port
// (the zero-config default); a non-zero wantPort pins that exact port so a project's
// deterministic proxy is always reachable at the same address. A pinned port already in
// use (e.g. a stale or foreign listener) is a clean, actionable error - never an opaque
// stack trace (Postel: fail with a clear message).
func listenLoopback(wantPort int) (net.Listener, error) {
	addr := "127.0.0.1:0"
	if wantPort > 0 {
		addr = "127.0.0.1:" + strconv.Itoa(wantPort)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if wantPort > 0 {
			return nil, fmt.Errorf("egress: local port %d is already in use - is another whisper proxy running?", wantPort)
		}
		return nil, fmt.Errorf("egress: cannot open a local proxy port: %w", err)
	}
	return ln, nil
}

// serve is the accept loop. Each accepted local conn is handled on its own goroutine
// and either SOCKS5 or HTTP-CONNECT, sniffed from the first byte (Postel: accept both).
// Every handler is given the proxy's OWN context (p.life) - never the control ctx - so a
// tunnel lives as long as the proxy does, not as long as the op:connect call did.
//
// Stop() cancels p.life; a per-conn watcher then closes the client conn, which unblocks
// the splice's io.Copy so Stop()'s wg.Wait() drains promptly instead of parking on an
// idle-but-open tunnel. (The watcher exits the instant the handler finishes on its own,
// via the per-conn done channel - no leak when a client closes normally.)
//
// Only a closed listener ends the loop. Any other Accept error (EMFILE when something has opened
// connections until the holder ran out of descriptors, ECONNABORTED) is waited out with a
// bounded backoff; exiting on it would let any local user end the session with a burst of
// connections.
func (p *Proxy) serve() {
	defer p.wg.Done()
	backoff := time.Duration(0)
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || p.life.Err() != nil {
				return // listener closed (Stop) - clean exit
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			p.logLimited(p.currentAccess(), "accept", "whisper: the local proxy on "+p.addr+
				" cannot accept connections right now ("+err.Error()+"); retrying")
			select {
			case <-time.After(backoff):
			case <-p.life.Done():
				return
			}
			continue
		}
		backoff = 0
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer conn.Close()
			done := make(chan struct{})
			defer close(done)
			// Watch the proxy's OWN lifetime: on Stop() (p.life cancelled) close the conn so
			// any in-flight io.Copy returns. Returns immediately once the handler is done.
			go func() {
				select {
				case <-p.life.Done():
					_ = conn.Close()
				case <-done:
				}
			}()
			p.handle(p.life, conn)
		}()
	}
}

// startLookup is the peer lookup new proxies use; a package var so tests can stand in for the
// kernel and play another user's client.
var startLookup = peerid.Lookup

// admission is one connection's pre-auth bookkeeping: the slots it holds until it is admitted
// or refused. release is idempotent.
type admission struct {
	p        *Proxy
	conn     net.Conn
	lim      *headLimit
	unauthID peerid.ID
	unauth   bool
	done     bool
}

// admit ends the pre-auth phase: the deadline is cleared BEFORE the upstream dial (a slow dial
// must not make the success reply miss a pre-auth deadline), the head limit is lifted so the
// splice is unbounded, and the slots are given back so a long tunnel never counts against them.
func (ad *admission) admit() {
	_ = ad.conn.SetDeadline(time.Time{})
	ad.lim.lift()
	ad.release()
}

func (ad *admission) release() {
	if ad.done {
		return
	}
	ad.done = true
	if ad.unauth {
		ad.p.gate.leaveUnauth(ad.unauthID)
	}
	ad.p.gate.leavePreAuth()
}

// headLimit bounds what a client may send before it is admitted (the HTTP head, the SOCKS
// greeting and request) and is lifted on admission, so the same bufio.Reader carries the tunnel
// with nothing lost and nothing truncated. Only the connection's own goroutine touches it.
type headLimit struct {
	r       io.Reader
	n       int64
	lifted  bool
	tripped bool
}

func (l *headLimit) Read(b []byte) (int, error) {
	if l.lifted {
		return l.r.Read(b)
	}
	if l.n <= 0 {
		l.tripped = true
		return 0, io.EOF
	}
	if int64(len(b)) > l.n {
		b = b[:l.n]
	}
	n, err := l.r.Read(b)
	l.n -= int64(n)
	return n, err
}

func (l *headLimit) lift() { l.lifted = true }

// handle admits or refuses one local client, then serves it. Access is read ONCE, here, so a
// SetAccess mid-handshake cannot change the rule half way. The order is the security property:
// a global pre-auth slot before anything else, the peer's identity from the exact tuple before a
// byte is read or written, a per-principal cap for clients not admitted on identity, and an
// absolute 10 s deadline over greeting, authentication and request. The protocol is sniffed from
// the first byte: 0x05 is SOCKS5, anything else HTTP. We never log the request line (it can name
// a sensitive target).
func (p *Proxy) handle(ctx context.Context, conn net.Conn) {
	if !p.gate.enterPreAuth() {
		return // over the pre-auth cap: closed unanswered, before any lookup or read
	}
	a := p.currentAccess()
	_ = conn.SetDeadline(time.Now().Add(preAuthDeadline))
	lim := &headLimit{r: conn, n: httpHeadLimit}
	ad := &admission{p: p, conn: conn, lim: lim}
	defer ad.release()
	cls, id := peerOther, peerid.Unknown
	if a.Mode != ShareAny { // ShareAny admits everyone, so it never pays for a lookup
		cls, id = p.classify(conn, a)
		// The per-principal cap is for principals that may be strangers. The holder's own user
		// under a privileged holder (its children carry the credential) and every client of a
		// forwarder that cannot name users are entitled clients sharing one bucket, so for them
		// the global pre-auth cap is the bound, or a parallel agent's 33rd connection is reset.
		sharedBucket := id == peerid.Unknown && !p.IdentityAvailable() ||
			id != peerid.Unknown && id == p.gate.holder
		if !cls.trusted() && !sharedBucket {
			if !p.gate.enterUnauth(id) {
				return
			}
			ad.unauth, ad.unauthID = true, id
		}
	}
	br := bufio.NewReader(lim)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSocks5(ctx, conn, br, a, cls, id, ad)
		return
	}
	p.handleHTTP(ctx, conn, br, lim, a, cls, id, ad)
}

// --- SOCKS5 (RFC 1928) -------------------------------------------------------------

func (p *Proxy) handleSocks5(ctx context.Context, conn net.Conn, br *bufio.Reader, a Access, cls peerClass, id peerid.ID, ad *admission) {
	// Greeting and, when chosen, RFC 1929 (access.go). Refusals are answered there.
	if !p.socksAuth(conn, br, a, cls, id) {
		return
	}

	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 { // only CONNECT
		socks5Reply(conn, 0x07) // command not supported
		return
	}
	target, ok := readSocks5Target(br, hdr[3])
	if !ok {
		socks5Reply(conn, 0x08) // address type not supported
		return
	}
	ad.admit()

	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	up, err := p.dialWatched(dctx, cancel, conn, br, target)
	if err == nil && up == nil {
		// A dialer that reports success with no connection has nothing to splice; refuse
		// the stream with a general failure rather than dereference it.
		err = errors.New("cannot reach the Whisper egress")
	}
	if err != nil {
		// The REP byte below cannot carry WHY, so keep the reason where a caller can read it.
		p.noteDialFailure(err)
		p.notifyDial(conn.RemoteAddr(), nil, target, true)
		socks5Reply(conn, ReplyFor(err))
		return
	}
	p.notifyDial(conn.RemoteAddr(), up.LocalAddr(), target, false)
	defer up.Close()

	// Success. Reply with a CONCRETE bind addr 0.0.0.0:0 (ATYP=IPv4) - NOT the DOMAIN
	// type, which makes some clients hang. After this byte the
	// stream is a raw splice; no SOCKS codec sits in the path.
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	p.countBreak(splice(ctx, conn, br, up))
}

// readSocks5Target reads DST.ADDR + DST.PORT for the given ATYP and returns
// "host:port". For a DOMAIN we keep the NAME (never resolve here - the egress does
// remote DNS sourced from the /128). For v4/v6 we pass the literal up unchanged.
func readSocks5Target(br *bufio.Reader, atyp byte) (string, bool) {
	var host string
	switch atyp {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", false
		}
		host = net.IP(b).String()
	case 0x03: // DOMAINNAME
		l, err := br.ReadByte()
		if err != nil {
			return "", false
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", false
		}
		// The name goes verbatim into the upstream CONNECT line and Host header, the request that
		// carries the agent's bearer, so a byte that could end a line or a field is refused: no
		// control characters, no space, no DEL, and not empty. A ':' is accepted only as part of
		// an IPv6 literal sent in this form (some clients do), which JoinHostPort brackets; any
		// other ':' would let the name rewrite the port. net/http applies the same care to the
		// HTTP path's Host.
		if len(b) == 0 {
			return "", false
		}
		colon := false
		for _, c := range b {
			if c <= 0x20 || c == 0x7f {
				return "", false
			}
			colon = colon || c == ':'
		}
		if colon {
			if a, err := netip.ParseAddr(string(b)); err != nil || !a.Is6() {
				return "", false
			}
		}
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", false
		}
		host = net.IP(b).String()
	default:
		return "", false
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return "", false
	}
	port := int(pb[0])<<8 | int(pb[1])
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}

// ReplyCoder is a dial error that knows which RFC 1928 reply describes it. The tunnel's dialer marks
// its errors this way: "connection refused" (0x05) is then a refusal from the far end and
// nothing else, which is what lets a client such as `whale ping` count it as an answer, while an
// unreachable destination (0x03, 0x04), a dial that timed out (0x06), a target the tunnel will not
// dial (0x02) and anything else (0x01) are not. The code is a reply class from the RFC, never the
// dialer's sentence and never the netstack's own error, so it carries nothing the timing of the reply
// did not already show.
type ReplyCoder interface {
	SOCKSReply() byte
}

// ReplyFor is the REP code for a failed dial: the dialer's own when its error carries one, else 0x05,
// the generic failure this front end always sent, so a dialer that says nothing keeps its behaviour.
func ReplyFor(err error) byte {
	var rc ReplyCoder
	if errors.As(err, &rc) {
		if code := rc.SOCKSReply(); code > 0x00 && code <= 0x08 {
			return code
		}
	}
	return 0x05
}

// socks5Reply writes a failure reply with the given REP code + a 0.0.0.0:0 bind addr.
func socks5Reply(conn net.Conn, rep byte) {
	_, _ = conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// --- HTTP CONNECT ------------------------------------------------------------------

func (p *Proxy) handleHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader, lim *headLimit, a Access, cls peerClass, id peerid.ID, ad *admission) {
	req, err := http.ReadRequest(br)
	if err != nil {
		if lim.tripped {
			_, _ = io.WriteString(conn, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
		return
	}
	// Admission first, before the method and request checks, so a refused client learns only
	// that it is refused. The Proxy-Authorization value is never forwarded: the upstream CONNECT
	// is rebuilt from the target alone.
	if !p.httpAuthorized(req.Header.Values("Proxy-Authorization"), a, cls, id) {
		write407(conn, a)
		return
	}
	if req.Method != http.MethodConnect {
		// We are a forward proxy for tunnelled (CONNECT) traffic only. A plain GET to
		// the proxy is a misuse; answer a clean, non-leaky 405 (never echo the URL).
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	target := req.Host // host:port from the CONNECT line; passed up as a NAME (no local DNS)
	if target == "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	ad.admit()
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	up, err := p.dialWatched(dctx, cancel, conn, br, target)
	if err == nil && up == nil {
		// The same guard as the SOCKS path: no connection means a 502, never a dereference.
		err = errors.New("cannot reach the Whisper egress")
	}
	if err != nil {
		// The 502 below is bodiless (a proxy must not put a page in a CONNECT reply), so the
		// reason goes into the record instead of being lost with it.
		p.noteDialFailure(err)
		p.notifyDial(conn.RemoteAddr(), nil, target, true)
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	p.notifyDial(conn.RemoteAddr(), up.LocalAddr(), target, false)
	defer up.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	p.countBreak(splice(ctx, conn, br, up))
}

// --- the upstream HTTPS-CONNECT tunnel ---------------------------------------------

// connect opens a TLS connection to the egress and issues HTTP CONNECT <target> with
// the et_ bearer in Proxy-Authorization. On a 2xx the returned conn is the live byte
// pipe to <target> (sourced from the agent's /128). The bearer is read from u.auth
// (in-memory only) and is NEVER logged or returned in any error.
//
// Every egress node is a candidate (survivor.go): a node that cannot be reached, or hangs up
// before it answers, passes the stream on to the next one; the egress's own verdict is final. When
// no node carries it because their doors are not open yet, Dial (door.go) asks for another round.
//
// ctx is the stream's own life and bctx the same with the budget of the whole Dial on it.
func (u *upstream) round(ctx, bctx context.Context, target string, st *doorState) (net.Conn, error) {
	var lastErr, certErr error
	pending := st.due(u.health.order(u.candidates(bctx)))
	for len(pending) > 0 && bctx.Err() == nil {
		// The TCP connects race (Happy Eyeballs, survivor.go): the first candidate to connect
		// carries the stream, and only a candidate that actually failed is put in the cooldown.
		r := u.race(bctx, pending)
		for _, f := range r.failed {
			u.health.failed(f.addr)
			st.failedOne = true
		}
		if r.closed {
			st.notReady("", 0)
		}
		if r.err != nil {
			lastErr = r.err
		}
		if r.conn == nil {
			break
		}
		conn, err := u.handshake(bctx, r.conn, r.won, target, len(r.rest) > 0)
		if err == nil {
			u.health.good(r.won.addr)
			if st.failedOne {
				u.health.redials.Add(1)
			}
			return conn, nil
		}
		if ctx.Err() != nil {
			// The stream was stopped mid-dial. That says nothing about the node, so it is
			// not put in the cooldown, and no other node is asked.
			lastErr = errGivenUp
			break
		}
		if !isRetryable(err) {
			return nil, err
		}
		u.health.failed(r.won.addr)
		st.failedOne = true
		if isCertificateFailure(err) && certErr == nil {
			certErr = err
		}
		if !isLasting(err) {
			st.notReady(r.won.addr, retryAfter(err))
		}
		lastErr = err
		pending = r.rest
	}
	if certErr != nil {
		// Every node failed and one of them on its certificate: that is the reason worth
		// reading, ahead of a later node that was merely unreachable.
		lastErr = certErr
	}
	if lastErr == nil {
		// No candidate was tried: none to try, or the stream was stopped before the first.
		lastErr = errors.New("cannot reach the Whisper egress")
	}
	return nil, lastErr
}

// connectBudget bounds the TCP connect to one candidate.
func (u *upstream) connectBudget() time.Duration {
	cto := u.connectTO
	if cto <= 0 {
		cto = connectAttempt
	}
	if u.dialTO > 0 && u.dialTO < cto {
		cto = u.dialTO
	}
	return cto
}

// tcpConnect is the TCP leg to one candidate, inside its own connect budget. A failure is the
// node's, so it comes back marked retryable.
func (u *upstream) tcpConnect(ctx context.Context, c candidate) (net.Conn, error) {
	cctx, cancel := context.WithTimeout(ctx, u.connectBudget())
	defer cancel()
	dial := u.dialTCP
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, err := dial(cctx, "tcp", c.addr)
	if err != nil {
		if noWayOut(err) {
			return nil, retryable(lastingError{errors.New("cannot reach the Whisper egress")})
		}
		return nil, retryable(fmt.Errorf("cannot reach the Whisper egress"))
	}
	if raw == nil {
		// A dialer that reports success with no connection is a failure, never a nil conn
		// handed on to the TLS leg.
		return nil, retryable(fmt.Errorf("cannot reach the Whisper egress"))
	}
	return raw, nil
}

// handshake is TLS and the CONNECT over a TCP connection one candidate accepted. A failure that
// is the node's, not the egress's verdict, comes back marked retryable. raw is closed on every
// failure.
//
// ctx carries the budget: a node that accepted and says nothing may still be starting, so it is
// waited for until that budget is over. Only while another node is left to try (more) does a silent
// TLS handshake cost no more than a share of it.
func (u *upstream) handshake(ctx context.Context, raw net.Conn, c candidate, target string, more bool) (net.Conn, error) {
	tlsConn := tls.Client(raw, u.tlsFor(c))
	hsCtx := ctx
	if u.dialTO > 0 && more {
		var cancel context.CancelFunc
		hsCtx, cancel = context.WithTimeout(ctx, u.dialTO/doorShare)
		defer cancel()
	}
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		raw.Close()
		var verr *tls.CertificateVerificationError
		if errors.As(err, &verr) {
			// One node with a bad certificate (a failed renewal) must not fail every stream
			// while another node is good. The bearer has not been sent, so trying the next
			// node is safe; Dial reports this reason only if no node carries the stream.
			return nil, retryable(certificateError{errors.New(
				"TLS handshake to the Whisper egress failed: its certificate did not verify")})
		}
		failed := errors.New("TLS handshake to the Whisper egress failed")
		var notTLS tls.RecordHeaderError
		if errors.As(err, &notTLS) {
			return nil, retryable(lastingError{failed})
		}
		return nil, retryable(failed)
	}

	// The CONNECT request - target sent as a NAME so the egress resolves it remotely.
	// Proxy-Authorization carries the bearer; it is written to the SOCKET, never a log.
	req := "CONNECT " + target + " HTTP/1.1\r\n" +
		"Host: " + target + "\r\n" +
		"Proxy-Authorization: " + u.auth + "\r\n" +
		"User-Agent: whisper-cli/2\r\n" +
		"Proxy-Connection: Keep-Alive\r\n\r\n"
	// The end of ctx, by the budget or because the stream was stopped, ends the wait at once.
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := io.WriteString(tlsConn, req); err != nil {
		tlsConn.Close()
		return nil, retryable(fmt.Errorf("egress CONNECT write failed"))
	}

	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		tlsConn.Close()
		rerr := connectReplyError(err, u.spent(ctx))
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isConnReset(err) {
			// A hang-up or a reset before any answer is a node going away, not a verdict on
			// the target. A timeout is not in this set: the egress held the CONNECT while its
			// own dial to the target ran, so it is the egress's answer about the target.
			return nil, retryable(rerr)
		}
		return nil, rerr
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		tlsConn.Close()
		// Map the proxy status to a non-leaky message (a 407 = the bearer was rejected).
		if resp.StatusCode == http.StatusProxyAuthRequired {
			// The ONE cause for which "your session was rejected" is true, so this is the one
			// place that remedy belongs. It used to be printed for every cause instead.
			return nil, errors.New("the Whisper egress rejected this session's token - " +
				"run `whisper connect` again to mint a fresh session")
		}
		if resp.StatusCode == http.StatusServiceUnavailable {
			// A node that is draining or not ready: another node can take the stream.
			// It may say when to come back; Dial keeps to that when no other node takes it.
			return nil, retryableError{
				err:   errors.New("the Whisper egress is not ready to take the connection yet"),
				after: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
			}
		}
		return nil, fmt.Errorf("the Whisper egress refused the connection")
	}
	if !stop() {
		// The stream was stopped while the answer came in; its deadline is set and nobody waits.
		tlsConn.Close()
		return nil, retryable(errors.New("the Whisper egress did not answer the CONNECT in time"))
	}
	// From here it is an unbounded byte pipe: no deadline is set, and none can be any more.
	// If the egress sent extra buffered bytes after the CONNECT reply, preserve them.
	if n := br.Buffered(); n > 0 {
		pre, _ := br.Peek(n)
		return &prefixedConn{Conn: tlsConn, pre: append([]byte(nil), pre...)}, nil
	}
	return tlsConn, nil
}

// isConnReset is a read the node's side broke: a TCP reset, or any other read error from the
// socket that is not a timeout. Windows reports a reset as its own errno, which the OpError
// shape covers on every platform.
func isConnReset(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "read" && !op.Timeout()
}

// connectReplyError says what actually happened when no usable CONNECT reply arrived. "Unreadable"
// is kept for a reply that is not HTTP. The other two are not parse failures and used to read as one:
// an egress that accepted the CONNECT but whose own outbound connection never completed says nothing
// until our deadline, and one that hangs up says nothing at all. No message here names the egress host
// or the destination, or carries the bearer.
func connectReplyError(err error, timeout time.Duration) error {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return fmt.Errorf("the Whisper egress did not answer the CONNECT within %s", timeout)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("the Whisper egress closed the connection before answering the CONNECT")
	case isConnReset(err):
		return errors.New("the Whisper egress reset the connection before answering the CONNECT")
	default:
		return errors.New("egress CONNECT reply unreadable")
	}
}

// stripScheme removes a leading scheme:// and any user:pass@ a caller might have
// left on the upstream value (Postel: accept what they pass, normalize to host:port).
func stripScheme(s string) string {
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	// Drop any trailing path the value might carry.
	if i := strings.IndexAny(s, "/"); i >= 0 {
		s = s[:i]
	}
	return s
}

// --- plumbing ----------------------------------------------------------------------

// splice wires the local client (its bufio.Reader holds any already-read bytes) to the
// upstream tunnel in both directions and blocks until the tunnel is fully done.
//
// HALF-CLOSE IS LOAD-BEARING. A TCP tunnel is two independent half-streams:
// one direction reaching EOF means only THAT peer is done writing - the OTHER direction
// may still have data to carry. So on a natural peer EOF we ONLY half-close (CloseWrite)
// the corresponding far end, propagating the FIN, and let the other io.Copy run to its
// own EOF. We must NOT force the whole tunnel shut on the first EOF: doing so severs a
// pooled keep-alive proxy connection mid-flight, which is exactly what surfaces to a
// Node/undici client (Claude Code's connectivity preflight) as ERR_SOCKET_CLOSED - the
// proxy RSTs the socket out from under a request it still intended to complete/reuse.
//
// STOP() STILL DRAINS PROMPTLY. The earlier Stop()-hang fix (whisper ip/run exiting 124
// on an idle keep-alive upstream) is preserved a different, surgical way: when ctx
// (the proxy's OWN p.life, cancelled ONLY by Stop()) fires, we force BOTH ends shut so a
// copy parked reading an idle-but-open peer unblocks at once and wg.Wait() returns. The
// natural-EOF path no longer slams the tunnel - only Stop() does.
func splice(ctx context.Context, client net.Conn, clientBuf *bufio.Reader, upConn net.Conn) (broke bool) {
	// The upstream leg's own errors tell a stream the node broke from one that ended.
	up := &breakConn{Conn: upConn}
	defer func() { broke = ctx.Err() == nil && up.broken() }()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, clientBuf) // client → egress (drains buffered bytes first)
		halfClose(up)                 // propagate the client's FIN to the egress
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up) // egress → client
		halfClose(client)          // propagate the egress's FIN to the client
		done <- struct{}{}
	}()

	// Wait for the tunnel to finish on its own (both half-streams reached EOF), OR for
	// Stop() to cancel p.life. ONLY Stop() force-closes both ends; a natural one-way EOF
	// does not - the half-close above already signalled the peer and the other direction
	// keeps streaming until it, too, ends. This is what lets a half-closed keep-alive
	// tunnel deliver its remaining direction instead of being RST (the fix).
	n := 0
	for n < 2 {
		select {
		case <-done:
			n++
		case <-ctx.Done():
			// Stop() - tear both ends so any copy parked on an idle peer unblocks now.
			_ = client.Close()
			_ = up.Close()
			for n < 2 {
				<-done
				n++
			}
			return false
		}
	}
	return false
}

// halfClose signals EOF to the peer's read side where the conn supports it, so a
// one-directional close (e.g. an HTTP/1.0 response end) doesn't strand the other leg.
func halfClose(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// --- dial observation --------------------------------------------------------

// DialObserver observes each upstream dial the front-end performs on behalf of an
// accepted local client: the CLIENT's loopback address (its ephemeral 127.0.0.1:<port>
// side - enough to attribute the flow to a local process), the LOCAL address of the
// upstream leg this proxy opened for it (nil when the dial failed, or when the dialer's
// conn cannot say), the target exactly as the client requested it, and denied=true when
// the upstream dial failed/was refused. The upstream leg's source port is the one the
// egress records for the connection, so it ties the client to that exact leg. It
// runs inline on the per-connection goroutine, so it MUST be fast and MUST NOT block;
// and it MUST NOT log the target (it can name a sensitive destination) - the process
// graph folds it into bounded memory only.
type DialObserver func(clientAddr, upstreamLocal net.Addr, target string, denied bool)

// SetDialObserver installs (or replaces; nil clears) the proxy's dial observer. Safe
// to call at any time, including while the proxy is serving - observation is telemetry
// and never affects the tunnel either way.
func (p *Proxy) SetDialObserver(f DialObserver) {
	if f == nil {
		p.dialObs.Store(nil)
		return
	}
	p.dialObs.Store(&f)
}

// noteDialFailure records WHY the most recent upstream dial failed, so a caller that later
// sees its own request fail through this proxy can report the real cause instead of guessing
// at one. The dialer's error text is already written for a person and is already non-leaky by
// contract - it never carries the target, the bearer, or a raw netstack error - which is
// exactly what makes it worth keeping. A nil error records nothing and clears nothing, and so
// does a dial its own program gave up.
func (p *Proxy) noteDialFailure(err error) {
	if err == nil || errors.Is(err, errGivenUp) {
		return
	}
	p.failMu.Lock()
	p.failWhy, p.failAt = err.Error(), time.Now()
	p.failMu.Unlock()
}

// LastDialFailure returns the reason the most recent upstream dial failed, and when. A zero
// time means no dial has ever failed through this proxy: an absence, not a verdict, and a
// caller must read it as "nothing to add" rather than "everything is fine". The time is what
// makes the reason safe to use - a caller compares it against the moment its own request
// started, so a failure from ten minutes ago is never reported as this one's cause.
func (p *Proxy) LastDialFailure() (string, time.Time) {
	p.failMu.Lock()
	defer p.failMu.Unlock()
	return p.failWhy, p.failAt
}

// notifyDial invokes the observer when one is installed. A nil observer is the
// common (un-tapped) case and costs one atomic load.
func (p *Proxy) notifyDial(client, upstreamLocal net.Addr, target string, denied bool) {
	if f := p.dialObs.Load(); f != nil {
		(*f)(client, upstreamLocal, target, denied)
	}
}

// prefixedConn replays bytes the upstream sent immediately after the CONNECT reply
// (rare, but a correct proxy preserves them) before reading from the live socket.
type prefixedConn struct {
	net.Conn
	pre []byte
}

func (c *prefixedConn) Read(b []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(b, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}
