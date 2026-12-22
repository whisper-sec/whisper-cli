// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// deadAddr is a loopback port nothing listens on: a stopped node that answers with a reset.
// The port stays held for the test, so no other listener can take the number meanwhile.
func deadAddr(t *testing.T) string {
	t.Helper()
	a, _ := testenv.RefusedPort(t)
	return a
}

// scriptedNode is an egress node whose behaviour the test picks: hang up before answering,
// accept TCP and never speak TLS, answer a status, or answer 200, send some bytes and reset.
type scriptedNode struct {
	ln       net.Listener
	accepted atomic.Int32
}

func newScriptedNode(t *testing.T, tlsOn bool, handle func(c net.Conn)) *scriptedNode {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsOn {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS12})
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	n := &scriptedNode{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.accepted.Add(1)
			go handle(c)
		}
	}()
	return n
}

func (n *scriptedNode) addr() string { return n.ln.Addr().String() }

func answer(status string) func(net.Conn) {
	return func(c net.Conn) {
		defer c.Close()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\n\r\n")
		}
	}
}

func startProxyAlts(t *testing.T, primary string, alts ...string) *Proxy {
	t.Helper()
	p, err := StartLocalProxy(context.Background(), primary, "et_survivor",
		Options{Insecure: true, DialTimeout: 2 * time.Second, Alternates: alts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	return p
}

func echoThrough(t *testing.T, p *Proxy) {
	t.Helper()
	c, err := socks5Dial(p.Addr(), "example.com:80")
	if err != nil {
		t.Fatalf("stream through the proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
}

func TestSurvivorStoppedPrimaryRedialsOnAnAlternate(t *testing.T) {
	live := newFakeEgress(t, echoBackend(t), nil)
	p := startProxyAlts(t, deadAddr(t), live.addr())
	echoThrough(t, p)
	if p.Redials() != 1 {
		t.Fatalf("the stream was carried by the survivor after the primary failed: redials %d", p.Redials())
	}
	echoThrough(t, p)
	if p.Redials() != 1 {
		t.Fatalf("the next stream goes straight to the survivor (sticky, the dead node cooling down): redials %d", p.Redials())
	}
}

// A node that hangs up before it answers the CONNECT (a process going down) passes the
// stream on, and is not asked again while it cools down.
func TestSurvivorHangUpBeforeTheAnswerMovesOnAndCoolsDown(t *testing.T) {
	dying := newScriptedNode(t, true, func(c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_ = c.Close()
	})
	live := newFakeEgress(t, echoBackend(t), nil)
	p := startProxyAlts(t, dying.addr(), live.addr())
	for i := 0; i < 3; i++ {
		echoThrough(t, p)
	}
	if got := dying.accepted.Load(); got != 1 {
		t.Fatalf("a failed node waits out its cooldown at the back of the list: asked %d times", got)
	}
}

// A wedged node (TCP up, nothing behind it) is the silent case: the TLS budget runs out and
// the stream moves on.
func TestSurvivorWedgedNodeMovesOn(t *testing.T) {
	wedged := newScriptedNode(t, false, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	live := newFakeEgress(t, echoBackend(t), nil)
	p := startProxyAlts(t, wedged.addr(), live.addr())
	start := time.Now()
	echoThrough(t, p)
	// One 2 s handshake budget plus the live dial; the bound is loose for a loaded CI box.
	if took := time.Since(start); took > 6*time.Second {
		t.Fatalf("a wedged node costs one handshake budget, not more: %s", took)
	}
}

func TestSurvivor503IsANodeNotAVerdict(t *testing.T) {
	draining := newScriptedNode(t, true, answer("503 Service Unavailable"))
	live := newFakeEgress(t, echoBackend(t), nil)
	p := startProxyAlts(t, draining.addr(), live.addr())
	echoThrough(t, p)
	if p.Redials() != 1 {
		t.Fatal("a draining node's stream goes to a survivor")
	}
}

// The egress's verdict is the same on every node: a 407 or a refusal is returned at once.
func TestSurvivorVerdictsAreNotRetried(t *testing.T) {
	for _, status := range []string{"407 Proxy Authentication Required", "403 Forbidden", "502 Bad Gateway"} {
		judge := newScriptedNode(t, true, answer(status))
		spare := newScriptedNode(t, true, answer("200 Connection Established"))
		p := startProxyAlts(t, judge.addr(), spare.addr())
		if c, err := socks5Dial(p.Addr(), "example.com:80"); err == nil {
			c.Close()
			t.Fatalf("%s: the stream must fail", status)
		}
		if spare.accepted.Load() != 0 {
			t.Fatalf("%s: asking another node would only say the same thing later", status)
		}
		if why, _ := p.LastDialFailure(); why == "" {
			t.Fatalf("%s: the reason is still recorded", status)
		}
	}
}

func TestSurvivorAllNodesDownFailsCleanly(t *testing.T) {
	p := startProxyAlts(t, deadAddr(t), deadAddr(t))
	if c, err := socks5Dial(p.Addr(), "example.com:80"); err == nil {
		c.Close()
		t.Fatal("nothing to carry the stream")
	}
	if why, _ := p.LastDialFailure(); why != "cannot reach the Whisper egress" {
		t.Fatalf("the plain reason, never a host or a token: %q", why)
	}
}

// A stream the node resets after bytes have flowed is counted; one that ends is not.
func TestSurvivorMidStreamBreaksAreCounted(t *testing.T) {
	resetter := newScriptedNode(t, true, func(c net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nhello")
		time.Sleep(100 * time.Millisecond)
		if tc, ok := c.(*tls.Conn); ok {
			if raw, ok := tc.NetConn().(*net.TCPConn); ok {
				_ = raw.SetLinger(0) // a reset, as a node that dies mid-stream sends
				_ = raw.Close()
				return
			}
		}
		_ = c.Close()
	})
	p := startProxyAlts(t, resetter.addr())
	c, err := socks5Dial(p.Addr(), "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.ReadAll(c)
	c.Close()
	waitFor(t, func() bool { return p.MidStreamBreaks() == 1 }, "the reset stream is counted")

	clean := newFakeEgress(t, echoBackend(t), nil)
	q := startProxyAlts(t, clean.addr())
	echoThrough(t, q)
	time.Sleep(200 * time.Millisecond)
	if q.MidStreamBreaks() != 0 {
		t.Fatal("a stream the client closed is not a break")
	}
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSurvivorCandidatesAreEveryAddressOfEveryHost(t *testing.T) {
	u := &upstream{host: "egress.example:443", alternates: []string{"egress2.example:443", "nope.example:443", "bad"},
		tlsConf: &tls.Config{ServerName: "egress.example"},
		lookup: func(_ context.Context, h string) ([]string, error) {
			switch h {
			case "egress.example":
				return []string{"2001:db8::1", "192.0.2.1"}, nil
			case "egress2.example":
				return []string{"2001:db8::2", "2001:db8::1"}, nil
			}
			return nil, errors.New("nxdomain")
		}}
	got := u.candidates(context.Background())
	want := []candidate{
		{"[2001:db8::1]:443", "egress.example"}, {"192.0.2.1:443", "egress.example"},
		{"[2001:db8::2]:443", "egress2.example"}, {"nope.example:443", "nope.example"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates %v", got)
	}
	if u.tlsFor(got[2]).ServerName != "egress2.example" || u.tlsFor(got[0]) != u.tlsConf {
		t.Fatal("each host is verified under its own name")
	}
	u.pinnedName = "pinned.example"
	if u.candidates(context.Background())[2].serverName != "pinned.example" {
		t.Fatal("a caller's pinned TLS name wins")
	}
}

func TestSurvivorOrderStickyAndCooldown(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := &nodeHealth{now: func() time.Time { return now }}
	a, b, c := candidate{addr: "a"}, candidate{addr: "b"}, candidate{addr: "c"}
	all := []candidate{a, b, c}
	if got := h.order(all); !reflect.DeepEqual(got, all) {
		t.Fatalf("no history keeps the answer's order: %v", got)
	}
	h.good("b")
	if got := h.order(all); !reflect.DeepEqual(got, []candidate{b, a, c}) {
		t.Fatalf("the last good node first: %v", got)
	}
	h.failed("b")
	if got := h.order(all); !reflect.DeepEqual(got, []candidate{a, c, b}) {
		t.Fatalf("a failed node goes to the back: %v", got)
	}
	now = now.Add(nodeCooldown)
	if got := h.order(all); !reflect.DeepEqual(got, all) {
		t.Fatalf("after its cooldown it is an ordinary candidate again: %v", got)
	}
}

func TestParseUpstreams(t *testing.T) {
	for name, c := range map[string]struct {
		raw  any
		want []string
	}{
		"nil":          {nil, nil},
		"string":       {"egress.example", []string{"egress.example:443"}},
		"list":         {[]any{"https://w:et_x@egress1.example:443/", "egress2.example:8443"}, []string{"egress1.example:443", "egress2.example:8443"}},
		"objects":      {[]any{map[string]any{"endpoint": "e1.example:443"}, map[string]any{"url": "https://e2.example"}}, []string{"e1.example:443", "e2.example:443"}},
		"json":         {`["e1.example:443","[2001:db8::1]:443"]`, []string{"e1.example:443", "[2001:db8::1]:443"}},
		"v6 no port":   {"2001:db8::1", []string{"[2001:db8::1]:443"}},
		"separated":    {"e1.example:443, e2.example:443 e1.example:443", []string{"e1.example:443", "e2.example:443"}},
		"go slice":     {[]string{"e1.example"}, []string{"e1.example:443"}},
		"junk ignored": {[]any{7, nil, map[string]any{"x": 1}}, nil},
	} {
		if got := ParseUpstreams(c.raw); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// With no candidate to try, Dial must fail with a reason, never hand back a nil conn with a
// nil error: the proxy would dereference that conn.
func TestSurvivorDialWithNoCandidatesFails(t *testing.T) {
	u := &upstream{host: "no-port-here", lookup: func(context.Context, string) ([]string, error) {
		t.Fatal("a host without a port has nothing to look up")
		return nil, nil
	}}
	conn, err := u.Dial(context.Background(), "example.com:80")
	if conn != nil || err == nil {
		t.Fatalf("Dial = (%v, %v), want (nil, an error)", conn, err)
	}
	if !strings.Contains(err.Error(), "cannot reach the Whisper egress") {
		t.Fatalf("the reason is %q", err)
	}
}

// A stream stopped before the first candidate is tried fails the same way, and contacts nobody.
func TestSurvivorDialWithCancelledContextFails(t *testing.T) {
	node := newScriptedNode(t, true, func(c net.Conn) { _ = c.Close() })
	u := &upstream{host: node.addr(), tlsConf: &tls.Config{InsecureSkipVerify: true}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := u.Dial(ctx, "example.com:80")
	if conn != nil || err == nil {
		t.Fatalf("Dial = (%v, %v), want (nil, an error)", conn, err)
	}
	if n := node.accepted.Load(); n != 0 {
		t.Fatalf("a cancelled stream reached a node %d time(s)", n)
	}
}

// A retryable failure on the last candidate comes back without its marker, so the caller
// reads the plain reason and still gets an error.
func TestSurvivorDialReturnsThePlainReasonAfterTheLastNode(t *testing.T) {
	u := &upstream{host: deadAddr(t), tlsConf: &tls.Config{InsecureSkipVerify: true}, connectTO: time.Second}
	conn, err := u.Dial(context.Background(), "example.com:80")
	if conn != nil || err == nil {
		t.Fatalf("Dial = (%v, %v), want (nil, an error)", conn, err)
	}
	if isRetryable(err) {
		t.Fatalf("the retryable marker leaked to the caller: %v", err)
	}
}

// survivorNilDialer is a broken dialer that reports success with no connection.
type survivorNilDialer struct{}

func (survivorNilDialer) Dial(context.Context, string) (net.Conn, error) { return nil, nil }

// The proxy refuses such a stream with a SOCKS general failure (and a 502 on the CONNECT
// front-end) instead of panicking on the nil conn.
func TestProxyRefusesANilConnFromTheDialer(t *testing.T) {
	p, err := StartWithDialer(survivorNilDialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	_, derr := socks5Dial(p.Addr(), "example.com:80")
	if derr == nil || !strings.Contains(derr.Error(), "rep=5") {
		t.Fatalf("SOCKS5 through a nil-conn dialer: %v, want rep=5", derr)
	}
	c, err := net.DialTimeout("tcp", p.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("CONNECT through a nil-conn dialer answered %d, want 502", resp.StatusCode)
	}
	if why, _ := p.LastDialFailure(); why == "" {
		t.Fatal("the refusal left no reason behind")
	}
}

// A node that reads the CONNECT and then resets (a process killed mid-request) is a node going
// away, exactly like a hang-up: the stream moves on to the healthy node behind it.
func TestSurvivorResetBeforeTheAnswerMovesOn(t *testing.T) {
	resetting := newScriptedNode(t, true, func(c net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			_ = c.Close()
			return
		}
		if tc, ok := c.(*tls.Conn); ok {
			if raw, ok := tc.NetConn().(*net.TCPConn); ok {
				_ = raw.SetLinger(0) // the kernel sends a RST instead of a FIN
				_ = raw.Close()
				return
			}
		}
		t.Error("the resetting node could not reach its TCP socket")
		_ = c.Close()
	})
	live := newFakeEgress(t, echoBackend(t), nil)
	p := startProxyAlts(t, resetting.addr(), live.addr())
	for i := 0; i < 3; i++ {
		echoThrough(t, p)
	}
	if p.Redials() != 1 {
		t.Fatalf("the reset stream was carried by the survivor, the next ones went straight there: redials %d", p.Redials())
	}
	if got := resetting.accepted.Load(); got != 1 {
		t.Fatalf("a node that reset waits out its cooldown: asked %d times", got)
	}
}

// isConnReset is the node's side breaking a read; a timeout is not that.
func TestIsConnResetSeparatesAResetFromATimeout(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	if !isConnReset(reset) || !isConnReset(fmt.Errorf("wrapped: %w", reset)) {
		t.Fatal("a reset read is a node going away")
	}
	if isConnReset(&net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}) {
		t.Fatal("a read timeout is the egress's verdict on the target, not a reset")
	}
	if isConnReset(&net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}) || isConnReset(io.EOF) {
		t.Fatal("only a broken read counts")
	}
	if got := connectReplyError(reset, "example.com:80", time.Second).Error(); got !=
		"the Whisper egress reset the connection before answering the CONNECT" {
		t.Fatalf("a reset reads as %q", got)
	}
}

// trustOnly is a TLS config that verifies against exactly the given egress's certificate.
func trustOnly(t *testing.T, f *fakeEgress) *tls.Config {
	t.Helper()
	leaf, err := x509.ParseCertificate(f.conf.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
}

// One node with a certificate that does not verify (a renewal gone wrong) must not fail every
// stream while another node is good. The bearer is never sent to it: it goes only after a
// verified handshake.
func TestSurvivorBadCertificateOnOneNodeMovesOn(t *testing.T) {
	untrusted := newFakeEgress(t, echoBackend(t), nil)
	trusted := newFakeEgress(t, echoBackend(t), nil)
	p, err := StartLocalProxy(context.Background(), untrusted.addr(), "et_survivor",
		Options{TLSConfig: trustOnly(t, trusted), DialTimeout: 2 * time.Second, Alternates: []string{trusted.addr()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
	echoThrough(t, p)
	echoThrough(t, p)
	if p.Redials() != 1 {
		t.Fatalf("the first stream moved to the trusted node and the next went straight there: redials %d", p.Redials())
	}
	if n := len(untrusted.auths()); n != 0 {
		t.Fatalf("the bearer reached a node whose certificate did not verify (%d time(s))", n)
	}
}

// When every node fails and one failed on its certificate, that is the reason reported, not the
// plain "cannot reach" of a node tried after it.
func TestSurvivorCertificateReasonWinsWhenEveryNodeFails(t *testing.T) {
	untrusted := newFakeEgress(t, echoBackend(t), nil)
	other := newFakeEgress(t, echoBackend(t), nil)
	u := &upstream{host: untrusted.addr(), alternates: []string{deadAddr(t)}, tlsConf: trustOnly(t, other),
		auth: "Bearer et_survivor", connectTO: time.Second}
	conn, err := u.Dial(context.Background(), "example.com:80")
	if conn != nil || err == nil {
		t.Fatalf("Dial = (%v, %v), want (nil, an error)", conn, err)
	}
	if err.Error() != "TLS handshake to the Whisper egress failed: its certificate did not verify" || isRetryable(err) {
		t.Fatalf("the reason is %q (retryable marker %v)", err, isRetryable(err))
	}
}

// A stream stopped while its dial is in flight says nothing about the node, so the node is not
// sent to the back of the list.
func TestSurvivorCancelMidDialDoesNotCoolTheNode(t *testing.T) {
	wedged := newScriptedNode(t, false, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	u := &upstream{host: wedged.addr(), tlsConf: &tls.Config{InsecureSkipVerify: true}, connectTO: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if conn, err := u.Dial(ctx, "example.com:80"); conn != nil || err == nil {
		t.Fatalf("Dial = (%v, %v), want (nil, an error)", conn, err)
	}
	u.health.mu.Lock()
	defer u.health.mu.Unlock()
	if len(u.health.failedAt) != 0 {
		t.Fatalf("a cancelled stream put a healthy node in the cooldown: %v", u.health.failedAt)
	}
}

// blackholed is a dialer for tests: an address in drop drops the SYN (the dial hangs until its
// context ends), every other address is dialled for real. Nothing touches the host's network.
func blackholed(drop ...string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		for _, d := range drop {
			if addr == d {
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
}

// dualStack resolves egress.test to a v6 address the test blackholes and to the loopback v4
// address a live node listens on.
func dualStack(t *testing.T, live string) (*upstream, string) {
	t.Helper()
	_, port, err := net.SplitHostPort(live)
	if err != nil {
		t.Fatal(err)
	}
	v6 := net.JoinHostPort("2001:db8::1", port)
	u := &upstream{host: net.JoinHostPort("egress.test", port), auth: "Bearer et_survivor",
		tlsConf: &tls.Config{InsecureSkipVerify: true},
		lookup: func(context.Context, string) ([]string, error) {
			return []string{"2001:db8::1", "127.0.0.1"}, nil
		},
		dialTCP: blackholed(v6)}
	return u, v6
}

func echoOver(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
}

// A host whose IPv6 is blackholed still connects over IPv4 after one attempt delay, not after a
// whole connect budget (the regression this guards: each candidate dialled alone for 4 s).
//
// The attempt delay is 1 s here rather than the 300 ms default, so every bound below keeps a wide
// margin under -race on a loaded runner: the v6 path costs one delay (about 1 s) against the 4 s
// connect budget it cost before, and the sticky second dial has a whole second for TCP, TLS and
// the CONNECT on loopback.
func TestSurvivorHappyEyeballsBlackholedV6LosesToLiveV4(t *testing.T) {
	const delay = time.Second
	live := newFakeEgress(t, echoBackend(t), nil)
	u, v6 := dualStack(t, live.addr())
	u.attemptDelay = delay
	start := time.Now()
	conn, err := u.Dial(context.Background(), "example.com:80")
	took := time.Since(start)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	echoOver(t, conn)
	// Walking the candidates one at a time costs at least the whole connect budget.
	if took >= connectAttempt-time.Second {
		t.Fatalf("a blackholed v6 in front of a live v4 cost %s; want about one attempt delay (%s), "+
			"well under the %s connect budget", took, delay, connectAttempt)
	}
	if took < delay/2 {
		t.Fatalf("the v4 attempt started before the attempt delay: %s", took)
	}
	u.health.mu.Lock()
	_, cooled := u.health.failedAt[v6]
	lastGood := u.health.lastGood
	u.health.mu.Unlock()
	if cooled {
		t.Fatal("an attempt cancelled because another won says nothing about its node")
	}
	if lastGood == v6 || lastGood == "" {
		t.Fatalf("the v4 that carried the stream is the sticky one: %q", lastGood)
	}
	if u.Redials() != 0 {
		t.Fatalf("no node failed, so no redial: %d", u.Redials())
	}
	// The next stream goes straight to the v4 that worked.
	start = time.Now()
	conn, err = u.Dial(context.Background(), "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	echoOver(t, conn)
	if took := time.Since(start); took >= delay {
		t.Fatalf("the sticky v4 waited for an attempt delay: %s", took)
	}
}

// A candidate that fails starts the next one at once, without waiting for the attempt delay.
func TestSurvivorRaceFailureStartsTheNextAtOnce(t *testing.T) {
	live := newFakeEgress(t, echoBackend(t), nil)
	u := &upstream{host: deadAddr(t), alternates: []string{live.addr()}, auth: "Bearer et_survivor",
		tlsConf: &tls.Config{InsecureSkipVerify: true}, attemptDelay: 10 * time.Second}
	start := time.Now()
	conn, err := u.Dial(context.Background(), "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	echoOver(t, conn)
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("a refused candidate held the next one for the attempt delay: %s", took)
	}
	if u.Redials() != 1 {
		t.Fatalf("the refused node failed, so this is a redial: %d", u.Redials())
	}
}

// Every attempt keeps its own connect budget: two dead paths cost about one budget plus one
// attempt delay together (2.1 s here), and both go to the back of the list. Run one after the
// other they cost two whole budgets (4 s) however fast the runner is, so the 3.5 s bound tells the
// two apart while leaving 1.4 s of slack for -race on a loaded runner.
func TestSurvivorRaceBudgetsOverlap(t *testing.T) {
	const budget = 2 * time.Second
	u := &upstream{host: "egress.test:443", tlsConf: &tls.Config{InsecureSkipVerify: true},
		connectTO: budget, attemptDelay: 100 * time.Millisecond,
		lookup: func(context.Context, string) ([]string, error) {
			return []string{"2001:db8::1", "192.0.2.1"}, nil
		},
		dialTCP: blackholed("[2001:db8::1]:443", "192.0.2.1:443")}
	start := time.Now()
	if conn, err := u.Dial(context.Background(), "example.com:80"); conn != nil || err == nil {
		t.Fatalf("Dial = (%v, %v), want (nil, an error)", conn, err)
	}
	if took := time.Since(start); took > 2*budget-500*time.Millisecond {
		t.Fatalf("two blackholed paths cost %s; the budgets should overlap (serial is %s)", took, 2*budget)
	}
	u.health.mu.Lock()
	defer u.health.mu.Unlock()
	if len(u.health.failedAt) != 2 {
		t.Fatalf("both timed-out paths cool down: %v", u.health.failedAt)
	}
}

// closeCount wraps a conn and counts Close.
type closeCount struct {
	net.Conn
	closed *atomic.Int32
}

func (c closeCount) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

// An attempt that connects after another has already won is closed, never leaked.
func TestSurvivorRaceClosesALateLoser(t *testing.T) {
	live := newFakeEgress(t, echoBackend(t), nil)
	slow := newScriptedNode(t, false, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	var closed atomic.Int32
	landed := make(chan struct{})
	u := &upstream{host: slow.addr(), alternates: []string{live.addr()}, auth: "Bearer et_survivor",
		tlsConf: &tls.Config{InsecureSkipVerify: true}, attemptDelay: 50 * time.Millisecond,
		dialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != slow.addr() {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			// The slow node's connect completes only after the live one has won, and ignores
			// the cancellation, as a connect already in the kernel can.
			time.Sleep(400 * time.Millisecond)
			defer close(landed)
			c, err := net.Dial(network, addr)
			if err != nil {
				return nil, err
			}
			return closeCount{c, &closed}, nil
		}}
	conn, err := u.Dial(context.Background(), "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	echoOver(t, conn)
	<-landed
	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closed.Load() != 1 {
		t.Fatal("the late connection was not closed")
	}
}

// A race winner whose TLS or CONNECT fails hands the stream to a candidate the race cancelled
// when it won: that loser goes back into the next race, is dialled again and carries the stream.
// The order is forced, not timed: the first candidate's TCP connect lands only once the second's
// has started, so the second is always a cancelled loser, whatever the runner's load.
func TestSurvivorWinnerHandshakeFailureRetriesACancelledLoser(t *testing.T) {
	// TCP up, then a hang-up before any TLS: the node is going away, so the failure is retryable.
	broken := newScriptedNode(t, false, func(c net.Conn) { _ = c.Close() })
	live := newFakeEgress(t, echoBackend(t), nil)
	liveStarted := make(chan struct{})
	var liveDials atomic.Int32
	var liveFirstErr atomic.Value
	liveFirstDone := make(chan struct{})
	u := &upstream{host: broken.addr(), alternates: []string{live.addr()}, auth: "Bearer et_survivor",
		tlsConf: &tls.Config{InsecureSkipVerify: true}, dialTO: 2 * time.Second,
		attemptDelay: 10 * time.Millisecond,
		dialTCP: func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch addr {
			case broken.addr():
				// Win the race only after the live node's attempt is in flight.
				select {
				case <-liveStarted:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			case live.addr():
				if liveDials.Add(1) == 1 {
					// First race: the connect hangs until the winner cancels it.
					close(liveStarted)
					<-ctx.Done()
					liveFirstErr.Store(ctx.Err())
					close(liveFirstDone)
					return nil, ctx.Err()
				}
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	conn, err := u.Dial(context.Background(), "example.com:80")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	echoOver(t, conn)
	if got := liveDials.Load(); got != 2 {
		t.Fatalf("the cancelled loser is dialled again after the winner failed: %d dial(s)", got)
	}
	select {
	case <-liveFirstDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the live node's first attempt never ended")
	}
	if e, _ := liveFirstErr.Load().(error); !errors.Is(e, context.Canceled) {
		t.Fatalf("the live node's first attempt ended with %v, want a cancellation by the winner", e)
	}
	if got := broken.accepted.Load(); got != 1 {
		t.Fatalf("the winner's node was asked %d time(s), want once", got)
	}
	u.health.mu.Lock()
	_, brokenCooled := u.health.failedAt[broken.addr()]
	_, liveCooled := u.health.failedAt[live.addr()]
	lastGood := u.health.lastGood
	u.health.mu.Unlock()
	if !brokenCooled {
		t.Fatal("the winner whose handshake failed goes to the back of the list")
	}
	if liveCooled {
		t.Fatal("a loser cancelled by the winner says nothing about its node")
	}
	if lastGood != live.addr() {
		t.Fatalf("the node that carried the stream is the sticky one: %q", lastGood)
	}
	if u.Redials() != 1 {
		t.Fatalf("the winner failed and another node carried the stream, so one redial: %d", u.Redials())
	}
}

func TestInterleaveFamilies(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{"2001:db8::1"}, []string{"2001:db8::1"}},
		{[]string{"2001:db8::1", "2001:db8::2", "192.0.2.1"}, []string{"2001:db8::1", "192.0.2.1", "2001:db8::2"}},
		{[]string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"},
			[]string{"192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::2"}},
		{[]string{"2001:db8::1", "2001:db8::2"}, []string{"2001:db8::1", "2001:db8::2"}},
		{[]string{"egress.example"}, []string{"egress.example"}},
	} {
		if got := interleaveFamilies(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("interleaveFamilies(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}
