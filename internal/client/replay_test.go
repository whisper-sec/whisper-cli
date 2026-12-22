// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The HTTP/2 transport must never resend a control write the server may already have processed: a
// PROTOCOL_ERROR reset after the request was read is answered with an error, not a resend.

// h2ResetServer is an HTTP/2 server that reads every request to its end, records it, and then rejects
// the stream: by default with a PROTOCOL_ERROR reset, a front proxy that dispatched the request and then
// rejected the stream. It speaks the frames itself, since net/http's own server never sends that reset.
type h2ResetServer struct {
	srv    *httptest.Server
	reject func(fr *http2.Framer, id uint32) error // how a stream is answered once it was read in full
	mu     sync.Mutex
	reqs   []string // the body of each request the server saw in full, in order
	seen   chan struct{}
}

// The ways a server rejects a stream that the HTTP/2 transport retries on its own.
var (
	rejectProtocolError = func(fr *http2.Framer, id uint32) error { return fr.WriteRSTStream(id, http2.ErrCodeProtocol) }
	rejectRefusedStream = func(fr *http2.Framer, id uint32) error { return fr.WriteRSTStream(id, http2.ErrCodeRefusedStream) }
	// A graceful GOAWAY whose last stream id is below the request's: the client takes the stream as
	// never processed and sends it again on a new connection.
	rejectGoAway = func(fr *http2.Framer, _ uint32) error { return fr.WriteGoAway(0, http2.ErrCodeNo, nil) }
)

func newH2ResetServer(t *testing.T) *h2ResetServer {
	return newH2RejectServer(t, rejectProtocolError)
}

func newH2RejectServer(t *testing.T, reject func(fr *http2.Framer, id uint32) error) *h2ResetServer {
	t.Helper()
	s := &h2ResetServer{reject: reject, seen: make(chan struct{}, 64)}
	s.srv = httptest.NewUnstartedServer(http.NotFoundHandler())
	s.srv.EnableHTTP2 = true
	// A TLSNextProto entry for h2 takes the connection after the ALPN handshake, in place of net/http's
	// own HTTP/2 server.
	s.srv.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		"h2": func(_ *http.Server, c *tls.Conn, _ http.Handler) { s.serve(c) },
	}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

func (s *h2ResetServer) serve(c *tls.Conn) {
	defer c.Close()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if fr.WriteSettings() != nil {
		return
	}
	bodies := map[uint32][]byte{}
	done := func(id uint32) error {
		s.mu.Lock()
		s.reqs = append(s.reqs, string(bodies[id]))
		s.mu.Unlock()
		delete(bodies, id)
		// Never block: a client in a resend loop can outrun the reader, and requests() holds the count.
		select {
		case s.seen <- struct{}{}:
		default:
		}
		return s.reject(fr, id)
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				err = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				err = fr.WritePing(true, f.Data)
			}
		case *http2.MetaHeadersFrame:
			bodies[f.StreamID] = []byte{}
			if f.StreamEnded() {
				err = done(f.StreamID)
			}
		case *http2.DataFrame:
			bodies[f.StreamID] = append(bodies[f.StreamID], f.Data()...)
			if f.StreamEnded() {
				err = done(f.StreamID)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *h2ResetServer) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

// waitSeen waits until the server has seen n requests in full, and reports whether it did in time.
func (s *h2ResetServer) waitSeen(n int, within time.Duration) bool {
	deadline := time.After(within)
	for i := 0; i < n; i++ {
		select {
		case <-s.seen:
		case <-deadline:
			return false
		}
	}
	return true
}

func (s *h2ResetServer) client() *Client {
	return New(Config{ControlURL: s.srv.URL, HTTPClient: s.srv.Client(), Cred: Credential{Value: "k", Source: SourceFlag}})
}

// The harness itself: without the guard, the HTTP/2 transport does resend the reset POST. Without this
// the tests below could pass against a server that never triggers the retry at all.
func TestH2Reset_UnguardedTransportResendsThePost(t *testing.T) {
	s := newH2ResetServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.srv.URL, strings.NewReader(`{"query":"write"}`))
		resp, err := s.srv.Client().Do(req)
		if err == nil {
			resp.Body.Close()
		}
		errc <- err
	}()
	if !s.waitSeen(2, 8*time.Second) {
		t.Fatalf("the bare HTTP/2 transport sent the POST %d time(s), want a resend after the PROTOCOL_ERROR reset",
			len(s.requests()))
	}
	cancel()
	<-errc
}

// The acceptance test: a control write reset with PROTOCOL_ERROR after the server read it reaches the
// server once, and the caller gets an error that says it was not resent.
func TestQuery_H2ProtocolErrorResetIsNotResent(t *testing.T) {
	s := newH2ResetServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	env, err := s.client().Query(ctx, "CALL whisper.agents({op:'register', args:{name:'bot'}})")
	if err == nil {
		t.Fatalf("Query succeeded (env=%+v), want the reset reported", env)
	}
	if !errors.Is(err, ErrNotResent) {
		t.Fatalf("err = %v, want it to wrap ErrNotResent", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("Query returned only when its context ended (%v): the transport kept resending", ctx.Err())
	}
	if got := s.requests(); len(got) != 1 {
		t.Fatalf("the server saw the write %d times, want once: %q", len(got), got)
	}
}

// Over HTTP/2, a register whose stream is reset after the node dispatched it is applied once, whatever
// the transport would do. The HTTP/1 retry path is covered on its own.
func TestAgents_H2ResetRegisterAppliesOnce(t *testing.T) {
	s := newH2ResetServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.client().Agents(ctx, "register", map[string]any{"name": "bot"}); !errors.Is(err, ErrNotResent) {
		t.Fatalf("register err = %v, want ErrNotResent", err)
	}
	got := s.requests()
	if len(got) != 1 || !strings.Contains(got[0], "register") {
		t.Fatalf("the node saw %q, want one register", got)
	}
}

// The guard is narrow: a request net/http itself treats as replayable keeps the transport's retry.
func TestH2Reset_ReplayableRequestsKeepTheTransportRetry(t *testing.T) {
	cases := map[string]func(ctx context.Context, url string) *http.Request{
		"GET": func(ctx context.Context, url string) *http.Request {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			return req
		},
		"POST with the canonical Idempotency-Key": func(ctx context.Context, url string) *http.Request {
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(`{}`))
			req.Header.Set("Idempotency-Key", "0123456789abcdef0123456789abcdef")
			return req
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			s := newH2ResetServer(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			errc := make(chan error, 1)
			go func() {
				resp, err := s.client().http.Do(mk(ctx, s.srv.URL))
				if err == nil {
					resp.Body.Close()
				}
				errc <- err
			}()
			if !s.waitSeen(2, 8*time.Second) {
				t.Fatalf("sent %d time(s), want the transport's own resend kept", len(s.requests()))
			}
			cancel()
			<-errc
		})
	}
}

// A whisper.agents read keeps the transport's resend after each kind of reset the HTTP/2 transport
// retries, and a write sent the same way does not: the read changes nothing, so sending it again is safe.
func TestAgents_H2ResetResendsAReadButNotAWrite(t *testing.T) {
	rejects := map[string]func(fr *http2.Framer, id uint32) error{
		"GOAWAY":         rejectGoAway,
		"REFUSED_STREAM": rejectRefusedStream,
		"PROTOCOL_ERROR": rejectProtocolError,
	}
	for name, reject := range rejects {
		t.Run(name+"/read is resent", func(t *testing.T) {
			s := newH2RejectServer(t, reject)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			errc := make(chan error, 1)
			go func() {
				_, err := s.client().Agents(ctx, "list", nil)
				errc <- err
			}()
			if !s.waitSeen(2, 8*time.Second) {
				cancel()
				err := <-errc
				t.Fatalf("the list was sent %d time(s) (err=%v), want the transport's resend kept", len(s.requests()), err)
			}
			cancel()
			if err := <-errc; errors.Is(err, ErrNotResent) {
				t.Fatalf("a read was refused a resend: %v", err)
			}
			for _, got := range s.requests() {
				if !strings.Contains(got, "list") {
					t.Fatalf("the server saw %q, want only the list", got)
				}
			}
		})
		t.Run(name+"/write is not resent", func(t *testing.T) {
			s := newH2RejectServer(t, reject)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := s.client().Agents(ctx, "register", map[string]any{"name": "bot"}); !errors.Is(err, ErrNotResent) {
				t.Fatalf("register err = %v, want ErrNotResent", err)
			}
			if got := s.requests(); len(got) != 1 || !strings.Contains(got[0], "register") {
				t.Fatalf("the server saw %q, want one register", got)
			}
		})
	}
}

// Raw Cypher stays guarded even when its text reads like a read: the client cannot tell what a query does,
// so only Agents, which knows the op, marks a request as safe to resend.
func TestQuery_RawCypherReadStaysGuarded(t *testing.T) {
	s := newH2RejectServer(t, rejectRefusedStream)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.client().Query(ctx, "CALL whisper.agents({op:'list'})"); !errors.Is(err, ErrNotResent) {
		t.Fatalf("raw Query err = %v, want ErrNotResent", err)
	}
	if got := s.requests(); len(got) != 1 {
		t.Fatalf("the server saw the query %d times, want once: %q", len(got), got)
	}
}

// A flow run goes out through the guarded SSE client, so it is not resent after a reset either.
func TestRunFlow_H2ResetIsNotResent(t *testing.T) {
	s := newH2ResetServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := s.client().RunFlow(ctx, s.srv.URL, "a-flow", "example.com", nil, func(FlowEvent) {})
	if !errors.Is(err, ErrNotResent) {
		t.Fatalf("RunFlow err = %v, want ErrNotResent", err)
	}
	if got := s.requests(); len(got) != 1 {
		t.Fatalf("the server saw the flow run %d times, want once: %q", len(got), got)
	}
}

func TestReadOnlyOp_Allowlist(t *testing.T) {
	for _, op := range []string{"list", "logs", "lookups", "history", "agent", "trace", " LIST ", "Logs"} {
		if !readOnlyOp(op) {
			t.Errorf("readOnlyOp(%q) = false, want a read", op)
		}
	}
	for _, op := range []string{"register", "connect", "disconnect", "identity", "host", "policy", "domain",
		"firewall", "token", "revoke", "resolver", "partner", "task", "alert", "detect", "", "lis", "list2"} {
		if readOnlyOp(op) {
			t.Errorf("readOnlyOp(%q) = true, want it guarded", op)
		}
	}
}

func TestReplayable_HonoursTheReadMarker(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://example.invalid/", strings.NewReader("x"))
	if replayable(req) {
		t.Fatal("an unmarked POST is replayable")
	}
	if !replayable(req.WithContext(withReplayOK(context.Background()))) {
		t.Fatal("a POST marked as a read is not replayable")
	}
}

// A guarded control call over HTTP/1 still works end to end.
func TestQuery_HTTP1ThroughTheGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "list") {
			http.Error(w, "body lost", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"status":200,"result":{}}`)
	}))
	defer srv.Close()
	c := New(Config{ControlURL: srv.URL, HTTPClient: srv.Client(), Cred: Credential{Value: "k", Source: SourceFlag}})
	env, err := c.Query(context.Background(), "CALL whisper.agents({op:'list'})")
	if err != nil || env == nil || !env.Ok {
		t.Fatalf("env=%+v err=%v", env, err)
	}
}

// protoConn is a connection that reports a negotiated ALPN protocol, for the rewind rule below.
type protoConn struct {
	net.Conn
	proto string
}

func (c protoConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{NegotiatedProtocol: c.proto}
}

func newSendState(body string) *sendState {
	return &sendState{getBody: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }}
}

func readRewound(t *testing.T, s *sendState) (string, error) {
	t.Helper()
	rc, err := s.rewind()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	return string(b), nil
}

func TestRewind_Rules(t *testing.T) {
	cases := []struct {
		name    string
		proto   string // "" is a plain connection
		read    bool
		refused bool
	}{
		{"h2, nothing read: the server cannot have it", "h2", false, false},
		{"h2, body read: the server may have it", "h2", true, true},
		{"http/1.1, body read: net/http rewinds only when nothing was written", "http/1.1", true, false},
		{"plain connection, body read", "", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSendState(`{"query":"x"}`)
			var conn net.Conn = protoConn{proto: tc.proto}
			if tc.proto == "" {
				conn = &net.TCPConn{}
			}
			s.gotConn(httptrace.GotConnInfo{Conn: conn})
			s.read.Store(tc.read)
			got, err := readRewound(t, s)
			if tc.refused {
				if !errors.Is(err, ErrNotResent) {
					t.Fatalf("rewind err = %v, want ErrNotResent", err)
				}
				return
			}
			if err != nil || got != `{"query":"x"}` {
				t.Fatalf("rewind = %q, %v; want the whole body again", got, err)
			}
		})
	}
}

// A rewound body is tracked too: once the resend reads it, a later reset over HTTP/2 is refused.
func TestRewind_TracksTheResentBody(t *testing.T) {
	s := newSendState("abc")
	s.gotConn(httptrace.GotConnInfo{Conn: protoConn{proto: "h2"}})
	rc, err := s.rewind()
	if err != nil {
		t.Fatal(err)
	}
	if s.read.Load() {
		t.Fatal("a fresh body counts as read before anything read it")
	}
	_, _ = io.ReadAll(rc)
	if _, err := s.rewind(); !errors.Is(err, ErrNotResent) {
		t.Fatalf("second rewind err = %v, want ErrNotResent", err)
	}
}

func TestRewind_PassesGetBodyErrorsThrough(t *testing.T) {
	boom := errors.New("boom")
	s := &sendState{getBody: func() (io.ReadCloser, error) { return nil, boom }}
	if _, err := s.rewind(); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the GetBody error", err)
	}
}

func TestReplayable_MatchesNetHTTP(t *testing.T) {
	mk := func(method string, hdr map[string]string) *http.Request {
		req, _ := http.NewRequest(method, "https://example.invalid/", strings.NewReader("x"))
		for k, v := range hdr {
			req.Header[k] = []string{v}
		}
		return req
	}
	cases := []struct {
		req  *http.Request
		want bool
	}{
		{mk(http.MethodGet, nil), true},
		{mk(http.MethodHead, nil), true},
		{mk(http.MethodOptions, nil), true},
		{mk(http.MethodTrace, nil), true},
		{mk(http.MethodPost, nil), false},
		{mk(http.MethodPut, nil), false},
		{mk(http.MethodPost, map[string]string{"Idempotency-Key": "k"}), true},
		{mk(http.MethodPost, map[string]string{"X-Idempotency-Key": "k"}), true},
		// The lower-case spelling the control client uses is, as in net/http, not a replay licence.
		{mk(http.MethodPost, map[string]string{"idempotency-key": "k"}), false},
	}
	for i, tc := range cases {
		if got := replayable(tc.req); got != tc.want {
			t.Errorf("case %d (%s %v): replayable = %v, want %v", i, tc.req.Method, tc.req.Header, got, tc.want)
		}
	}
}

func TestGuardReplays_WrapsACopyOnce(t *testing.T) {
	base := &http.Transport{}
	hc := &http.Client{Transport: base, Timeout: 7 * time.Second}
	g := guardReplays(hc)
	if hc.Transport != base {
		t.Fatal("guardReplays modified the caller's client")
	}
	rg, ok := g.Transport.(*replayGuard)
	if !ok || rg.base != base || g.Timeout != 7*time.Second {
		t.Fatalf("guarded client = %+v, want the same client over a replayGuard", g)
	}
	if again := guardReplays(g); again != g {
		t.Fatal("a guarded client was wrapped a second time")
	}
	if d := guardReplays(&http.Client{}); d.Transport.(*replayGuard).base != http.DefaultTransport {
		t.Fatal("a client with no transport is not guarded over http.DefaultTransport")
	}
	if _, ok := New(Config{}).http.Transport.(*replayGuard); !ok {
		t.Fatal("the default control client is not guarded")
	}
}

// RoundTrip leaves the caller's request as it was (the RoundTripper contract).
func TestReplayGuard_DoesNotModifyTheRequest(t *testing.T) {
	var sawGetBody bool
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sawGetBody = r.GetBody != nil
		_, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: 204, Body: http.NoBody, Request: r}, nil
	})
	req, _ := http.NewRequest(http.MethodPost, "https://example.invalid/", strings.NewReader("x"))
	body := req.Body
	resp, err := (&replayGuard{base: rt}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if req.Body != body || req.GetBody == nil || req.Context() != context.Background() || !sawGetBody {
		t.Fatal("RoundTrip modified the caller's request, or hid GetBody from the transport")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
