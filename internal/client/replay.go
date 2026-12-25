// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
)

// The HTTP/2 transport resends a request on its own after some stream errors, and it does not ask whether
// the request may be resent: net/http's isReplayable, the rule its HTTP/1 path follows, is never consulted
// by its HTTP/2 transport (shouldRetryRequest and canRetryError in net/http/internal/http2). Two of those
// errors are safe, because the server never processed the stream: a GOAWAY above its last stream id, and
// REFUSED_STREAM. A PROTOCOL_ERROR reset from the peer (golang/go) is not: it can arrive after the
// server dispatched the request. Up to Go 1.26 the transport resent that one too, with no cap until the
// client's timeout, so a front proxy that reset a register's stream after handing it on would see that
// register again and again. Go 1.27 returns that reset to the caller instead.
//
// replayGuard closes that path for every request net/http itself would not replay: a body the server may
// already have read is never handed back for a second send over HTTP/2, and a PROTOCOL_ERROR reset the
// transport itself returns is reported the same way. The caller sees one clear error instead, and decides
// for itself whether to send the write again. A read cannot apply anything, so the guard itself sends it
// once more after such a reset (sendRead). Everything else is untouched: a request that is replayable
// by net/http's own rule (a GET, or a POST carrying the canonical Idempotency-Key header) keeps every
// transport retry, and so does a whisper.agents read (readOnlyOp), which Agents marks as safe to resend;
// an HTTP/2 resend before any of the body was read still happens, since nothing reached the server; and
// an HTTP/1 rewind is left alone, because that path already resends a non-replayable request only when
// nothing was written.

// ErrNotResent is wrapped by the error a control call returns when an HTTP/2 stream was reset after the
// server may already have processed the request, and the request was not sent again.
var ErrNotResent = errors.New("the connection reset the request after it was sent, so the server may" +
	" already have applied it; it was not sent again: check the result, or run the command again")

// ErrReadReset is wrapped by the error a read returns when its HTTP/2 stream was reset, the client sent it
// once more on a new connection, and that stream was reset too.
var ErrReadReset = errors.New("the server reset the connection twice while answering a read; nothing was" +
	" changed: try again in a moment")

// replayGuard wraps the control client's transport (see New).
type replayGuard struct {
	base http.RoundTripper
}

// guardReplays returns hc with its transport wrapped in a replayGuard. It never modifies hc, which may
// be a client the caller shares (a test's srv.Client(), for one).
func guardReplays(hc *http.Client) *http.Client {
	if _, done := hc.Transport.(*replayGuard); done {
		return hc
	}
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	guarded := *hc
	guarded.Transport = &replayGuard{base: base}
	return &guarded
}

// RoundTrip sends req through the wrapped transport. A read goes through sendRead. Any other request
// net/http would replay, or one without a body to resend, passes straight through.
func (g *replayGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if isRead(req) {
		return g.sendRead(req)
	}
	if req.Body == nil || req.Body == http.NoBody || req.GetBody == nil || replayable(req) {
		return g.base.RoundTrip(req)
	}
	s := &sendState{getBody: req.GetBody}
	// WithContext copies req, so the caller's request is never modified (the RoundTripper contract).
	out := req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: s.gotConn}))
	out.Body = &trackedBody{ReadCloser: req.Body, read: &s.read}
	out.GetBody = s.rewind
	resp, err := g.base.RoundTrip(out)
	if err != nil && s.read.Load() && !errors.Is(err, ErrNotResent) && protocolErrorReset(err) {
		return nil, fmt.Errorf("%w (%w)", ErrNotResent, err)
	}
	return resp, err
}

// isRead reports whether req changes nothing on the server: a GET or a HEAD, or a request Agents marked
// with withReplayOK because its op is on the read allowlist. It is narrower than replayable on purpose: an
// Idempotency-Key makes a write safe for net/http to replay, not a read.
func isRead(req *http.Request) bool {
	if ok, _ := req.Context().Value(replayOKKey{}).(bool); ok {
		return true
	}
	return req.Method == "" || req.Method == http.MethodGet || req.Method == http.MethodHead
}

// sendRead sends a read and, when the peer resets its stream with PROTOCOL_ERROR, sends it once more. Go's
// transport did that itself up to 1.26, without a limit. The reset retires the connection it came on
// (SetDoNotReuse in net/http/internal/http2), so the second send does not go back to it. A second reset is
// returned as ErrReadReset, never a third send.
func (g *replayGuard) sendRead(req *http.Request) (*http.Response, error) {
	resp, err := g.base.RoundTrip(req)
	if err == nil || !protocolErrorReset(err) || req.Context().Err() != nil {
		return resp, err
	}
	again := req.WithContext(req.Context()) // a copy: the caller's request is never modified
	if req.Body != nil && req.Body != http.NoBody {
		if req.GetBody == nil {
			return nil, err // the body is spent and cannot be had again
		}
		body, berr := req.GetBody()
		if berr != nil {
			return nil, err
		}
		again.Body = body
	}
	resp, err = g.base.RoundTrip(again)
	if err != nil && protocolErrorReset(err) {
		return nil, fmt.Errorf("%w (%w)", ErrReadReset, err)
	}
	return resp, err
}

// h2StreamError mirrors net/http's internal HTTP/2 stream error, which converts itself through errors.As
// to any struct with the same fields. It saves the client a dependency on golang.org/x/net/http2.
type h2StreamError struct {
	StreamID uint32
	Code     uint32
	Cause    error
}

func (e h2StreamError) Error() string {
	return fmt.Sprintf("stream error: stream ID %d; code %d", e.StreamID, e.Code)
}

// h2ProtocolError is the PROTOCOL_ERROR code (RFC 9113 section 7).
const h2ProtocolError = 0x1

// protocolErrorReset reports whether err is an HTTP/2 stream that ended with PROTOCOL_ERROR.
func protocolErrorReset(err error) bool {
	var se h2StreamError
	return errors.As(err, &se) && se.Code == h2ProtocolError
}

// replayable is net/http's own Request.isReplayable for a request with a body and GetBody: an idempotent
// method, or the canonical Idempotency-Key / X-Idempotency-Key header (an exact map lookup, as there).
// It also holds for a request whose context a caller marked with withReplayOK, because it is a read.
func replayable(req *http.Request) bool {
	if ok, _ := req.Context().Value(replayOKKey{}).(bool); ok {
		return true
	}
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	_, k := req.Header["Idempotency-Key"]
	_, xk := req.Header["X-Idempotency-Key"]
	return k || xk
}

// replayOKKey marks a context whose request the caller knows to be a read.
type replayOKKey struct{}

// withReplayOK returns ctx marked so the guard lets the transport resend the request after any reset.
// Only a caller that knows the request changes nothing on the server may use it.
func withReplayOK(ctx context.Context) context.Context {
	return context.WithValue(ctx, replayOKKey{}, true)
}

// readOnlyOps are the whisper.agents ops the control plane treats as reads: each one only reports state,
// so resending it after a reset (a GOAWAY, a REFUSED_STREAM or a PROTOCOL_ERROR) cannot apply anything
// twice. It is an explicit allowlist. An op whose sub-ops are mixed (policy, domain, alert, and the like)
// is not on it, and neither is raw Cypher sent through Query, since that text can carry a write. The same
// list decides which ops carry no Idempotency-Key (writeIdempotencyKey): every other op is treated as a
// write and carries one, since a key on a read is harmless and a write without one is the double apply
// that key exists to prevent.
var readOnlyOps = map[string]bool{
	"list":    true,
	"logs":    true,
	"lookups": true,
	"history": true,
	"agent":   true,
	"trace":   true,
}

// readOnlyOp reports whether op is on the read allowlist, spelt as the control plane reads it (trimmed,
// in any case).
func readOnlyOp(op string) bool {
	return readOnlyOps[strings.ToLower(strings.TrimSpace(op))]
}

// sendState is what one guarded round trip knows: whether any of the body was read, and whether the
// last connection the transport picked for it speaks HTTP/2.
type sendState struct {
	getBody func() (io.ReadCloser, error)
	read    atomic.Bool
	h2      atomic.Bool
}

// gotConn records the protocol of the connection each attempt runs on. HTTP/2 is only ever negotiated
// over TLS by this client (ALPN "h2"); it never enables cleartext HTTP/2.
func (s *sendState) gotConn(info httptrace.GotConnInfo) {
	h2 := false
	if c, ok := info.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		h2 = c.ConnectionState().NegotiatedProtocol == "h2"
	}
	s.h2.Store(h2)
}

// rewind is the GetBody the transport sees. It hands back a fresh body unless the attempt ran over
// HTTP/2 and the body was already read, in which case the server may have the whole request.
func (s *sendState) rewind() (io.ReadCloser, error) {
	if s.read.Load() && s.h2.Load() {
		return nil, ErrNotResent
	}
	body, err := s.getBody()
	if err != nil {
		return nil, err
	}
	s.read.Store(false)
	return &trackedBody{ReadCloser: body, read: &s.read}, nil
}

// trackedBody notes the first read of a request body.
type trackedBody struct {
	io.ReadCloser
	read *atomic.Bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	b.read.Store(true)
	return b.ReadCloser.Read(p)
}
