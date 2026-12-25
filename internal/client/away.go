// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
)

// UnreachableError is a control call that got no complete answer: the connection was refused, cut
// or timed out. It reads exactly as the plain error it replaces.
type UnreachableError struct {
	URL string
	Err error
	// reading is true when the reply had begun and broke off.
	reading bool
}

func (e *UnreachableError) Error() string {
	if e.reading {
		return fmt.Sprintf("reading control-plane reply: %v", e.Err)
	}
	return fmt.Sprintf("control plane unreachable at %s: %v", e.URL, e.Err)
}

func (e *UnreachableError) Unwrap() error { return e.Err }

// ControlURL is the address the control calls go to.
func (c *Client) ControlURL() string { return c.controlURL }

// ControlAway reports whether err says the control API is away for now, as it is while its server
// restarts, and why in a few words: it refused the connection, did not answer or cut the reply off,
// or it answered 502, 503 or 504. Everything else is an answer, or a fault here that waiting does
// not cure (a certificate that does not verify, a name that does not exist), and reports false.
//
// A status counts only on a problem the control API itself sent: the problems this program makes
// for its own failures (an egress check, say) borrow the same numbers.
func ControlAway(err error) (why string, away bool) {
	if pe, ok := AsProblem(err); ok {
		return pe.away, pe.away != ""
	}
	var ue *UnreachableError
	if !errors.As(err, &ue) || errors.Is(err, context.Canceled) {
		return "", false
	}
	var dns *net.DNSError
	var op *net.OpError
	var ne net.Error
	switch {
	case errors.Is(err, ErrTestNetworkRefused):
		return "", false
	case errors.As(err, &dns):
		if dns.IsNotFound {
			return "", false
		}
		return "its name could not be looked up", true
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused", true
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "no answer in time", true
	case errors.As(err, &op) && (op.Op == "dial" || op.Op == "proxyconnect"):
		return "no connection", true
	case op != nil && op.Op != "read" && op.Op != "write":
		return "", false // a TLS alert: the other side answered, with a refusal
	case op != nil, ue.reading, errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, ErrNotResent),
		strings.Contains(err.Error(), "http2: "), strings.Contains(err.Error(), "server closed idle connection"):
		return "the connection was cut", true
	}
	return "", false
}

// NeverSent reports whether a control call failed before any byte of it was sent, so the server
// cannot have acted on it. Anything less certain reports false.
func NeverSent(err error) bool {
	var ue *UnreachableError
	if !errors.As(err, &ue) {
		return false
	}
	var dns *net.DNSError
	var op *net.OpError
	return errors.As(err, &dns) || (errors.As(err, &op) && (op.Op == "dial" || op.Op == "proxyconnect"))
}

// MayHaveArrived reports whether a control call that got no usable answer may still have been
// carried out: it was sent, or it may have been, and what came back does not say.
func MayHaveArrived(err error) bool {
	if pe, ok := AsProblem(err); ok {
		return pe.away != ""
	}
	var ue *UnreachableError
	return errors.As(err, &ue) && !NeverSent(err)
}

// markControl notes on a reply's problem that the control API sent it with a 502, 503 or 504.
func markControl(env *Envelope, httpStatus int) {
	if env == nil || env.Err == nil {
		return
	}
	for _, s := range []int{httpStatus, env.Err.Status} {
		switch s {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			env.Err.away = fmt.Sprintf("it answered %d", s)
			return
		}
	}
}

// MarkAway makes a problem that sums up several failed tries count as an absent control API, for
// the reason ControlAway gave.
func MarkAway(pe *ProblemError, why string) *ProblemError {
	pe.away = why
	return pe
}
