// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
)

func TestControlAwayTellsAnAbsentAPIFromAnAnswer(t *testing.T) {
	lost := func(err error) error { return &UnreachableError{URL: "https://control.example", Err: err} }
	for name, tc := range map[string]struct {
		err  error
		away bool
	}{
		"refused":                     {lost(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), true},
		"cut":                         {lost(io.EOF), true},
		"cut in the reply":            {&UnreachableError{Err: io.ErrUnexpectedEOF, reading: true}, true},
		"a TLS alert":                 {lost(&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}), false},
		"timed out":                   {lost(context.DeadlineExceeded), true},
		"reset after it was sent":     {lost(ErrNotResent), true},
		"lookup failed for now":       {lost(&net.DNSError{IsTemporary: true}), true},
		"wrapped":                     {fmt.Errorf("list: %w", lost(io.EOF)), true},
		"no such name":                {lost(&net.DNSError{IsNotFound: true}), false},
		"a certificate that is wrong": {lost(&tls.CertificateVerificationError{Err: errors.New("x509")}), false},
		"the person stopped it":       {lost(context.Canceled), false},
		"a problem made here":         {&ProblemError{Status: 504}, false},
		"a failure outside of a call": {io.EOF, false},
		"a test that dialled outside": {lost(ErrTestNetworkRefused), false},
	} {
		if _, away := ControlAway(tc.err); away != tc.away {
			t.Errorf("%s: away = %v, want %v", name, away, tc.away)
		}
	}
}

func TestControlAwayReadsTheStatusTheAPISent(t *testing.T) {
	for status, want := range map[int]bool{400: false, 401: false, 403: false, 409: false, 429: false, 500: false, 502: true, 503: true, 504: true} {
		for _, body := range []string{"<html>no</html>", `{"ok":false,"error":{"title":"X","detail":"y"}}`} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
			}))
			c := New(Config{ControlURL: srv.URL, Cred: Credential{Value: "whisper_live_test"}, HTTPClient: srv.Client()})
			env, err := c.Agents(t.Context(), "list", nil)
			srv.Close()
			if err != nil || env.Err == nil {
				t.Fatalf("%d: %v", status, err)
			}
			if _, away := ControlAway(env.Err); away != want {
				t.Errorf("%d %s: away = %v, want %v", status, body, away, want)
			}
		}
	}
}

func TestNeverSentIsOnlyADialThatFailed(t *testing.T) {
	if !NeverSent(&UnreachableError{Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}) {
		t.Error("a refused connection carried nothing")
	}
	for _, err := range []error{io.EOF, context.DeadlineExceeded, &net.OpError{Op: "read", Err: syscall.ECONNRESET}} {
		if NeverSent(&UnreachableError{Err: err}) || !MayHaveArrived(&UnreachableError{Err: err}) {
			t.Errorf("%v may have been read by the server", err)
		}
	}
	if MayHaveArrived(&UnreachableError{Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}) || MayHaveArrived(&ProblemError{Status: 400}) {
		t.Error("a refused connection and a refusal changed nothing")
	}
}
