// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/egress"
)

const checkedAddr = "2a04:2a01::7" // agent block: the check refuses any other source

// slowEgress is a local proxy whose egress is ready only after wait; nobody waits longer than the request.
func slowEgress(t *testing.T, wait time.Duration) *egressSession {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(wait):
			_, _ = io.WriteString(w, `{"ip":"`+checkedAddr+`"}`)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	return &egressSession{endpoint: srv.URL, addr: checkedAddr, tier: tierSocks5}
}

func echoClient() *client.Client {
	return client.New(client.Config{EchoURL: "http://echo.invalid/egress-ip"})
}

// givenOnTheCommandLine reads args the way the real root command does.
func givenOnTheCommandLine(t *testing.T, args ...string) {
	t.Helper()
	savedGiven, saved := timeoutGiven, g
	t.Cleanup(func() { timeoutGiven, g = savedGiven, saved })
	if err := NewRootCommand().PersistentFlags().Parse(args); err != nil {
		t.Fatal(err)
	}
}

// commandContext is a command's context that has short left.
func commandContext(t *testing.T, life context.Context, short time.Duration) context.Context {
	t.Helper()
	cx, cancel := context.WithTimeout(life, short)
	t.Cleanup(cancel)
	return cx
}

func TestTheCheckOfANewSessionWaitsAsLongAsItsProxy(t *testing.T) {
	const short, ready = 200 * time.Millisecond, time.Second
	for _, c := range []struct {
		name, tier string
		args       []string
		verified   bool
	}{
		{"the egress tier", tierSocks5, nil, true},
		{"the routed tier keeps the command's time", tierWireGuard, nil, false},
		{"--timeout is kept", tierSocks5, []string{"--timeout", "30s"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			givenOnTheCommandLine(t, c.args...)
			s := slowEgress(t, ready)
			s.tier = c.tier
			err := verifyEgressLive(commandContext(t, withCommandLife(context.Background()), short), echoClient(), s)
			if (err == nil) != c.verified || s.verified != c.verified {
				t.Errorf("verified %v, error %v; want verified %v", s.verified, err, c.verified)
			}
		})
	}
	if egressCheckLimit <= egress.DoorBudget {
		t.Errorf("the check waits %s, less than the proxy it waits for (%s)", egressCheckLimit, egress.DoorBudget)
	}
}

// A daemon asked to stop does not sit out the check, also when the call's own time is long over.
func TestAStopEndsTheCheckAtOnce(t *testing.T) {
	givenOnTheCommandLine(t)
	stop := make(chan struct{})
	cx, cancel := ctxUntilStop(stop)
	defer cancel()
	short := commandContext(t, cx, 100*time.Millisecond)
	go func() {
		time.Sleep(500 * time.Millisecond)
		close(stop)
	}()
	s, ended := slowEgress(t, time.Minute), make(chan error, 1)
	go func() { ended <- verifyEgressLive(short, echoClient(), s) }()
	select {
	case err := <-ended:
		if err == nil {
			t.Error("a stopped check verified a session")
		}
		if !stopAsked(stop) {
			t.Error("the check ended with the call's time, before the stop")
		}
	case <-time.After(20 * time.Second):
		t.Error("the stop did not end the check")
	}
}
