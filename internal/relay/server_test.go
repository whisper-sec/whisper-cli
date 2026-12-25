// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay_test

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/relay"
)

// A relay started before its pair list exists serves, forwards nothing, says it is waiting, and picks the
// list up on a later re-read, so a unit with Restart=always never crash-loops on a missing list.
func TestServer_StartsWithoutAListAndPicksItUpLater(t *testing.T) {
	a, b := newKeys(t), newKeys(t)
	type pj struct {
		A json.RawMessage `json:"a"`
		B json.RawMessage `json:"b"`
	}
	listJSON, _ := json.Marshal(struct {
		Version int  `json:"version"`
		Pairs   []pj `json:"pairs"`
	}{1, []pj{{A: a.side(t), B: b.side(t)}}})

	loop := netip.MustParseAddr("127.0.0.1")
	priv, _ := newX25519(t)
	r, err := relay.New(relay.Config{V4Site: loop}, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pairs.json")
	var logs strings.Builder
	logCh := make(chan string, 64)
	srv := &relay.Server{Relay: r, Source: relay.FileList(path), Interval: 50 * time.Millisecond,
		Logf: func(f string, args ...any) {
			select {
			case logCh <- f:
			default:
			}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()

	time.Sleep(300 * time.Millisecond) // several re-reads with no file
	select {
	case err := <-served:
		t.Fatalf("the relay exited with no pair list: %v", err)
	default:
	}
	ok, why := srv.Healthy()
	if ok || !strings.Contains(why, "waiting for the pair list") {
		t.Fatalf("with no list, Healthy = %v, %q", ok, why)
	}
	waiting := 0
	for len(logCh) > 0 {
		l := <-logCh
		logs.WriteString(l + "\n")
		if strings.Contains(l, "no pair list") {
			waiting++
		}
	}
	if waiting != 1 {
		t.Fatalf("logged the missing list %d times over several re-reads, want once:\n%s", waiting, logs.String())
	}

	if err := os.WriteFile(path, listJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the relay to pick the list up", func() bool { ok, _ := srv.Healthy(); return ok })
	ep, err := relay.EndpointV4(loop, relay.PairTag(a.id.digest, b.id.digest))
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(ep))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(relay.NonceRequest{}.Marshal()); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("the newly listed pair's port did not answer: %v", err)
	}
	if m, err := relay.ParseControl(buf[:n]); err != nil {
		t.Fatalf("the answer is not a relay message: %v", err)
	} else if _, ok := m.(relay.NonceReply); !ok {
		t.Fatalf("the answer is a %T, want a nonce reply", m)
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatalf("Serve returned %v", err)
	}
}
