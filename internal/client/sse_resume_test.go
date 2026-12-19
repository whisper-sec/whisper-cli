// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The id: field is the resume cursor. ReadSSEWithID reports it, including from an
// id-only block, and ignores one carrying NUL as the SSE spec says.
func TestReadSSEWithIDReportsTheCursor(t *testing.T) {
	stream := "id:ns1:1:aa:0\n:hb\n\n" +
		"event:dns\nid:ns1:1:aa:1\ndata:{\"kind\":\"dns\",\"qname\":\"a.test\"}\n\n" +
		"event:gap\nid:ns1:1:aa:9\ndata:{\"origin\":\"ns1\",\"epoch\":1,\"from\":2,\"to\":9}\n\n" +
		"id:bad\x00id\n\n"
	var ids []string
	var kinds []string
	err := ReadSSEWithID(context.Background(), strings.NewReader(stream),
		func(e MonitorEvent) { kinds = append(kinds, e.Kind) },
		func(id string) { ids = append(ids, id) })
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ns1:1:aa:0", "ns1:1:aa:1", "ns1:1:aa:9"}; fmt.Sprint(ids) != fmt.Sprint(want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
	if !strings.Contains(fmt.Sprint(kinds), KindGap) {
		t.Fatalf("the gap notice must reach the caller, got kinds %v", kinds)
	}
}

// A reconnect sends the last id back as Last-Event-ID, and a first connect sends none.
func TestStreamMonitorResumesWithLastEventID(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Last-Event-ID"))
		n := len(seen)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event:dns\nid:ns1:5:aa:%d,ns2:6:aa:2\ndata:{\"kind\":\"dns\"}\n\n", n*10)
	}))
	defer srv.Close()
	c := New(Config{MonitorURL: srv.URL, Cred: Credential{Value: "k"}, HTTPClient: srv.Client()})
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := c.StreamMonitor(ctx, "", func(MonitorEvent) {}); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "" || seen[1] != "ns1:5:aa:10,ns2:6:aa:2" {
		t.Fatalf("Last-Event-ID per connect = %q", seen)
	}
	if c.LastEventID() != "ns1:5:aa:20,ns2:6:aa:2" {
		t.Fatalf("cursor after the second stream = %q", c.LastEventID())
	}
}

// StreamMonitorAt is the per-node follow: one runs on each node at once, so it
// neither sends the client's cursor nor moves it, and the rotating stream's resume
// position survives a follow on the same client.
func TestStreamMonitorAtLeavesTheCursorAlone(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Last-Event-ID"))
		n := len(seen)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event:dns\nid:ns1:5:aa:%d\ndata:{\"kind\":\"dns\"}\n\n", n)
	}))
	defer srv.Close()
	c := New(Config{MonitorURL: srv.URL, Cred: Credential{Value: "k"}, HTTPClient: srv.Client()})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.StreamMonitor(ctx, "", func(MonitorEvent) {}); err != nil {
		t.Fatal(err)
	}
	got := 0
	if err := c.StreamMonitorAt(ctx, srv.URL, "", []string{"lookups"}, func(MonitorEvent) { got++ }); err != nil {
		t.Fatal(err)
	}
	if err := c.StreamMonitor(ctx, "", func(MonitorEvent) {}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got != 1 {
		t.Fatalf("StreamMonitorAt emitted %d events, want 1", got)
	}
	if len(seen) != 3 || seen[0] != "" || seen[1] != "" || seen[2] != "ns1:5:aa:1" {
		t.Fatalf("Last-Event-ID per connect = %q", seen)
	}
	if c.LastEventID() != "ns1:5:aa:3" {
		t.Fatalf("cursor after the rotating stream = %q", c.LastEventID())
	}
}
