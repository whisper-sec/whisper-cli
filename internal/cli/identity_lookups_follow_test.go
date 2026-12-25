// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

var followAddr = netip.MustParseAddr("2a04:2a01:9::abcd")

// followBase is a recent time in ms: the follow only shows checks newer than its memory.
var followBase = time.Now().UnixMilli()

// followCollect gathers the follower's events behind a lock, for the test to wait on.
type followCollect struct {
	mu  sync.Mutex
	evs []whoCheckedEvent
}

func (c *followCollect) add(ev whoCheckedEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evs = append(c.evs, ev)
}

func (c *followCollect) rows() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, ev := range c.evs {
		if ev.Type == "row" {
			out = append(out, ev.Line.Says)
		}
	}
	return out
}

func (c *followCollect) modes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, ev := range c.evs {
		if ev.Type == "mode" {
			out = append(out, ev.Mode)
		}
	}
	return out
}

func followWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func verifyEvent(tsMicros int64) client.MonitorEvent {
	return client.MonitorEvent{Kind: "lookups", Addr128: "2a04:2a01:9:0:0:0:0:abcd", TsMicros: tsMicros,
		QName: "a1.agents.whisper.online.", QType: "VERIFY", RCode: "FOUND", Source: "verify"}
}

func TestFollow_StreamRowsArriveOnceAndOnlyForThisIdentity(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.pollEvery = time.Hour // the streams are up: nothing should poll
	var polls atomic.Int32
	f.poll = func(context.Context, int64) ([]client.IdentityLookup, error) {
		polls.Add(1)
		return nil, nil
	}
	f.streams = []string{"https://ns1.example/monitor/stream", "https://ns2.example/monitor/stream"}
	f.stream = func(ctx context.Context, url string, emit func(client.MonitorEvent)) error {
		emit(client.MonitorEvent{Kind: client.KindHB}) // the server's opening heartbeat
		if strings.Contains(url, "ns1") {
			emit(verifyEvent((followBase + 5) * 1000))
			emit(verifyEvent((followBase + 5) * 1000)) // the same row twice: shown once
			emit(client.MonitorEvent{Kind: "dns", Addr128: followAddr.String(), QType: "A"})
			ev := verifyEvent((followBase + 6) * 1000)
			ev.Addr128 = "2a04:2a01:9::1" // another identity's row
			emit(ev)
			ev = verifyEvent((followBase + 7) * 1000)
			ev.Source = "zone-query" // zone telemetry, never an identity row
			emit(ev)
		} else {
			tok := verifyEvent((followBase + 8) * 1000)
			tok.Source, tok.QType, tok.RCode = "token-verify", "TOKEN", "EXPIRED"
			emit(tok)
		}
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.run(ctx) }()
	followWaitFor(t, "two rows", func() bool { return len(got.rows()) == 2 })
	followWaitFor(t, "both streams up", func() bool { return f.connected.Load() == 2 })
	followWaitFor(t, "the catch-up read", func() bool { return polls.Load() == 1 })
	time.Sleep(20 * time.Millisecond) // room for a wrong second read to show
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	rows := got.rows()
	joined := strings.Join(rows, "\n")
	if len(rows) != 2 || !strings.Contains(joined, "checked this identity through the verify service; where from is not recorded") ||
		!strings.Contains(joined, "checked a workload token issued to this identity (it had expired)") {
		t.Fatalf("rows = %q", rows)
	}
	if polls.Load() != 1 {
		t.Fatalf("polled %d times with every stream connected; want only the one catch-up read", polls.Load())
	}
	if m := got.modes(); len(m) != 1 || m[0] != followModeStream {
		t.Fatalf("modes = %v, want one stream line and no poll line first", m)
	}
}

func TestFollow_NoKeyPollsTheFeedAndShowsOnlyNewRowsOldestFirst(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.pollEvery = 10 * time.Millisecond
	old := client.IdentityLookup{TS: followBase + 1, QType: "TLSA", Source: "auth-zone", ClientSrc: "2001:db8:1::/48"}
	f.remember([]client.IdentityLookup{old}) // the snapshot already showed it
	var calls atomic.Int32
	f.poll = func(_ context.Context, sinceMs int64) ([]client.IdentityLookup, error) {
		if sinceMs <= 0 {
			t.Errorf("since = %d, want a recent window", sinceMs)
		}
		if calls.Add(1) < 2 {
			return []client.IdentityLookup{old}, nil
		}
		// newest first, as the feed answers
		return []client.IdentityLookup{
			{TS: followBase + 3, QType: "WELL-KNOWN", Source: "rdap"},
			{TS: followBase + 2, QType: "RDAP", Source: "rdap"},
			old,
			{TS: followBase - 3_600_000, QType: "PTR", Source: "auth-zone"}, // an hour old: not new
		}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.run(ctx) }()
	followWaitFor(t, "two new rows", func() bool { return len(got.rows()) == 2 })
	time.Sleep(30 * time.Millisecond) // more polls return the same rows: nothing new appears
	cancel()
	<-done
	rows := got.rows()
	if len(rows) != 2 || !strings.Contains(rows[0], "registration record (RDAP)") ||
		!strings.Contains(rows[1], "fetched this identity's signed identity document") {
		t.Fatalf("rows = %q, want the RDAP read then the document, once each", rows)
	}
	if m := got.modes(); len(m) != 1 || m[0] != followModePoll {
		t.Fatalf("modes = %v, want one poll line", m)
	}
}

// A followed row carries its network where the feed names it, and neither key where it does not.
func TestFollow_ARowCarriesItsNetworkWhereItIsKnown(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.offer(client.IdentityLookup{TS: followBase + 1, QType: "PTR", Source: "auth-zone", ClientSrc: "2001:db8:1::/48", SrcASN: 64500, SrcCC: "NL"})
	f.offer(client.IdentityLookup{TS: followBase + 2, QType: "PTR", Source: "auth-zone", ClientSrc: "192.0.2.0/24"})
	f.offer(client.IdentityLookup{TS: followBase + 3, QType: "VERIFY", Source: "verify", SrcASN: 64501, SrcCC: "FR"})
	if len(got.evs) != 3 {
		t.Fatalf("%d events, want three rows", len(got.evs))
	}
	for i, known := range []bool{true, false, false} {
		b, err := json.Marshal(got.evs[i])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), `"src_asn":64500,"src_cc":"NL"`) != known || strings.Contains(string(b), `"src_`) != known {
			t.Errorf("row %d = %s, network known = %v", i, b, known)
		}
	}
}

func TestFollow_AStreamThatDropsIsCoveredByThePollAndReconnects(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.pollEvery = 10 * time.Millisecond
	f.backoffMin, f.backoffMax = 5*time.Millisecond, 10*time.Millisecond
	f.grace = 0 // name the mode at once, so the outage shows as a poll line first
	f.streams = []string{"https://ns1.example/monitor/stream"}
	var attempts atomic.Int32
	f.stream = func(ctx context.Context, _ string, emit func(client.MonitorEvent)) error {
		if attempts.Add(1) < 3 {
			return &client.ProblemError{Status: 503, Detail: "down"}
		}
		emit(client.MonitorEvent{Kind: client.KindHB})
		<-ctx.Done()
		return ctx.Err()
	}
	var polled atomic.Bool
	f.poll = func(context.Context, int64) ([]client.IdentityLookup, error) {
		polled.Store(true)
		return []client.IdentityLookup{{TS: followBase + 4, QType: "VERIFY", Source: "verify"}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.run(ctx) }()
	followWaitFor(t, "the stream to come back", func() bool { return f.connected.Load() == 1 })
	followWaitFor(t, "the stream mode", func() bool {
		m := got.modes()
		return len(m) > 0 && m[len(m)-1] == followModeStream
	})
	cancel()
	<-done
	if !polled.Load() || len(got.rows()) != 1 {
		t.Fatalf("polled=%v rows=%q: while the stream was down the feed must cover it", polled.Load(), got.rows())
	}
	if m := got.modes(); m[0] != followModePoll {
		t.Fatalf("modes = %v, want poll first, then stream", m)
	}
}

func TestLookupLine_WordsEveryCheckWithoutInventingASource(t *testing.T) {
	cases := []struct {
		row  client.IdentityLookup
		via  string
		says string
	}{
		{client.IdentityLookup{QType: "VERIFY", Source: "verify"}, "verify",
			"a client checked this identity through the verify service; where from is not recorded"},
		{client.IdentityLookup{QType: "TOKEN", Source: "token-verify", RCode: "VALID"}, "token",
			"a client checked a workload token issued to this identity (it was valid); where from is not recorded"},
		{client.IdentityLookup{QType: "TOKEN", Source: "token-verify", RCode: "WRONG_ISSUER"}, "token",
			"a client checked a workload token issued to this identity (refused: wrong issuer); where from is not recorded"},
		{client.IdentityLookup{QType: "DID", Source: "rdap"}, "document",
			"a client fetched this identity's did:web document; where from is not recorded"},
		{client.IdentityLookup{QType: "RDAP", Source: "rdap"}, "rdap",
			"a client read this identity's registration record (RDAP); where from is not recorded"},
		{client.IdentityLookup{QType: "PTR", Source: "auth-zone", ClientSrc: "2001:db8:1::/48"}, "dns",
			"a resolver at 2001:db8:1::/48 looked up this identity's reverse name (PTR)"},
	}
	for _, tc := range cases {
		v := groupLookups(followAddr, "", []client.IdentityLookup{tc.row})
		l := v.Groups[0].Lookups[0]
		if l.Via != tc.via || l.Says != tc.says {
			t.Errorf("%+v: via=%q says=%q, want %q %q", tc.row, l.Via, l.Says, tc.via, tc.says)
		}
	}
	joined := strings.Join(lookupsNotRecorded, "\n")
	if !strings.Contains(joined, "never from where") {
		t.Fatalf("the statement must say web checks carry no source: %q", joined)
	}
}

func TestFollowLookups_KeylessWritesTheSnapshotThenNewRowsAsJSONLines(t *testing.T) {
	var reads atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ip/2a04:2a01:9::abcd/lookups" || r.URL.Query().Get("since") == "" {
			t.Errorf("poll = %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("X-API-Key") != "" || r.Header.Get("Authorization") != "" {
			t.Error("the feed is keyless and must stay so")
		}
		reads.Add(1)
		_, _ = w.Write([]byte(`{"object":"identity-lookups","address":"2a04:2a01:9::abcd","count":1,"lookups":[{"ts":` + strconv.FormatInt(followBase+9, 10) + `,"qtype":"VERIFY","rcode":"FOUND","source":"verify"}]}`))
	}))
	defer feed.Close()
	c := client.New(client.Config{RDAPURL: feed.URL, HTTPClient: feed.Client()})
	snap := groupLookups(followAddr, "", nil)
	var mu sync.Mutex
	var lines []string
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- followLookups(ctx, c, followAddr, &snap, nil, func(ev whoCheckedEvent) {
			b, _ := json.Marshal(ev)
			mu.Lock()
			lines = append(lines, string(b))
			mu.Unlock()
		})
	}()
	followWaitFor(t, "a row line", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, l := range lines {
			if strings.Contains(l, `"type":"row"`) {
				return true
			}
		}
		return false
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("follow: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.HasPrefix(lines[0], `{"type":"snapshot","snapshot":{"address":"2a04:2a01:9::abcd"`) {
		t.Fatalf("first line = %s, want the snapshot", lines[0])
	}
	if !strings.Contains(strings.Join(lines, "\n"), `"mode":"poll"`) {
		t.Fatalf("lines = %q, want the poll mode named", lines)
	}
}

func (c *followCollect) feeds() []whoCheckedEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []whoCheckedEvent
	for _, ev := range c.evs {
		if ev.Type == "feed" {
			out = append(out, ev)
		}
	}
	return out
}

func TestFollow_AFeedThatCannotBeReadIsSaidOnceAndAgainWhenItAnswers(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.pollEvery = 5 * time.Millisecond
	var calls atomic.Int32
	f.poll = func(context.Context, int64) ([]client.IdentityLookup, error) {
		if calls.Add(1) <= 4 {
			return nil, &client.ProblemError{Status: 503, Detail: "warm store\n unavailable"}
		}
		return []client.IdentityLookup{{TS: followBase + 11, QType: "VERIFY", Source: "verify"}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.run(ctx) }()
	followWaitFor(t, "the feed to answer again", func() bool { return len(got.feeds()) == 2 })
	followWaitFor(t, "the row it held", func() bool { return len(got.rows()) == 1 })
	cancel()
	<-done
	feeds := got.feeds()
	if feeds[0].Mode != feedUnreadable || feeds[1].Mode != feedReadable {
		t.Fatalf("feed lines = %+v, want unreadable once (four failures), then readable", feeds)
	}
	if !strings.HasPrefix(feeds[0].Detail, "cannot read the Who checked feed (") ||
		!strings.Contains(feeds[0].Detail, "no new check can show until it answers") ||
		strings.Contains(feeds[0].Detail, "\n") {
		t.Fatalf("detail = %q, want one plain line saying the feed cannot be read", feeds[0].Detail)
	}
}

func TestFollowLookups_AFeedThatFailsIsAJSONFeedLineNotSilence(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"title":"unavailable","status":503,"detail":"the feed is catching up"}`))
	}))
	defer feed.Close()
	c := client.New(client.Config{RDAPURL: feed.URL, HTTPClient: feed.Client()})
	snap := groupLookups(followAddr, "", nil)
	var mu sync.Mutex
	var lines []string
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- followLookups(ctx, c, followAddr, &snap, nil, func(ev whoCheckedEvent) {
			b, _ := json.Marshal(ev)
			mu.Lock()
			lines = append(lines, string(b))
			mu.Unlock()
		})
	}()
	var feedLine string
	followWaitFor(t, "a feed line", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, l := range lines {
			if strings.Contains(l, `"type":"feed"`) {
				feedLine = l
				return true
			}
		}
		return false
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("follow: %v", err)
	}
	// The pinned shape the app reads: type, mode, then one plain-language detail line.
	const want = `{"type":"feed","mode":"unreadable","detail":"cannot read the Who checked feed (`
	if !strings.HasPrefix(feedLine, want) || !strings.HasSuffix(feedLine,
		`; trying again every 3s, and no new check can show until it answers"}`) {
		t.Fatalf("feed line = %s", feedLine)
	}
}

func TestFollow_EachStreamConnectReadsTheFeedOnceMore(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.pollEvery = time.Hour
	f.catchUp = 10 * time.Millisecond
	f.streams = []string{"https://ns1.example/monitor/stream"}
	f.stream = func(ctx context.Context, _ string, emit func(client.MonitorEvent)) error {
		emit(client.MonitorEvent{Kind: client.KindHB})
		<-ctx.Done()
		return ctx.Err()
	}
	var polls atomic.Int32
	f.poll = func(context.Context, int64) ([]client.IdentityLookup, error) {
		if polls.Add(1) == 2 {
			// stored a moment after the subscribe: only the read after the connect can show it
			return []client.IdentityLookup{{TS: followBase + 12, QType: "DID", Source: "rdap"}}, nil
		}
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.run(ctx) }()
	followWaitFor(t, "the read after the connect", func() bool { return polls.Load() >= 2 })
	followWaitFor(t, "its row", func() bool { return len(got.rows()) == 1 })
	cancel()
	<-done
}

// B1: with every stream connected, a failed catch-up read must not leave an "unreadable"
// line standing. Nothing polls in stream mode, so no "readable" would ever follow it, while
// the stream's rows kept arriving under a note saying no new check can show.
func TestFollow_ACatchUpReadThatFailsWithEveryStreamLiveLeavesNoStandingUnreadable(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.pollEvery = 5 * time.Millisecond
	f.catchUp = 5 * time.Millisecond
	f.backoffMin, f.backoffMax = 5*time.Millisecond, 10*time.Millisecond
	f.streams = []string{"https://ns1.example/monitor/stream"}
	var attempts atomic.Int32
	f.stream = func(ctx context.Context, _ string, emit func(client.MonitorEvent)) error {
		emit(client.MonitorEvent{Kind: client.KindHB})
		if attempts.Add(1) == 1 {
			return &client.ProblemError{Status: 502, Detail: "dropped"} // the reconnect runs a catch-up read
		}
		emit(verifyEvent((followBase + 21) * 1000))
		<-ctx.Done()
		return ctx.Err()
	}
	var polls atomic.Int32
	f.poll = func(context.Context, int64) ([]client.IdentityLookup, error) {
		polls.Add(1)
		return nil, &client.ProblemError{Status: 503, Detail: "warm store unavailable"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.run(ctx) }()
	followWaitFor(t, "the stream row", func() bool { return len(got.rows()) == 1 })
	followWaitFor(t, "the catch-up reads", func() bool { return polls.Load() >= 2 })
	time.Sleep(60 * time.Millisecond) // a dozen ticks: room for a missing "readable" to show
	cancel()
	<-done
	if feeds := got.feeds(); len(feeds) > 0 && feeds[len(feeds)-1].Mode == feedUnreadable {
		t.Fatalf("feed lines = %+v: an unreadable line stands while every stream is live and rows arrive", feeds)
	}
	if m := got.modes(); len(m) == 0 || m[len(m)-1] != followModeStream {
		t.Fatalf("modes = %v, want the follow live", m)
	}
}

// B1: a feed named unreadable while some stream was down is cleared by exactly one
// "readable" line once every stream connects, though the feed itself never answers.
func TestFollow_AStandingUnreadableIsClearedOnceWhenEveryStreamIsLive(t *testing.T) {
	var got followCollect
	f := newLookupsFollower(followAddr, got.add)
	f.pollEvery = 5 * time.Millisecond
	f.catchUp = 5 * time.Millisecond
	f.backoffMin, f.backoffMax = 20*time.Millisecond, 20*time.Millisecond
	f.grace = 0 // name the mode at once, so the outage polls (and fails) first
	f.streams = []string{"https://ns1.example/monitor/stream"}
	var attempts atomic.Int32
	f.stream = func(ctx context.Context, _ string, emit func(client.MonitorEvent)) error {
		if attempts.Add(1) < 3 {
			return &client.ProblemError{Status: 503, Detail: "down"}
		}
		emit(client.MonitorEvent{Kind: client.KindHB})
		<-ctx.Done()
		return ctx.Err()
	}
	f.poll = func(context.Context, int64) ([]client.IdentityLookup, error) {
		return nil, &client.ProblemError{Status: 503, Detail: "warm store unavailable"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.run(ctx) }()
	followWaitFor(t, "the stream to come back", func() bool { return f.connected.Load() == 1 })
	followWaitFor(t, "the readable line", func() bool { return len(got.feeds()) >= 2 })
	time.Sleep(60 * time.Millisecond) // room for a wrong repeat or a flap back to unreadable
	cancel()
	<-done
	feeds := got.feeds()
	if len(feeds) != 2 || feeds[0].Mode != feedUnreadable || feeds[1].Mode != feedReadable {
		t.Fatalf("feed lines = %+v, want exactly unreadable then readable", feeds)
	}
	if !strings.Contains(feeds[1].Detail, "live stream is connected") || strings.Contains(feeds[1].Detail, "answers again") {
		t.Fatalf("readable detail = %q, want it to say the stream made the feed unnecessary, not that it answers", feeds[1].Detail)
	}
}

// A poll begun in mixed mode that fails after the last stream connected must say nothing:
// with every stream live no read follows to say "readable", so an "unreadable" would stand.
// The same failure while a stream is still down is said, once.
func TestFollow_AMixedPollThatFailsAfterTheLastStreamConnectedSaysNothing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		connected int32
		wantLines int
	}{
		{"every stream connected by the time the read fails", 2, 0},
		{"a stream still down when the read fails", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got followCollect
			f := newLookupsFollower(followAddr, got.add)
			f.streams = []string{"https://ns1.example/monitor/stream", "https://ns2.example/monitor/stream"}
			f.stream = func(ctx context.Context, _ string, _ func(client.MonitorEvent)) error {
				<-ctx.Done()
				return ctx.Err()
			}
			f.connected.Store(1)
			f.poll = func(context.Context, int64) ([]client.IdentityLookup, error) {
				f.connected.Store(tc.connected) // the streams' state moves while the read is in flight
				return nil, &client.ProblemError{Status: 503, Detail: "warm store unavailable"}
			}
			f.pollOnce(context.Background(), followModeMixed)
			feeds := got.feeds()
			if len(feeds) != tc.wantLines {
				t.Fatalf("feed lines = %+v, want %d", feeds, tc.wantLines)
			}
			if tc.wantLines == 1 && feeds[0].Mode != feedUnreadable {
				t.Fatalf("feed line = %+v, want unreadable", feeds[0])
			}
		})
	}
}
