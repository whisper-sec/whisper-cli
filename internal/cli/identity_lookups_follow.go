// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// Who checked, live: a new check is a row within seconds, with no
// notification. The rows come from two places, and either is enough on its own:
//
//   - the live monitor stream, when there is a key: each node's stream carries the lookups
//     THAT node served, so every node's stream is followed at once, narrowed server-side to
//     this identity's lookup rows (?agent=<addr>&kind=lookups);
//   - the keyless feed, polled every few seconds, but only while some stream is not
//     connected (no key, a key without the scope, a node down). It is the fallback, and it
//     is the whole story for a keyless caller.
//
// The follow runs only as long as the caller keeps it running: the app starts it when the
// pane opens and stops it when the pane closes, so nothing polls in the background.

// whoCheckedEvent is one line of `whisper identity lookups --follow --json`: the snapshot
// first, then a row per new check, a mode line whenever the live path changes, and a feed
// line whenever the public feed stops or starts answering (type "feed", mode "unreadable"
// or "readable"), so a feed that cannot be read never looks like nobody checking. A standing
// "unreadable" is also cleared by one "readable" line once every node's stream is live. A row
// carries src_asn and src_cc when it came from the feed and the feed knows them; the live stream
// does not name them.
type whoCheckedEvent struct {
	Type     string      `json:"type"`
	Snapshot *whoChecked `json:"snapshot,omitempty"`
	Source   string      `json:"source,omitempty"`
	sourceNetwork
	Line   *whoCheckedLine `json:"line,omitempty"`
	Mode   string          `json:"mode,omitempty"`
	Detail string          `json:"detail,omitempty"`
}

// The follow's live modes, as the mode line names them.
const (
	followModeStream = "stream" // every node's stream is connected; nothing polls
	followModeMixed  = "stream+poll"
	followModePoll   = "poll" // no stream: the keyless feed every few seconds
)

// The feed line's two states.
const (
	feedUnreadable = "unreadable"
	feedReadable   = "readable"
)

// followCatchUpDelay is how long after a stream connects the follow reads the feed once
// more: a check made while the stream was down, after the last poll, is in neither the
// stream (which starts at the subscribe) nor any poll, and a node stores a row a moment
// after it serves it.
const followCatchUpDelay = 2 * time.Second

// followPollEvery is how often the feed is read while a stream is missing; with the
// stream's own latency well under a second, a check is a row within this bound either way.
const followPollEvery = 3 * time.Second

// followPollWindow is how far back each poll reads, so a row the feed stores a little late
// (a node's batch, a warm-store flush) is still caught; rows already shown are skipped.
const followPollWindow = 2 * time.Minute

// followSeenTTL bounds the memory of rows already shown, well past the poll window.
const followSeenTTL = 10 * time.Minute

// lookupsFollower merges the streams and the poll into one ordered-enough row feed with no
// duplicates. Its inputs are functions so a test can drive it without a network.
type lookupsFollower struct {
	addr    netip.Addr
	streams []string
	// stream follows one node's monitor stream until ctx ends or the stream fails; nil when
	// there is no key, so the follow polls.
	stream func(ctx context.Context, url string, emit func(client.MonitorEvent)) error
	poll   func(ctx context.Context, sinceMs int64) ([]client.IdentityLookup, error)
	out    func(whoCheckedEvent)
	now    func() time.Time

	pollEvery  time.Duration
	grace      time.Duration
	catchUp    time.Duration
	backoffMin time.Duration
	backoffMax time.Duration

	mu        sync.Mutex
	seen      map[string]int64 // row key -> its time (ms), pruned past followSeenTTL
	mode      string
	feedDown  bool // the last read of the feed failed; reported once, and again when it answers
	connected atomic.Int32
}

func newLookupsFollower(addr netip.Addr, out func(whoCheckedEvent)) *lookupsFollower {
	return &lookupsFollower{addr: addr, out: out, now: time.Now, seen: map[string]int64{},
		pollEvery: followPollEvery, grace: followStreamGrace, catchUp: followCatchUpDelay,
		backoffMin: time.Second, backoffMax: 30 * time.Second}
}

// rowKey identifies a row across the stream and the feed: the same check reads the same
// from both (the feed's ts is the stream's microseconds cut to milliseconds).
func rowKey(r client.IdentityLookup) string {
	return fmt.Sprintf("%d|%s|%s|%s|%s|%s", r.TS, strings.ToUpper(r.QType), r.Source, strings.ToUpper(r.RCode),
		r.ClientSrc, strings.ToLower(strings.TrimSuffix(r.QName, ".")))
}

// remember marks the snapshot's rows as shown, so the follow starts after them.
func (f *lookupsFollower) remember(rows []client.IdentityLookup) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range rows {
		f.seen[rowKey(r)] = r.TS
	}
}

// offer shows r unless it has been shown already. Safe from every goroutine.
func (f *lookupsFollower) offer(r client.IdentityLookup) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cut := f.now().Add(-followSeenTTL).UnixMilli()
	if r.TS < cut {
		// older than anything the follow still remembers: the snapshot showed it, or a server
		// that ignored ?since= sent its whole feed. Either way it is not a new check.
		return
	}
	k := rowKey(r)
	if _, dup := f.seen[k]; dup {
		return
	}
	f.seen[k] = r.TS
	for key, ts := range f.seen {
		if ts < cut {
			delete(f.seen, key)
		}
	}
	src := strings.TrimSpace(r.ClientSrc)
	if src == "" {
		src = noSource
	}
	line := lookupLine(src, r)
	ev := whoCheckedEvent{Type: "row", Source: src, Line: &line}
	if src != noSource {
		ev.sourceNetwork = networkOf(r)
	}
	f.out(ev)
}

// lookupFromEvent turns a monitor event into a feed row: only this identity's identity-lookup
// rows, whatever an older server that ignores the kind narrow sends besides.
func (f *lookupsFollower) lookupFromEvent(ev client.MonitorEvent) (client.IdentityLookup, bool) {
	if ev.Kind != "lookups" {
		return client.IdentityLookup{}, false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ev.Addr128))
	if err != nil || a.WithZone("").Unmap() != f.addr.WithZone("").Unmap() {
		return client.IdentityLookup{}, false // also drops zone telemetry, whose subject is an apex
	}
	switch ev.Source {
	case "auth-zone", "rdap", "verify", "token-verify":
	default:
		return client.IdentityLookup{}, false
	}
	return client.IdentityLookup{TS: ev.TsMillis(), QName: ev.QName, QType: ev.QType, RCode: ev.RCode,
		Source: ev.Source, ClientSrc: ev.ClientSrc}, true
}

// setMode reports a change of the live path once; the same mode twice says nothing.
func (f *lookupsFollower) setMode(mode, detail string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if mode == f.mode {
		return
	}
	f.mode = mode
	f.out(whoCheckedEvent{Type: "mode", Mode: mode, Detail: detail})
}

// currentMode is the live path from how many streams are connected right now.
func (f *lookupsFollower) currentMode() (string, string) {
	n := int(f.connected.Load())
	switch {
	case f.stream == nil || len(f.streams) == 0:
		return followModePoll, "no key on this computer: reading the public feed every few seconds"
	case n == 0:
		return followModePoll, "the live stream is not connected: reading the public feed every few seconds"
	case n < len(f.streams):
		return followModeMixed, "live on some nodes; reading the public feed for the rest"
	default:
		return followModeStream, "live"
	}
}

// run follows until ctx ends. It returns nil on a clean stop.
func (f *lookupsFollower) run(ctx context.Context) error {
	var wg sync.WaitGroup
	if f.stream != nil {
		for _, u := range f.streams {
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				f.followStream(ctx, u)
			}(u)
		}
	}
	f.awaitStreams(ctx)
	if ctx.Err() != nil {
		wg.Wait()
		return nil
	}
	m, d := f.currentMode()
	f.setMode(m, d)
	// One catch-up read whatever the mode: a check between the snapshot and the moment the
	// streams subscribed is in neither, and this is the only read that can show it.
	f.catchUpOnce(ctx)
	t := time.NewTicker(f.pollEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-t.C:
			if ctx.Err() != nil {
				continue // the stop is being handled: name no mode for a follow that is ending
			}
			m, d := f.currentMode()
			f.setMode(m, d)
			if m == followModeStream {
				f.feedNotNeeded()
			}
			f.pollOnce(ctx, m)
		}
	}
}

// followStreamGrace is how long the start waits for the streams to connect before it names
// a mode, so a follow that will be live does not first announce a poll.
const followStreamGrace = 1500 * time.Millisecond

// awaitStreams waits up to the grace (followStreamGrace) for every stream to connect.
func (f *lookupsFollower) awaitStreams(ctx context.Context) {
	if f.stream == nil || len(f.streams) == 0 {
		return
	}
	deadline := f.now().Add(f.grace)
	for int(f.connected.Load()) < len(f.streams) && f.now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// pollOnce reads the feed when some stream is missing. A failed read is said, once, as a
// feed line ("unreadable"), and so is the first read that works again ("readable"): an
// empty pane must mean nobody checked, never that the feed could not be read. The next
// tick tries again either way, and the rows already on screen stay.
func (f *lookupsFollower) pollOnce(ctx context.Context, mode string) {
	if mode == followModeStream || f.poll == nil {
		return
	}
	f.readFeed(ctx)
}

// catchUpOnce is the one-off read at the start and a moment after each stream connects. It
// runs whatever the mode; readFeed decides whether a failure is worth a line.
func (f *lookupsFollower) catchUpOnce(ctx context.Context) {
	if f.poll == nil {
		return
	}
	f.readFeed(ctx)
}

// readFeed reads the feed once and shows its new rows. A failure names the feed unreadable
// only while the feed is still how the follow sees some node, judged by the mode at the
// moment the read failed, not the mode the read started under: a poll begun in mixed mode
// can fail after the last stream connected. With every stream connected nothing reads the
// feed again, so an "unreadable" said then would stand for good, with no "readable" ever to
// follow it, while the stream's rows kept arriving under a note saying no new check can show.
func (f *lookupsFollower) readFeed(ctx context.Context) {
	rows, err := f.poll(ctx, f.now().Add(-followPollWindow).UnixMilli())
	if err != nil {
		if ctx.Err() != nil {
			return // the follow is stopping: that is not the feed failing
		}
		if m, _ := f.currentMode(); m == followModeStream {
			return // every stream is live: the feed is not needed, and nothing would clear the line
		}
		f.setFeed(false, err)
		return
	}
	f.setFeed(true, nil)
	// oldest first, so rows reach the screen in the order they happened
	for i := len(rows) - 1; i >= 0; i-- {
		f.offer(rows[i])
	}
}

// setFeed reports a change in whether the feed can be read; the same state twice says nothing.
func (f *lookupsFollower) setFeed(ok bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ok != f.feedDown {
		return // no change
	}
	f.feedDown = !ok
	if ok {
		f.out(whoCheckedEvent{Type: "feed", Mode: feedReadable, Detail: "the Who checked feed answers again"})
		return
	}
	f.out(whoCheckedEvent{Type: "feed", Mode: feedUnreadable, Detail: fmt.Sprintf(
		"cannot read the Who checked feed (%s); trying again every %s, and no new check can show until it answers",
		feedFault(err), f.pollEvery)})
}

// feedNotNeeded clears a standing "unreadable" once every node's stream is connected: the
// feed is no longer how any check reaches the screen, and with nothing polling it no read
// would ever say "readable". One line for the change, none when the feed was not down.
func (f *lookupsFollower) feedNotNeeded() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.feedDown {
		return
	}
	f.feedDown = false
	f.out(whoCheckedEvent{Type: "feed", Mode: feedReadable,
		Detail: "every node's live stream is connected, so new checks show without the feed"})
}

// feedFault is a read error as one short line for the feed message.
func feedFault(err error) string {
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if len(msg) > 160 {
		msg = msg[:157] + "..."
	}
	if msg == "" {
		msg = "no reason given"
	}
	return msg
}

// catchUpAfter reads the feed once, a moment after a stream connected (followCatchUpDelay).
func (f *lookupsFollower) catchUpAfter(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(f.catchUp):
	}
	f.catchUpOnce(ctx)
}

// followStream keeps one node's stream open, reconnecting with a bounded backoff. The node
// counts as connected from its first event (the server's opening heartbeat) until it drops.
func (f *lookupsFollower) followStream(ctx context.Context, url string) {
	backoff := f.backoffMin
	for ctx.Err() == nil {
		var up atomic.Bool
		err := f.stream(ctx, url, func(ev client.MonitorEvent) {
			if up.CompareAndSwap(false, true) {
				f.connected.Add(1)
				go f.catchUpAfter(ctx) // a check made while this node's stream was down
			}
			if r, ok := f.lookupFromEvent(ev); ok {
				f.offer(r)
			}
		})
		if up.Load() {
			f.connected.Add(-1)
			backoff = f.backoffMin // it was up: start the backoff over
		}
		if ctx.Err() != nil {
			return
		}
		_ = err // every failure is retried; the poll covers the gap and the mode line says so
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > f.backoffMax {
			backoff = f.backoffMax
		}
	}
}

// followLookups runs the follow for addr against c until ctx ends, writing each event to out.
func followLookups(ctx context.Context, c *client.Client, addr netip.Addr, snapshot *whoChecked,
	rows []client.IdentityLookup, out func(whoCheckedEvent)) error {
	f := newLookupsFollower(addr, out)
	f.remember(rows)
	out(whoCheckedEvent{Type: "snapshot", Snapshot: snapshot})
	if !c.Credential().IsZero() {
		f.streams = c.MonitorURLs()
		f.stream = func(ctx context.Context, url string, emit func(client.MonitorEvent)) error {
			return c.StreamMonitorAt(ctx, url, addr.String(), []string{"lookups"}, emit)
		}
	}
	f.poll = func(ctx context.Context, sinceMs int64) ([]client.IdentityLookup, error) {
		cx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		feed, err := c.IdentityLookups(cx, addr, fmt.Sprint(sinceMs))
		if err != nil {
			return nil, err
		}
		return feed.Lookups, nil
	}
	err := f.run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// runLookupsFollow is `whisper identity lookups --follow`: SIGINT or SIGTERM (the app closing
// the pane) ends it cleanly with exit 0. JSON mode writes one compact object per line, flushed
// as it happens, for the app to read; the human mode prints the snapshot and then each row.
func runLookupsFollow(cmd *cobra.Command, c *client.Client, addr netip.Addr, view *whoChecked,
	rows []client.IdentityLookup) error {
	cx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	w := cmd.OutOrStdout()
	var out func(whoCheckedEvent)
	if g.jsonOut {
		enc := json.NewEncoder(w)
		out = func(ev whoCheckedEvent) { _ = enc.Encode(ev) }
	} else {
		out = func(ev whoCheckedEvent) {
			switch ev.Type {
			case "snapshot":
				printWhoChecked(w, ev.Snapshot)
				fmt.Fprintln(w, "\nWatching for new checks (Ctrl-C to stop).")
			case "row":
				fmt.Fprintf(w, "  %s  %s\n", ev.Line.Time, ev.Line.Says)
			case "mode", "feed":
				fmt.Fprintf(w, "  (%s)\n", ev.Detail)
			}
		}
	}
	return followLookups(cx, c, addr, view, rows, out)
}
