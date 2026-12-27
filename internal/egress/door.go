// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package egress

import (
	"bufio"
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// door.go waits for an egress whose door is not open yet. A node that restarts refuses connections,
// then accepts them without an answer, then answers 503 with the time to come back, and then
// serves. A program that asked in that time got a failure for a fault that was over a minute
// later. Now the stream waits, up to one budget, and asks again:
//
//   - a 503 with Retry-After is asked again at that time. When that lies behind the budget, the
//     node is asked once more shortly before the budget ends: a time named is a guess;
//   - a node that accepted and says nothing is waited for until the budget is over, or while
//     another node is left to try, for a share of it;
//   - a node that refuses is asked again, with growing pauses.
//
// At most doorMostWaiting streams of one proxy wait at the same time, so a busy program does not
// pile up open connections here while the egress is away. One more fails at once, as all did before.
//
// Only the opening of the stream is repeated. Nothing the program sent has left this computer by
// then, so nothing it sent can arrive twice. The egress's own verdict still ends the Dial at once,
// and so does what lasts however long one waits: no name service, no route, or an answer that is
// not TLS (a network's login page).

const (
	// DoorBudget is how long one Dial may take in all, and so how long a caller has to be patient
	// to hear the reason from here.
	DoorBudget = 90 * time.Second
	// doorShare: a silent TLS handshake costs one part in doorShare of the budget while another
	// node is left to try.
	doorShare = 3
	// The pause before a new round, doubled each time up to the second figure.
	doorPauseFirst = 250 * time.Millisecond
	doorPauseMost  = 5 * time.Second
	// doorLastAsk: a node that named a time behind the budget is asked once more when one part in
	// doorLastAsk of the budget is left, which is 5 s.
	doorLastAsk = 18
	// doorMostWaiting is how many streams may wait for a door at once. A stream waits from its first
	// failed round on, and from one part in doorShare of the budget on when its node is silent.
	doorMostWaiting = 512
	// longestRetryAfter bounds what a header may say; it is far beyond any budget.
	longestRetryAfter = time.Hour
)

// errGivenUp ends a Dial whose program hung up, or whose proxy was stopped. It says nothing about
// the egress, so it is never recorded as the reason of a failure.
var errGivenUp = errors.New("the connection was given up before the Whisper egress answered")

// lastingError marks a failure that waiting for the node does not cure.
type lastingError struct{ err error }

func (l lastingError) Error() string { return l.err.Error() }
func (l lastingError) Unwrap() error { return l.err }

func isLasting(err error) bool {
	var l lastingError
	return errors.As(err, &l) || isCertificateFailure(err)
}

// noWayOut says that err is this computer's: the name did not resolve, there is no route, or a
// local firewall forbids the connection.
func noWayOut(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return true
	}
	// Windows has its own numbers: forbidden, network is down, network is unreachable.
	const wsaEACCES, wsaENETDOWN, wsaENETUNREACH = syscall.Errno(10013), syscall.Errno(10050), syscall.Errno(10051)
	for _, e := range []syscall.Errno{syscall.EACCES, syscall.EPERM, syscall.ENETUNREACH, syscall.ENETDOWN,
		wsaEACCES, wsaENETDOWN, wsaENETUNREACH} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// doorState is what one Dial knows from its rounds so far.
type doorState struct {
	failedOne bool                 // a candidate failed before the one that carried the stream
	waitable  bool                 // a node failed in a way that waiting may cure, in any round so far
	untold    bool                 // such a node did not say when to come back, in this round
	notBefore map[string]time.Time // the time a node named, by its address
	last      bool                 // the last round, which asks every node whatever time it named
}

// notReady records a node that may be ready later; after is the time it named, 0 for none. addr is
// read only with a time.
func (st *doorState) notReady(addr string, after time.Duration) {
	st.waitable = true
	if after <= 0 {
		st.untold = true
		return
	}
	if st.notBefore == nil {
		st.notBefore = map[string]time.Time{}
	}
	st.notBefore[addr] = time.Now().Add(after)
}

// due begins a round: cands without the nodes whose named time has not come. It is all of them when
// that leaves none, so a round always asks somebody.
func (st *doorState) due(cands []candidate) []candidate {
	st.untold = false
	now := time.Now()
	var out []candidate
	for _, c := range cands {
		if st.last || !st.notBefore[c.addr].After(now) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return cands
	}
	return out
}

// wait is how long to pause before the next round: the pause given for a node that named no time,
// or the time until the first node that did, whichever is shorter. A little chance is added, so the
// many streams of one program do not all come back in the same moment.
func (st *doorState) wait(pause time.Duration) time.Duration {
	w := pause/2 + rand.N(pause/2+1)
	first := time.Duration(-1)
	for _, at := range st.notBefore {
		if d := time.Until(at); d > 0 && (first < 0 || d < first) {
			first = d
		}
	}
	if first >= 0 && (!st.untold || first < w) {
		w = first + rand.N(doorPauseFirst)
	}
	return w
}

func retryAfter(err error) time.Duration {
	var r retryableError
	if errors.As(err, &r) {
		return r.after
	}
	return 0
}

// parseRetryAfter reads a Retry-After value, seconds or an HTTP date (RFC 9110 section 10.2.3), as
// the time from now. Anything else, and a time already past, is 0.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	d := time.Duration(0)
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		d = time.Duration(n) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = at.Sub(now)
	}
	return min(max(d, 0), longestRetryAfter)
}

// waitingPlace is one stream's place among those that wait. The timer of a silent node and the Dial
// itself both ask for it.
type waitingPlace struct {
	mu         sync.Mutex
	n          *atomic.Int64
	held, left bool
}

// take says whether the stream may wait; a place once taken stays its own until leave.
func (w *waitingPlace) take() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.held || w.left {
		return w.held
	}
	if w.n.Add(1) > doorMostWaiting {
		w.n.Add(-1)
		return false
	}
	w.held = true
	return true
}

func (w *waitingPlace) leave() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.held {
		w.n.Add(-1)
	}
	w.held, w.left = false, true
}

// spent is how much of the budget on ctx is used, in whole seconds, for a reason a person reads.
func (u *upstream) spent(ctx context.Context) time.Duration {
	end, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	return (u.dialTO - time.Until(end)).Round(time.Second)
}

// Dial opens the stream: a round over every node, and more rounds while none is ready and the
// budget lasts. The end of ctx, which is the program hanging up or the proxy stopping, ends it at
// once wherever it waits.
func (u *upstream) Dial(ctx context.Context, target string) (net.Conn, error) {
	bctx := ctx
	place := waitingPlace{n: &u.waiting}
	defer place.leave()
	if u.dialTO > 0 {
		var cancel context.CancelFunc
		bctx, cancel = context.WithTimeout(ctx, u.dialTO)
		defer cancel()
		silence := time.AfterFunc(u.dialTO/doorShare, func() {
			if !place.take() {
				cancel()
			}
		})
		defer silence.Stop()
	}
	var st doorState
	var known error // why the round before this one failed
	for pause := doorPauseFirst; ; pause = min(2*pause, doorPauseMost) {
		conn, err := u.round(ctx, bctx, target, &st)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, errGivenUp
		}
		if u.dialTO <= 0 || !isRetryable(err) || !st.waitable {
			return nil, plainReason(err)
		}
		if bctx.Err() != nil && known != nil {
			return nil, plainReason(known) // the budget cut this round short, so it proves nothing
		}
		known = err
		end, _ := bctx.Deadline()
		wait, left := st.wait(pause), time.Until(end)
		lastAsk := left - u.dialTO/doorLastAsk
		switch {
		case !st.last && len(st.notBefore) > 0 && lastAsk > 0 && wait >= lastAsk:
			// A node that named a time is asked once more before the end, whatever time it named.
			wait, st.last = lastAsk, true
		case wait >= left:
			return nil, plainReason(err) // the next round would begin after the budget
		}
		if !place.take() {
			return nil, plainReason(err)
		}
		if u.onWait != nil {
			// A program with less patience than this gives up first; the reason is there by then.
			u.onWait(plainReason(err))
		}
		again := time.NewTimer(wait)
		select {
		case <-again.C:
		case <-bctx.Done():
			again.Stop()
			if ctx.Err() != nil {
				return nil, errGivenUp
			}
			return nil, plainReason(err)
		}
	}
}

// plainReason drops the retryable marker, so a caller sees the plain reason, but never trades an
// error for nil: a (nil, nil) from Dial is a nil conn the caller would dereference.
func plainReason(err error) error {
	var r retryableError
	if errors.As(err, &r) && r.err != nil {
		return r.err
	}
	return err
}

// dialWatched is the upstream dial while the program on conn is watched: when it hangs up, hungUp
// ends ctx and with it the dial. A program that sent data ahead of our answer is not watched any
// further, because the end of its sending is then no sign that it has gone. One that closes its
// sending side without any data, before our answer, does read as gone. br is used by the
// watcher until this returns and by nobody else.
func (p *Proxy) dialWatched(ctx context.Context, hungUp context.CancelFunc, conn net.Conn, br *bufio.Reader, target string) (net.Conn, error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := br.Peek(1); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			hungUp()
		}
	}()
	up, err := p.dialer.Dial(ctx, target)
	_ = conn.SetReadDeadline(time.Unix(1, 0)) // ends the watcher's read; nothing it read is lost
	<-done
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil && ctx.Err() != nil {
		err = errGivenUp // whatever the dialer made of the end of ctx, it is no fault of the far side
	}
	return up, err
}
