// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// control_wait.go lets a command that starts an agent (run, claude, connect, connect --ensure)
// ride out a control API that is away for a moment, as it is while its server restarts. A session
// that is already up heals itself; a start used to fail and had to be repeated by hand.
//
// Only an absent API is waited for (client.ControlAway): a refused connection, no answer, or a
// 502, 503 or 504. A real answer, a rejected key or a bad argument among them, ends the command at
// once. Each step is asked again as a whole, with a fresh deadline and a proof signed anew.

// controlWaitBudget is how long one command goes on asking, from the first try that failed. A var
// so tests run in moments.
var controlWaitBudget = 2 * time.Minute

// controlWaitSteps are the pauses between tries; the last one repeats.
var controlWaitSteps = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second}

// controlLastTry is the least time a try is given, so one begun just before the end can still finish.
const controlLastTry = 10 * time.Second

// errControlWaitStopped ends a wait the holder was asked to stop.
var errControlWaitStopped = errors.New("stopped while waiting for the control API")

// controlWait is one command's patience. The budget is the command's, not each step's: a start
// that lists, creates and connects waits two minutes in all. A nil *controlWait never waits.
type controlWait struct {
	url     string
	stopped func() error // non-nil error: end the wait now with it
	say     func(string)
	until   time.Time
	tries   int
}

func newControlWait(c *client.Client, stopped func() error) *controlWait {
	return &controlWait{url: c.ControlURL(), stopped: stopped,
		say: func(line string) { fmt.Fprintln(os.Stderr, line) }}
}

// ctx is ctx(), cut to what is left of the wait once one has begun.
func (w *controlWait) ctx() (context.Context, context.CancelFunc) {
	d := callTimeout()
	if w != nil && !w.until.IsZero() {
		if left := max(time.Until(w.until), controlLastTry); left < d {
			d = left
		}
	}
	return context.WithTimeout(withCommandLife(context.Background()), d)
}

// do runs step until it succeeds, gets a real answer, or the budget is spent.
func (w *controlWait) do(step func(cx context.Context) error) error {
	for {
		cx, cancel := w.ctx()
		err := step(cx)
		cancel()
		again, err := w.next(err)
		if !again {
			return err
		}
	}
}

// next decides what follows a try that ended with err: after a pause, another one (true), or the
// error to report. The first time, it says what is being waited for and for how long.
func (w *controlWait) next(err error) (again bool, _ error) {
	if w == nil || err == nil || controlWaitBudget <= 0 {
		return false, err
	}
	why, away := client.ControlAway(err)
	var unfinished *registerUnfinishedError
	if errors.As(err, &unfinished) {
		why, away = "it is still making the agent", true
	}
	if !away {
		return false, err
	}
	now := time.Now()
	if w.until.IsZero() {
		w.until = now.Add(controlWaitBudget)
		w.say(terminalSafe(fmt.Sprintf("whisper: the Whisper control API at %s is not available (%s); trying again for up to %s",
			w.host(), why, roughDuration(controlWaitBudget))))
	}
	pause := controlWaitSteps[min(w.tries, len(controlWaitSteps)-1)]
	w.tries++
	if left := time.Until(w.until); left <= 0 {
		return false, &controlAwayError{host: w.host(), why: why, waited: controlWaitBudget, cause: err}
	} else if pause > left {
		pause = left // one last try at the very end
	}
	for end := now.Add(pause); ; {
		if w.stopped != nil {
			if serr := w.stopped(); serr != nil {
				return false, serr
			}
		}
		left := time.Until(end)
		if left <= 0 {
			return true, nil
		}
		time.Sleep(min(left, 100*time.Millisecond))
	}
}

// controlIsAway is client.ControlAway where the reason is not needed.
func controlIsAway(err error) bool {
	_, away := client.ControlAway(err)
	return away
}

// host is the control API's address as a person reads it: no path, and never a credential.
func (w *controlWait) host() string {
	if u, err := url.Parse(w.url); err == nil && u.Host != "" {
		return u.Host
	}
	return "its address"
}

// controlAwayError is the wait that ran out: which address did not answer, and what to do.
type controlAwayError struct {
	host, why string
	waited    time.Duration
	cause     error
}

func (e *controlAwayError) Error() string {
	return fmt.Sprintf("the Whisper control API at %s was not available for %s (%s), so nothing was connected. "+
		"Check this host's network, then run the same command again", e.host, roughDuration(e.waited), e.why)
}

func (e *controlAwayError) Unwrap() error { return e.cause }

// controlReady asks the control API one small question before `connect --ensure` starts its daemon,
// which has no terminal: so the wait, its reason and a rejected key are said here, where a person
// reads them. Any answer but a rejected key means the API is there, and the daemon goes on from
// it. It is a var so the ensure tests need no control API.
var controlReady = func() error {
	c, err := resolveClient(true, false)
	if err != nil {
		return err
	}
	err = newControlWait(c, nil).do(func(cx context.Context) error {
		env, aerr := c.Agents(cx, "list", map[string]any{"kind": "agents", "pageSize": 1})
		if aerr != nil {
			return aerr
		}
		return envelopeError(env)
	})
	var gone *controlAwayError
	if errors.As(err, &gone) {
		return err
	}
	if pe, ok := client.AsProblem(err); ok && pe.Status == 401 {
		return err
	}
	return nil
}
