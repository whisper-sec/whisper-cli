// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"os"
	"os/signal"
	"runtime"
	"slices"
	"sync"
	"syscall"
)

// whale_fleet_stop.go ends the fleet names on a stop signal. A command that waits for its own stop
// (connect, serve, the daemon, an enforced run) says so with leaveTo and ends them itself. Every
// other one, `whisper run` and `whisper whale ssh` among them, would be ended by the signal's
// default action without a word: there the names are ended first, and the signal then does what it
// would have done.

// stopSignals are what a closed terminal, a Ctrl-C and a service manager send.
var stopSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// stopWatch waits for a stop signal nobody else in this process waits for.
type stopWatch struct {
	mu     sync.Mutex
	ch     chan os.Signal // nil while nothing is watched
	done   chan struct{}
	others map[os.Signal]int // waits elsewhere in this process, by signal
}

// fleetStops is the watch for a system where a route can stay behind, nil elsewhere.
func fleetStops() *stopWatch {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return &stopWatch{}
	}
	return nil
}

// start watches until stop; act gets the first signal.
func (w *stopWatch) start(act func(os.Signal)) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch != nil {
		return
	}
	ch, done := make(chan os.Signal, 1), make(chan struct{})
	w.ch, w.done = ch, done
	w.subscribeLocked()
	go func() {
		select {
		case sig := <-ch:
			act(sig)
		case <-done:
		}
	}()
}

func (w *stopWatch) stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch != nil {
		signal.Stop(w.ch)
		close(w.done)
		w.ch, w.done = nil, nil
	}
}

// leaveTo says that the caller waits for these signals itself, and ends the names when one comes.
// The caller subscribes first, so no signal falls between the two; the function it gets back ends it.
func (w *stopWatch) leaveTo(sigs ...os.Signal) func() {
	if w == nil {
		return func() {}
	}
	count := func(by int) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.others == nil {
			w.others = map[os.Signal]int{}
		}
		for _, s := range sigs {
			w.others[s] += by
		}
		if w.ch != nil {
			w.subscribeLocked()
		}
	}
	count(1)
	return sync.OnceFunc(func() { count(-1) })
}

// subscribeLocked asks for the signals nobody else waits for. One this process was started to
// ignore (nohup) stays ignored.
func (w *stopWatch) subscribeLocked() {
	signal.Stop(w.ch)
	mine := slices.DeleteFunc(slices.Clone(stopSignals), func(s os.Signal) bool {
		return w.others[s] > 0 || signal.Ignored(s)
	})
	if len(mine) > 0 { // Notify with none means all of them
		signal.Notify(w.ch, mine...)
	}
}
