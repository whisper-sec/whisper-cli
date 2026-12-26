// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux || darwin

package cli

import (
	"context"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// run_enforce_unix.go is the half of `whisper run --enforce` that Linux and macOS share: which
// account the agent runs as (never root), which of the invoker's whisper files a root CLI may read
// on its behalf, and how signals are held before the agent exists and passed on while it runs.
// Linux fences the agent in a network namespace (run_enforce_linux.go); macOS carries its audit
// session's flows through the Whisper network extension (run_enforce_darwin.go).

// enforceTarget is the account the agent runs as.
type enforceTarget struct {
	name       string
	uid, gid   uint32
	groups     []uint32
	home       string
	runtimeDir string
}

// resolveEnforceTarget picks the agent's account: --user, else the account that ran sudo.
// Root is refused in every spelling, because an agent with root's privileges can undo what
// enforces it: on Linux add interfaces and routes inside its namespace and mount over what init set
// up, on macOS leave its audit session or deregister it from the network extension.
func resolveEnforceTarget(flagUser string) (enforceTarget, error) {
	name := strings.TrimSpace(flagUser)
	if name == "" {
		name = os.Getenv("SUDO_USER")
	}
	if name == "" {
		return enforceTarget{}, usageErr("the agent must not run as root, and this was not started with sudo: " +
			"name the account the agent runs as with --user <name>")
	}
	u, err := user.Lookup(name)
	if err != nil {
		if id, aerr := strconv.Atoi(name); aerr == nil {
			u, err = user.LookupId(strconv.Itoa(id))
		}
	}
	if err != nil {
		return enforceTarget{}, usageErr("no account named %q on this host", name)
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return enforceTarget{}, usageErr("the account %q has no numeric uid", name)
	}
	if uid == 0 {
		return enforceTarget{}, usageErr("the agent must not run as root (uid 0): an agent with root's " +
			"privileges could undo its own enforcement. Name an ordinary account with --user")
	}
	t := enforceTarget{name: u.Username, uid: uint32(uid), gid: uint32(gid), home: u.HomeDir,
		runtimeDir: runtimeDirOf(u.Uid)}
	if ids, err := u.GroupIds(); err == nil {
		for _, s := range ids {
			if g, perr := strconv.ParseUint(s, 10, 32); perr == nil {
				t.groups = append(t.groups, uint32(g))
			}
		}
	}
	if len(t.groups) == 0 {
		t.groups = []uint32{t.gid}
	}
	return t, nil
}

// invokerFile names one of the sudo invoker's whisper files when root's own context has
// none: read, never written, and only when it is a regular file the invoker owns (never a
// link). Root's context is where everything enforce WRITES goes, so nothing in the invoker's
// home is ever created or changed by a process running as root.
func invokerFile(t enforceTarget, rootPath, leaf string) string {
	if _, err := os.Lstat(rootPath); err == nil {
		return ""
	}
	if !filepath.IsAbs(t.home) {
		return "" // no invoker (not run through sudo): root's own files are the only ones
	}
	p := filepath.Join(t.home, ".config", "whisper", leaf)
	if ownedRegularFile(p, int(t.uid)) {
		return p
	}
	return ""
}

// enforceSignals holds INT, TERM, HUP and QUIT from the connect until the agent exists, so a signal
// in that time ends the run through its ordinary teardown instead of killing the CLI with the /128
// still held at the box. ctx is cancelled by the first one.
type enforceSignals struct {
	ch       chan os.Signal
	caught   atomic.Int32
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	finished chan struct{}
	stopOnce sync.Once
	names    func() // hands the signals back to the fleet names' own watch
	// notDone is what an interruption says was not done; empty keeps the enforced run's wording.
	notDone string
}

func armEnforceSignals() *enforceSignals {
	s := &enforceSignals{ch: make(chan os.Signal, 1), done: make(chan struct{}), finished: make(chan struct{})}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	signal.Notify(s.ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	s.names = whaleFleetNames.stops.leaveTo(stopSignals...)
	go func() {
		defer close(s.finished)
		select {
		case sig := <-s.ch:
			s.note(sig)
		case <-s.done:
			select { // one that arrived as the handler went still counts
			case sig := <-s.ch:
				s.note(sig)
			default:
			}
		}
	}()
	return s
}

func (s *enforceSignals) note(sig os.Signal) {
	if ss, ok := sig.(syscall.Signal); ok {
		s.caught.Store(int32(ss))
	}
	s.cancel()
}

// stop lets the signals go and waits until what was caught is settled. Idempotent.
func (s *enforceSignals) stop() {
	s.stopOnce.Do(func() {
		s.names()
		signal.Stop(s.ch)
		close(s.done)
		<-s.finished
	})
}

// interrupted is the error a signal before the agent started ends the run with: exit status
// 128 plus the signal's number, as a shell reports a process the signal ended.
func (s *enforceSignals) interrupted() error {
	n := s.caught.Load()
	if n == 0 {
		return nil
	}
	sig := syscall.Signal(n)
	if s.notDone != "" {
		return &exitCodeError{code: 128 + int(n), msg: "interrupted (" + sig.String() + ") before it was done, so " + s.notDone}
	}
	return &exitCodeError{code: 128 + int(n), msg: "interrupted (" + sig.String() + ") before the agent started, so it was not started"}
}

// forwardSignals passes each signal on fwd to the agent's init until it has been reaped.
func forwardSignals(fwd <-chan os.Signal, reaped <-chan struct{}, pid int) {
	for {
		select {
		case <-reaped:
			return
		case sig := <-fwd:
			select {
			case <-reaped:
				return
			default:
			}
			if ss, ok := sig.(syscall.Signal); ok {
				_ = syscall.Kill(pid, ss)
			}
		}
	}
}

// runtimeDirOf is the account's XDG runtime directory where the platform has one (systemd's
// /run/user/<uid>); macOS has none, and enforcedEnv sets the variable only for a directory that exists.
func runtimeDirOf(uid string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return "/run/user/" + uid
}
