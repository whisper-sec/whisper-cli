// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/enforce"
	"github.com/whisper-sec/whisper-cli/internal/idkey"
	"github.com/whisper-sec/whisper-cli/internal/sysexec"
	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

// run_enforce_darwin.go is `whisper run --enforce` on macOS. The
// agent runs as the invoking user in an audit session of its own; the transparent proxy of the
// Whisper network extension relays every TCP flow from that session into this CLI's local proxy,
// which leaves from the agent's /128 over the userspace WireGuard tunnel, and the extension's DNS
// proxy sends the session's lookups to the tunnel's resolvers. Other UDP from the session is closed.
// The order never leaves a window:
//
//  1. root (pf and the extension's registration socket need it), the agent's account (never root);
//  2. the agent picked by the one rule, its /128 locked on this host, no `whisper connect` beside it;
//  3. a fresh routed WireGuard connect, exclusive at the box, verified as the /128 through the very
//     proxy the extension will relay into;
//  4. the ICMP anchor, read back from pf and reached from its main ruleset (where the ruleset
//     does not reach it, the run goes on and states ICMP as a gap, as it does every row it cannot
//     close);
//  5. the agent held in its own audit session, not yet running;
//  6. that session registered with the extension, and confirmed for THIS session;
//  7. only then the agent runs.
//
// Losing the extension kills the session, and so does the end of the run; the extension kills it
// too when this CLI is gone. A failure at any step returns before the agent has run a single
// instruction of its own. There is no fallback to an unenforced run.
func runEnforced(agent, agentFile, tier, flagUser, name string, childArgs []string) error {
	// privilege:ok --enforce loads a pf anchor and registers with the root-only extension socket; it asks for uid 0 itself
	if os.Geteuid() != 0 {
		return usageErr("--enforce on macOS loads a pf anchor and registers the agent with the Whisper network " +
			"extension, which needs root: run it as `sudo whisper run --enforce -- <command>`")
	}
	if t := strings.ToLower(strings.TrimSpace(tier)); !isAutoTier(t) && !isWireGuardTier(t) {
		return usageErr("--enforce always uses the WireGuard tier (it is the one with a routed /128); drop --tier %s", tier)
	}
	if strings.TrimSpace(enforceSeccomp) != "" {
		return usageErr("--seccomp applies to the Linux namespace only; drop it on macOS")
	}
	target, err := resolveEnforceTarget(flagUser)
	if err != nil {
		return err
	}
	// The PATH the user started with, not the trusted one main installed (sysexec.HardenProcessPath).
	path, err := sysexec.LookUserPath(name)
	if err != nil {
		return usageErr("couldn't find %q to run - is it installed and on your PATH?", name)
	}
	if abs, aerr := filepath.Abs(path); aerr == nil {
		path = abs
	}
	dir, _ := os.Getwd()
	const notDone = "the agent was not started"

	keyFile := g.keyFile
	if keyFile == "" && g.key == "" && g.bearer == "" && os.Getenv("WHISPER_API_KEY") == "" {
		keyFile = invokerFile(target, client.DefaultKeyFile(), "key")
	}
	c, err := resolveClientFrom(true, false, keyFile)
	if err != nil {
		return err
	}
	identityBorrow = func(handle string) (*idkey.Keypair, bool) {
		p := filepath.Join(target.home, ".config", "whisper", "identity", filepath.Base(idkey.PathFor(handle)))
		if !ownedRegularFile(p, int(target.uid)) {
			return nil, false
		}
		kp, lerr := idkey.LoadFile(p)
		return kp, lerr == nil
	}
	if agentFile == "" && strings.TrimSpace(agent) == "" {
		agentFile = invokerFile(target, client.DefaultAgentFile(), "agent")
	}
	// The one selection rule (agent_pick.go), exactly as the Linux enforced run applies it:
	// never an agent the person did not name, never one created or saved by a root process.
	const command = "whisper run --enforce"
	wait := newControlWait(c, nil)
	pick, err := pickAgent(c, agentPickOpts{
		wait:  wait,
		agent: agent, agentFile: agentFile, create: g.create, name: g.name,
		useProject: true, noCreate: true, noSave: true, command: command,
		trustFile: invokerFile(target, defaultProjectTrustFile(), projectTrustLeaf),
	})
	if err != nil {
		return err
	}
	if _, gerr := projectGate(&pick, tierWireGuard, stdGuidedIO(), isInteractive(), false, "", command); gerr != nil {
		return gerr
	}
	sel := pick.sel
	if note := peerReplacementNote(pick, tierWireGuard); note != "" && !g.quiet {
		fmt.Fprintln(os.Stderr, note)
	}
	var lock *enforce.AgentLock
	defer func() { lock.Release() }()
	if a, perr := netip.ParseAddr(sel); perr == nil {
		if lock, err = enforce.LockExclusive(a); err != nil {
			return usageErr("%s", err.Error())
		}
	}
	cxr, cancelr := ctx()
	_, live := findLiveSession(cxr, c, sel)
	cancelr()
	if live {
		return usageErr("this agent is already connected by a running `whisper connect` on this host, and an " +
			"enforced agent needs a tunnel of its own. Name another agent with --agent (`whisper create <name>` " +
			"makes one), or stop that connect first")
	}

	logf := func(format string, args ...any) {
		if !g.quiet {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}
	// From the connect on, a signal must not kill the CLI before it lets the /128 go.
	early := armEnforceSignals()
	defer early.stop()

	base := enforcedConnectBase(sel)
	wait.stopped = early.interrupted // from here a signal is caught, so the wait has to look
	var env *client.Envelope
	var keys *connectKeys
	// direct=false: the agent's packets never take a direct path to a peer; the box is the way out.
	wgOnce := &oneWireGuardKey{}
	err = wait.do(func(cx context.Context) (aerr error) {
		cx = wgOnce.on(cx) // every try offers the same WireGuard key
		env, keys, aerr = connectTierEnvelope(cx, c, base, tierWireGuard, sel, false)
		return aerr
	})
	if err != nil {
		return err
	}
	holdAddr := ""
	if a, perr := netip.ParseAddr(sel); perr == nil {
		holdAddr = a.String()
	}
	hold := newEnforcedHold(c, base, keys, holdAddr, ctx, logf)
	hold.noteGrant(env.Result)
	var sess *egressSession
	// However the run ends from here, the /128 is let go at the box and the tunnel stopped.
	defer func() {
		stop := func() {}
		if sess != nil {
			stop = sess.Stop
		}
		hold.release(stop)
	}()
	ce, err := parseConnectEnvelope(env.Result)
	if err != nil {
		return err
	}
	hold.addr = ce.address
	if !hold.granted.Load() {
		logf("%s", notExclusiveNote(ce.address))
	}
	if err := early.interrupted(); err != nil {
		return err
	}
	if !ce.isWireGuard() {
		return &client.ProblemError{Status: 502, Detail: "the control plane did not return a WireGuard tunnel, so " + notDone}
	}
	if lock == nil {
		if a, perr := netip.ParseAddr(ce.address); perr == nil {
			if lock, err = enforce.LockExclusive(a); err != nil {
				return usageErr("%s", err.Error())
			}
		}
	}
	resolvers := wgtun.DNSServers(ce.wgDNS, ce.wgQuick)
	if len(resolvers) == 0 {
		return &client.ProblemError{Status: 502, Detail: "the control plane named no in-tunnel resolver, so the agent " +
			"would have no DNS; " + notDone}
	}
	cx2, cancel2 := ctx()
	sess, err = connectAndVerify(cx2, c, env.Result, displayName(env.Result), keys)
	cancel2()
	if err != nil {
		return err
	}
	if sess.tier != tierWireGuard {
		return &client.ProblemError{Status: 502, Detail: "the egress came up as tier " + sess.tier +
			", not the routed WireGuard tier, so " + notDone}
	}
	port, err := proxyPortOf(sess.endpoint)
	if err != nil {
		return &client.ProblemError{Status: 500, Detail: err.Error() + "; " + notDone}
	}
	// Verified again, here, through the very proxy the extension will relay into.
	vcx, vcancel := context.WithTimeout(early.ctx, 30*time.Second)
	observed, verr := c.ObservedEgressIP(vcx, sess.endpoint)
	vcancel()
	if err := early.interrupted(); err != nil {
		return err
	}
	if verr != nil || !sess.verified || !inWhisperRange(observed) || !sameIP(observed, ce.address) {
		why := "the echo saw " + observed
		if verr != nil {
			why = friendly(verr)
		}
		return &client.ProblemError{Status: 502, Detail: "the tunnel came up but its egress did not verify as " +
			ce.address + " (" + why + "), so " + notDone}
	}
	// Once the agent has run, the /128 is let go only if the box still routes it through this tunnel.
	hold.confirm = func() bool {
		pcx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer pcancel()
		ip, perr := c.ObservedEgressIP(pcx, sess.endpoint)
		return perr == nil && sameIP(ip, ce.address)
	}

	// A main ruleset that does not reach the anchor is a property of this Mac, not a fault of the
	// run: like every other way out the session cannot close, it is named as a gap and the run goes
	// on. A load that pf would not hold, or did not read back, is a fault and refuses the run.
	icmpRefused, icmpReach := true, enforce.PFReached
	releasePF, err := enforce.LoadICMPBlock()
	switch {
	case errors.Is(err, enforce.ErrICMPNotReached):
		icmpRefused, icmpReach, releasePF = false, enforce.ICMPReachOf(err), func() {}
		logf("whisper: %s; this run's ping leaves from this host's own address", strings.TrimPrefix(err.Error(), "enforce: "))
	case err != nil:
		return &client.ProblemError{Status: 500, Detail: strings.TrimPrefix(err.Error(), "enforce: ") + ", so " + notDone}
	}
	defer releasePF()
	// From here the host carries this run's anchor and pf reference. A signal whose default action
	// would kill the CLI without its teardown is caught and ends the run through the teardown
	// instead: the agent's session killed, the anchor and the reference released, the /128 let go.
	// SIGKILL and a fatal runtime error cannot be caught; the next enforced run, or the next
	// `whisper` as root, sweeps up after them (enforce.SweepICMPBlocks).
	//
	// tornMu orders that teardown against the main path: the teardown takes it and holds it to the
	// exit, and sets torn; main releases the agent only under the same lock after checking torn, so
	// an agent whose session was just killed is never let go by a main path still running.
	var tornMu sync.Mutex
	tornASID := int32(0)
	torn := false
	fatal := make(chan os.Signal, 1)
	signal.Notify(fatal, darwinFatalSignals...)
	defer signal.Stop(fatal)
	// SIGPIPE is caught and dropped rather than torn down on. `sudo whisper run --enforce ... 2>&1 |
	// head` closes the CLI's stderr when head exits; uncaught, the CLI's next line would kill it with
	// no teardown at all. Caught, that write fails with EPIPE, the CLI carries on, and the run ends
	// through its normal teardown when the agent does (the agent has the same pipe and gets its own
	// SIGPIPE). It is not a teardown signal because once SIGPIPE is caught, Go delivers it for every
	// EPIPE in the process, including the in-process proxy's sockets when a peer resets, which must
	// not end the run. signal.Ignore would also stop the death, but SIG_IGN is inherited across exec
	// and the agent would then never see its own SIGPIPE; a caught signal resets to the default.
	pipe := make(chan os.Signal, 16)
	signal.Notify(pipe, syscall.SIGPIPE)
	defer signal.Stop(pipe)
	go func() {
		for range pipe {
		}
	}()
	go func() {
		s := <-fatal
		tornMu.Lock() // held to the exit: the main path never resumes past this
		torn = true
		if tornASID > 0 {
			enforce.KillSession(tornASID)
		}
		releasePF()
		hold.release(sess.Stop)
		lock.Release()
		n := 0
		if ss, ok := s.(syscall.Signal); ok {
			n = int(ss)
		}
		fmt.Fprintf(os.Stderr, "whisper: %v: the enforced run was torn down (agent session killed%s)\n", s, icmpEnded(icmpRefused))
		whaleFleetNames.end() // os.Exit skips what Execute does last
		os.Exit(128 + n)
	}()

	held, err := enforce.StartHeld(enforce.AgentSpec{
		Path:   path,
		Args:   append([]string{name}, childArgs...),
		Env:    darwinEnforcedEnv(sysexec.UserEnviron(), target.name, target.home, sess.endpoint, ce.address, os.Getpid()),
		Dir:    dir,
		UID:    target.uid,
		GID:    target.gid,
		Groups: target.groups,
	})
	if err != nil {
		return &client.ProblemError{Status: 500, Detail: strings.TrimPrefix(err.Error(), "enforce: ") + "; " + notDone}
	}
	tornMu.Lock()
	tornASID = held.ASID
	tornMu.Unlock()
	reqd, err := enforce.NewRegister(held.ASID, int(port), resolvers, ce.address)
	if err != nil {
		held.Abort()
		return &client.ProblemError{Status: 500, Detail: strings.TrimPrefix(err.Error(), "enforce: ") + "; " + notDone}
	}
	reg, err := enforce.Registered(enforce.ExtensionSocket, reqd, 10*time.Second)
	if err != nil {
		held.Abort()
		return &client.ProblemError{Status: 503, Detail: strings.TrimPrefix(err.Error(), "enforce: ") + "; " + notDone}
	}

	label := firstNonBlank(displayName(env.Result), ce.address)
	icmpLine := "ICMP echo is refused host-wide for the run (its pf block read back loaded, and pf's main ruleset " +
		"reaches it)"
	if !icmpRefused {
		icmpLine = "ICMP echo is NOT refused (" + icmpReach.String() + ")"
	}
	logf("Enforced as %s - %s ✓ verified through the agent's proxy; audit session %d is registered with the "+
		"Whisper network extension, which is built to carry its TCP to this /128, send its DNS to the tunnel's "+
		"resolvers and close its other UDP (not yet measured on this build); %s", label, ce.address, held.ASID, icmpLine)
	logf("whisper: %s", enforce.DarwinEscapeNote(icmpReach))

	// The agent owns the terminal (its own foreground group), so Ctrl-C reaches it directly and the
	// CLI waits it out. A SIGTERM or SIGHUP sent to the CLI is passed on to the agent's group.
	fwd := make(chan os.Signal, 4)
	signal.Notify(fwd, syscall.SIGTERM, syscall.SIGHUP)
	defer whaleFleetNames.stops.leaveTo(stopSignals...)()
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	defer signal.Stop(fwd)
	early.stop()
	if err := early.interrupted(); err != nil {
		reg.Close()
		held.Abort()
		return err
	}
	asid := held.ASID
	reaped := make(chan struct{})
	go func() {
		for {
			select {
			case <-reaped:
				return
			case s := <-fwd:
				if ss, ok := s.(syscall.Signal); ok {
					held.Signal(ss)
				}
			}
		}
	}()
	go func() {
		select {
		case <-reaped:
		case <-reg.Lost():
			enforce.KillSession(asid)
			fmt.Fprintf(os.Stderr, "whisper: the Whisper network extension went away, so the agent's session was "+
				"killed (fail closed)\n")
		}
	}()
	tornMu.Lock()
	if torn {
		// Unreachable while the teardown holds the lock to its exit; kept so the order does not
		// rest on that alone.
		tornMu.Unlock()
		return &client.ProblemError{Status: 500, Detail: "the enforced run was torn down before the agent started"}
	}
	err = held.Release()
	tornMu.Unlock()
	if err != nil {
		close(reaped)
		reg.Close()
		held.Abort()
		return &client.ProblemError{Status: 500, Detail: "the agent's helper exited before it was released"}
	}
	code := held.Wait()
	close(reaped)
	// Whatever the agent left behind in its session (a daemon, a double fork) ends with the run.
	killed := enforce.KillSession(asid)
	reg.Close()
	releasePF()
	logf("whisper: enforced run ended; audit session %d deregistered, %d leftover processes stopped%s",
		asid, killed, icmpEnded(icmpRefused))
	// os.Exit runs no deferred call, so the /128, the tunnel and the lock are let go here.
	hold.release(sess.Stop)
	lock.Release()
	whaleFleetNames.end() // os.Exit skips what Execute does last
	os.Exit(code)
	return nil
}

// icmpEnded is what the run's end says about its ICMP anchor: removed, or nothing when it loaded none.
func icmpEnded(loaded bool) string {
	if loaded {
		return ", the ICMP anchor removed"
	}
	return ""
}

// darwinFatalSignals are the signals whose default action ends the process and which Go lets a
// program catch, beyond INT, TERM, HUP and QUIT, which the run already handles. ABRT, TRAP, SYS and
// ILL are caught only when sent (kill -ABRT); raised by a real fault they stay the runtime's crash,
// which the next sweep cleans up after. SIGPIPE is handled apart (see runEnforced). SIGPROF is left
// to the runtime's profiler; SIGKILL and SIGSTOP cannot be caught.
var darwinFatalSignals = []os.Signal{syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGALRM, syscall.SIGVTALRM,
	syscall.SIGXCPU, syscall.SIGXFSZ, syscall.SIGABRT, syscall.SIGTRAP, syscall.SIGSYS, syscall.SIGILL}
