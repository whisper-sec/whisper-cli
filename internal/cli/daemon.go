// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/idkey"
	"github.com/whisper-sec/whisper-cli/internal/privilege"
	"github.com/whisper-sec/whisper-cli/internal/procalive"
	"github.com/whisper-sec/whisper-cli/internal/projcfg"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/wgtun"
)

// daemon.go is the hidden `__connect-daemon` subcommand the `--ensure` re-exec lands in. It
// brings the project's tunnel up on the PINNED deterministic port and HOLDS it for the whole
// session (Background-rooted proxy + auto-reconnect for the WG tier), exactly like a
// persistent `whisper connect` - only headless, port-pinned, and detached from the launching
// shell. It is hidden because users never invoke it directly; `init` and `connect --ensure`
// spawn it.

// newConnectDaemonCmd is the hidden, internal daemon mode. It reads `.whisper/config` (via
// --config), brings up the tunnel on the pinned port, writes the pidfile, and parks until
// SIGINT/SIGTERM. On any bring-up failure it exits non-zero (the parent's port-probe then
// reports the connection didn't come up).
func newConnectDaemonCmd() *cobra.Command {
	var configFlag string
	cmd := &cobra.Command{
		Use:    "__connect-daemon",
		Hidden: true,
		Args:   cobraNoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, cfg, err := loadProjectConfig(configFlag)
			if err != nil {
				return err
			}
			return runConnectDaemon(p, cfg, false, nil)
		},
	}
	cmd.Flags().StringVar(&configFlag, "config", "", "path to the project's .whisper/config")
	return cmd
}

// runConnectDaemon is the daemon body: op:connect for the project's agent+tier → bring up the
// local proxy/tunnel on the PINNED port → hold until a signal. It is the same shared connect
// path every surface uses, with the deterministic port threaded in and a headless hold. The
// bearer/WG key stay in this process's memory (never written to the pidfile or config).
//
// It is a package var so a command test can stub the daemon body (assert the daemon WOULD run
// without a live network).
//
// asked is the runner's own stop, closed when the service manager stops the service (nil for the
// rootless daemon, which has only signals). The daemon takes its stop ONCE, here, before any
// network work, and every wait it makes from then on watches that one stop: the agent lookup, each
// connect attempt, the backoff between them, the refused and down holds, and the serving
// hold.
var runConnectDaemon = func(p projcfg.Paths, cfg projcfg.Config, supervised bool, asked <-chan struct{}) error {
	stop, releaseStop := watchDaemonStop(asked)
	defer releaseStop()

	// Fail-fast idempotency guard. If another daemon already holds the pinned port, this is a
	// duplicate spawn - a raced or false-negative `--ensure` probe. The connection is already
	// up, so exit cleanly and INSTANTLY: no wasted op:connect, no half-built tunnel, and above
	// all no lingering process. (A simultaneous double-spawn that both pass this check is still
	// caught by the real bind collision in connectAndVerifyOnPort below - the loser returns an
	// error and exits - so a duplicate daemon can never survive.)
	port, ensured := resolveDaemonPort(cfg.Port, supervised)
	if ensured {
		return nil // a live whisper proxy already answers there - nothing to do
	}
	cfg.Port = port
	// The routes of a service that was killed go now, whatever the connect below runs into, and this
	// daemon's own go with it.
	whaleFleetNames.begin()
	defer whaleFleetNames.end()

	c, err := resolveClient(true, false)
	if err != nil {
		return err
	}

	// The project config may carry the agent as a human display name (the same
	// liberal-accept every interactive surface has) - resolve it through the SHARED
	// resolver so op:connect gets the /128/id it understands. A /128 or "" passes
	// through with zero round-trips. Project state is explicit (never the persisted
	// agent file), so the stale-FILE fallback does not apply here.
	sel := strings.TrimSpace(cfg.Agent)
	if sel == "" {
		// A connect with no selector lets the control plane pick one of the account's agents and
		// replace its peer, so a config that names no agent is refused, never guessed.
		return errNoProjectAgent
	}
	sel = hostAgentAddr(c.Credential().Value, sel)
	// A rootless daemon rides out a control API that is away for a moment, within the same budget
	// as a foreground connect; a supervised one keeps trying for good and needs no budget.
	var wait *controlWait
	if !supervised {
		wait = newControlWait(c, func() error {
			if stopAsked(stop) {
				return errControlWaitStopped
			}
			return nil
		})
	}
	for {
		cxSel, cancelSel := ctxUntilStop(stop)
		resolved, rerr := resolveAgentArg(c, cxSel, sel, false, "")
		cancelSel()
		if stopAsked(stop) {
			return nil // asked to stop while looking the agent up: nothing is held, nothing published
		}
		if rerr == nil {
			sel = resolved
			break
		}
		// A definitive refusal (no such agent, a key the control plane rejects) is held as a
		// published "refused" state rather than a crash loop the service manager restarts
		// forever, so `service install --now` and `service status` say why within seconds.
		if !supervised {
			again, werr := wait.next(rerr)
			switch {
			case again:
				continue
			case errors.Is(werr, errControlWaitStopped):
				return nil
			}
			return werr
		}
		// Transient (no route, the control plane unreachable): a supervised daemon keeps trying.
		// Returning here used to leave the service "active" with no connection behind it until
		// someone restarted it.
		if classifyRenewErr(rerr) != renewFinal {
			if stopped := holdDownFn(sel, cfg.Port, rerr, stop); stopped {
				return nil
			}
			continue
		}
		if stopped := holdRefusedFn(sel, cfg.Port, rerr, stop); stopped {
			return nil
		}
	}

	args := map[string]any{}
	if sel != "" {
		args["agent"] = sel
	}
	tier := projcfg.NormalizeTier(cfg.Tier)
	if tier != "" {
		args["tier"] = tier
	}
	// The ports `whisper service install --accept` recorded, opened on every tunnel this daemon
	// brings up for as long as it runs. A section that cannot be honoured is said once and costs
	// the accept, never the host's connection.
	if remove := daemonAcceptPlan(c, cfg, tier); remove != nil {
		defer remove()
	}
	// Who besides this daemon may use its forwarder without the credential.
	daemonSharePlan(cfg, supervised, p.ConfigFile)
	// --tier wireguard: mint a local WG keypair (+ the identity keypair); only the public
	// halves go to the server. No-op for socks5. (Same best-practice flow as every other
	// connect surface.) The identity key's persistence handle is the RESOLVED selector, so a
	// name-spelled config reuses the same key file as its /128 spelling.
	var wgKey *wgtun.Keypair
	var idKey *idkey.Keypair
	if isWireGuardTier(tier) {
		wgKey, err = prepareWireGuard(tier, args)
		if err != nil {
			return err
		}
		idKey, err = prepareIdentityKey(tier, args, sel)
		if err != nil {
			return err
		}
		bindBirthFor(c, args, idKey) // the birth is good with this client's key only
	}
	keys := newConnectKeys(wgKey, idKey, true) // the daemon's tunnel takes direct peers

	// Connect + verify with BOUNDED retry (the false-"up" companion fix): a failed op:connect
	// or a failed egress verify used to kill the daemon on the spot, so a transient serving-side
	// fault turned the flagship `init claude` into a dead port. Each attempt is the full
	// sequence (op:connect → bring-up on the pinned port → verify; a failed verify already tore
	// the proxy down, so the port is free to rebind); between attempts we back off, and if a
	// raced twin daemon claimed the port meanwhile we exit cleanly - already ensured. The same
	// keys/args are reused across attempts (the server's re-pin is idempotent). Bounded: after
	// the schedule is exhausted the last error is returned (never an unbounded spin).
	// The same shared per-/128 lock an interactive connect holds, for the daemon's life.
	agentLock, lerr := lockAgentForConnect(sel)
	if lerr != nil {
		return lerr
	}
	defer func() { agentLock.Release() }()
	var sess *egressSession
	for attempt := 0; ; attempt++ {
		var aerr error
		sess, aerr = daemonConnectAttempt(c, cfg, keys, args, stop)
		if stopAsked(stop) {
			// The stop landed during the attempt, which it cancelled. Whatever the attempt
			// brought up is taken down here, before any record names it, and the daemon ends
			// now rather than at the service manager's stop grace with its record left behind.
			if aerr == nil && sess != nil {
				sess.Stop()
			}
			return nil
		}
		if aerr == nil {
			break
		}
		// A definitive refusal is not retried on the transient schedule; a supervised daemon
		// publishes it and asks again on the slow one (holdRefused). Transient errors (no route,
		// the control plane unreachable, a 5xx) keep the backoff below.
		if supervised && classifyRenewErr(aerr) == renewFinal {
			if stopped := holdRefusedFn(sel, cfg.Port, aerr, stop); stopped {
				return nil
			}
			attempt = -1
			continue
		}
		if _, away := client.ControlAway(aerr); away && wait != nil && controlWaitBudget > 0 {
			again, werr := wait.next(aerr)
			switch {
			case errors.Is(werr, errControlWaitStopped):
				return nil
			case !again:
				return werr
			case cfg.Port > 0 && probeWhisperProxy(cfg.Port):
				return nil // another live daemon took the port meanwhile - already ensured
			}
			attempt-- // an absent API spends the wait's budget, not the tries kept for a real fault
			continue
		}
		if attempt >= len(daemonRetryBackoff) {
			if !supervised {
				return aerr
			}
			// A supervised daemon never gives up on a transient fault: it publishes that it is
			// down and why, and keeps asking on the slow schedule. Returning used to end the
			// connection for good while the unit stayed "active".
			if stopped := holdDownFn(sel, cfg.Port, aerr, stop); stopped {
				return nil
			}
			attempt = len(daemonRetryBackoff) - 1
			if cfg.Port > 0 && probeWhisperProxy(cfg.Port) {
				return nil
			}
			continue
		}
		backoff := time.NewTimer(daemonRetryBackoff[attempt])
		select {
		case <-stop:
			backoff.Stop()
			return nil
		case <-backoff.C:
		}
		if cfg.Port > 0 && probeWhisperProxy(cfg.Port) {
			return nil // another live daemon took the port while we backed off - already ensured
		}
	}
	// From here the hold owns the session and stops whatever is current when it ends.
	if agentLock == nil {
		if agentLock, lerr = lockAgentForConnect(sess.addr); lerr != nil {
			sess.Stop()
			return lerr
		}
	}

	// An optional observer of this daemon's live egress session. Nil unless a build
	// installs one; where nothing sets it, the daemon simply does not tap. A nil here
	// means no tap, rather than a tap that does nothing while looking like one.
	if onEgressSession != nil {
		onEgressSession(sess)
	}

	// Say where it serves, once, in the form a user pastes. A persistent egress daemon
	// whose address appears in no log and no status line is a product that stops one line
	// short of being usable: the port used to be whatever the kernel handed out, it changed
	// on every restart, and the only way to find it was ss against the unit's MainPID.
	announceDaemonEndpoint(sess)

	// A Tier 1 tunnel whose box drops its peer is re-connected by the hold (session_renew.go).
	if isWireGuardTier(sess.tier) {
		sess.renew = renewerFor(c, args, sess, false, sel)
		sess.renew.supervised = supervised
	}
	if supervised {
		// Mark the record as the service's, so `whisper service status` names this session
		// on the port it actually serves, wherever that is.
		markServiceRecord(sess.recordPath)
	}

	// Refresh the pidfile with OUR pid (the spawn wrote the parent-observed child pid; this is
	// the authoritative one and lets `whisper status` / teardown find the live daemon). A refused
	// write stays refused, and is said: on stderr, which a service manager keeps, and in the
	// session record, so `whisper status` names it from any shell.
	if err := writePIDFile(p.PIDFile, os.Getpid()); err != nil {
		note := pidfileRefusal(p.PIDFile, err)
		daemonLogf("whisper: %s", note)
		// On the session, not in a record update: the hold writes the record from the session,
		// and a renewal writes a fresh one, so this is the one place it survives both.
		sess.pidfileRefused = note
	}

	holdDaemonUntilSignal(p, sess, stop)
	return nil
}

// hostAgentAddr is the /128 of this host's own agent when sel names that agent and key is its
// own: the bound marker beside the key file already says which it is, so a connection that
// holds nothing but its agent's key asks nobody at boot. Any other selector is returned as it is.
func hostAgentAddr(key, sel string) string {
	keyFile := client.DefaultKeyFile()
	in, _ := readKeyFile(keyFile)
	if in != key || !strings.EqualFold(heldAgentKey(keyFile), sel) {
		return sel
	}
	id, ok := client.ReadBoundFile(client.DefaultBoundFile())
	if !ok || !strings.EqualFold(id.Agent, sel) || !id.Addr.IsValid() {
		return sel
	}
	return id.Addr.String()
}

// daemonRetryBackoff is the bounded backoff schedule between daemon connect+verify attempts
// (total attempts = len + 1). ~15s of accumulated backoff rides out a transient control-plane
// or verify fault without turning the daemon into an unbounded retry loop. A package var so a
// test can shrink it to run instantly.
var daemonRetryBackoff = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
}

// daemonConnectAttempt runs ONE full daemon connect sequence: op:connect for the project's
// agent+tier, bring the local proxy/tunnel up on the PINNED port, fold the egress verify in.
// NOT via the connectAndVerify stub seam - the daemon binds a REAL port. On any failure the
// attempt's session is already torn down (connectAndVerifyOnPort stops it on a failed verify),
// so the caller may retry cleanly.
//
// A stop cancels the attempt's context, so a stop that lands mid-connect ends it at once instead of
// after the attempt's own timeout.
func daemonConnectAttempt(c *client.Client, cfg projcfg.Config, keys *connectKeys, args map[string]any, stop <-chan struct{}) (*egressSession, error) {
	cx, cancel := ctxUntilStop(stop)
	defer cancel()
	// Each attempt declares the socket it will bind. A failed attempt's tunnel took its socket
	// down with it, so the next one opens and declares another rather than resending a port that
	// nothing holds any more; one the bring-up never took is let go on the way out.
	keys.holdUnderlay()
	keys.declareUnderlay(args)
	defer keys.releaseHold()
	env, err := opConnect(cx, c, args)
	if err != nil {
		return nil, err
	}
	if perr := envelopeError(env); perr != nil {
		return nil, perr
	}
	settleIdentity(args, env.Result, keys)
	sess, err := connectAndVerifyOnPort(cx, c, env.Result, displayName(env.Result), keys, cfg.Port)
	if sess != nil {
		sess.keys = keys // the renewal re-adds this peer with this very key
	}
	return sess, err
}

// holdDaemonUntilSignal parks the daemon until SIGINT/SIGTERM, then tears the tunnel down and
// removes the pidfile so a later `--ensure` re-spawns cleanly. A package var so a test can
// return immediately instead of parking on a real signal; holdDaemonUntilSignalLive is the real
// body, which a test can also drive with its own tick and signal.
//
// The daemon registers its held session in the local session registry (and clears it on
// teardown), so a one-shot never opens a competing op:connect for the /128 this daemon serves.
var holdDaemonUntilSignal = holdDaemonUntilSignalLive

func holdDaemonUntilSignalLive(p projcfg.Paths, sess *egressSession, stop <-chan struct{}) {
	defer removeOwnPIDFile(p.PIDFile)
	if stopAsked(stop) {
		// Asked to stop before the hold began: publish nothing, take the session down.
		sess.Stop()
		return
	}
	// stop was taken when the daemon started, before this record is visible, so no stop can
	// be missed: one that lands after the write ends the supervisor below, which clears it.
	writeSessionRecord(sess)
	// Watch the session until the stop, renewing a Tier 1 tunnel whose box has dropped it,
	// then stop whatever session is current and clear its record. The supervisor also returns
	// when another Whisper proxy has taken this port over, which for a daemon means the
	// connection is already ensured.
	superviseUntilSignalFrom(sess, daemonLogf, stop)
}

// watchDaemonStop is the daemon's one stop, taken when it starts and kept for its whole life. It
// closes on SIGINT or SIGTERM, on a service manager's stopAllHolds, or when asked closes. The
// daemon logs that it received the stop, so the journal carries its own receipt and not only the
// service manager's "Stopping".
//
// Taking it once, before the first connect attempt, is the point. The holds used to take their stop channel and their signal subscription themselves, as
// they began. A stop that landed while the daemon was still in its first connect attempt closed a
// channel no hold held and delivered a signal nobody was subscribed to, so the hold that began
// next waited out its whole retry. The process then ended at the service manager's stop grace,
// and the hold's deferred cleanup never ran, which left a record naming a dead pid.
func watchDaemonStop(asked <-chan struct{}) (stop <-chan struct{}, release func()) {
	stopping := holdsStopping()
	sigs, stopSigs := daemonStopSignals()
	logf := daemonLogf
	out := make(chan struct{})
	quit := make(chan struct{})
	go func() {
		select {
		case <-sigs:
		case <-stopping:
		case <-asked: // nil for the rootless daemon: never ready
		case <-quit:
			return
		}
		logf("whisper: connection daemon: stop received, closing the connection")
		close(out)
	}()
	var once sync.Once
	return out, func() {
		once.Do(func() {
			stopSigs()
			close(quit)
		})
	}
}

// daemonStopSignals subscribes the daemon's stop to SIGINT and SIGTERM; a seam so a test can
// deliver one. It is its own seam, not superviseSignals, so a test that drives the serving hold's
// signals does not also end the daemon around it.
var daemonStopSignals = notifyStopSignals

// stopAsked reports whether stop has closed, without waiting.
func stopAsked(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// ctxUntilStop is ctx() that a stop also cancels: a call in flight when the daemon is asked to
// stop ends then, not at its own timeout.
func ctxUntilStop(stop <-chan struct{}) (context.Context, context.CancelFunc) {
	cx, cancel := ctx()
	if stop == nil {
		return cx, cancel
	}
	// The stop ends the life itself, so it also ends the egress check, which may outlast cx.
	life, end := context.WithCancel(context.Background())
	go func() {
		select {
		case <-stop:
			end()
		case <-life.Done():
		}
	}()
	context.AfterFunc(life, cancel)
	if commandLife(cx) != nil {
		cx = context.WithValue(cx, commandLifeKey{}, life)
	}
	return cx, end
}

// removeOwnPIDFile removes the pidfile only while it still names this process. A daemon that
// stood down for a replacement must not take the replacement's pidfile with it.
func removeOwnPIDFile(path string) {
	b, err := secfile.ReadFileTrusted(path)
	if err != nil {
		return
	}
	if pid, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && pid == os.Getpid() {
		if privilege.TrustedPathsForFiles() {
			_ = secfile.Remove(path)
			return
		}
		_ = os.Remove(path)
	}
}

// writePIDFile records pid in the project's pidfile, creating .whisper/ when it is missing.
//
// The pidfile lives in the project, a tree an ordinary user owns, and a root run (`sudo whisper
// connect --ensure`, or the daemon it spawns) must never follow a link planted at the pidfile's
// name or at .whisper itself, nor rewrite a second name for another file. Acting as root it goes
// through secfile, which walks without following links and writes by temp file and rename; for
// an ordinary user the plain calls stay, because writing through the user's own link is harmless.
func writePIDFile(path string, pid int) error {
	data := []byte(strconv.Itoa(pid) + "\n")
	if privilege.TrustedPathsForFiles() {
		if err := secfile.MkdirAllFor(path); err != nil {
			return err
		}
		return secfile.WriteFileAtomicMode(path, data, 0o600)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// pidfileRefusal is the one line that says a pidfile was not written: the path, then the reason
// in the words of whatever refused it. The reason is the error's own text with its path taken off
// when that is the path already named, so the line reads "<path>: <reason>" once, not twice.
func pidfileRefusal(path string, err error) string {
	reason := err.Error()
	var pe *os.PathError
	if errors.As(err, &pe) {
		reason = pe.Err.Error()
		if pe.Path != path {
			reason = pe.Path + ": " + reason
		}
	}
	return "not writing the pidfile: " + path + ": " + reason
}

// removeRootSafe is os.Remove that, running as root, reaches the name without following a link a
// user could have planted above it, so a directory swapped for a link cannot send the unlink to a
// file of the same name elsewhere. An ordinary user, and Windows, keep the plain call.
func removeRootSafe(path string) error {
	if privilege.FollowsNoLinks() {
		return secfile.Remove(path)
	}
	return os.Remove(path)
}

// onEgressSession is an optional observer of live daemon-held egress sessions. Nil
// unless a build installs one; where nothing sets it, the daemon simply does not tap.
// Declared beside its only call site, so the seam is visible from the code that
// depends on it.
var onEgressSession func(*egressSession)

// daemonLogf is the daemon's one line out. Stderr, because that is what a service manager
// captures into the journal and what the rootless daemon's parent shell shows.
var daemonLogf = func(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

// announceDaemonEndpoint prints the address the daemon serves and the identity it serves
// from, in the two lines a reader needs and no more.
//
// It is the counterpart of the "connection up on 127.0.0.1:<port>" that interactive
// `whisper connect` has always printed. The daemon printed nothing, which was survivable
// while its port came from `whisper init` (the project config named it) and became the whole
// problem once a host install could bind an ephemeral one.
func announceDaemonEndpoint(sess *egressSession) {
	if sess == nil || strings.TrimSpace(sess.endpoint) == "" {
		return
	}
	if addr := strings.TrimSpace(sess.addr); addr != "" {
		daemonLogf("whisper: connection daemon: serving %s, egress from %s", sess.endpoint, addr)
	} else {
		daemonLogf("whisper: connection daemon: serving %s", sess.endpoint)
	}
	daemonLogf("whisper: connection daemon: export ALL_PROXY=%s", sess.endpoint)
}

// resolveDaemonPort decides which loopback port this daemon should serve on, and whether it
// should run at all.
//
// It returns (port, alreadyEnsured). alreadyEnsured means a LIVE Whisper proxy is already
// answering the pinned port, so this process is a duplicate spawn and should exit cleanly.
//
// The distinction it draws is the whole point. The pinned port being busy used to mean
// exactly one thing, "the daemon is already up", and the process exited 0. That reading was
// safe while the port came from `whisper init` (derived from the project path, so a
// collision really was our own twin) and became unsafe the moment a HOST install pinned the
// documented default: 1080 is a port other things take. A daemon that exits 0 under
// Restart=always leaves systemd reporting the service active forever while the host has no
// egress at all, which is worse than either honest outcome.
//
// So: ours, exit. Someone else's, take a free port and say so. A pinned port is a
// preference, not a precondition (be liberal in what we accept), and announceDaemonEndpoint
// then prints whatever was actually bound.
func resolveDaemonPort(pinned int, supervised bool) (int, bool) {
	if pinned <= 0 {
		return pinned, false
	}
	guard, lerr := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(pinned)))
	if lerr == nil {
		// Release immediately so the real egress front-end can bind it below. The race
		// this leaves is closed by the real bind: a loser there returns an error and exits.
		_ = guard.Close()
		return pinned, false
	}
	ours := probeWhisperProxy(pinned)
	if ours && !supervised {
		return pinned, true
	}
	held := "something that is not a Whisper proxy"
	if ours {
		// A Whisper proxy, but not this service's: an older unit, or a `whisper connect`
		// somebody left running. Found on a lab host where a legacy whisper-egress unit
		// had held 1080 since boot, which made the newly installed service exit 0 on every
		// start while systemd reported it active and the host had no service egress at all.
		held = "another Whisper proxy this service does not own"
	}
	daemonLogf("whisper: connection daemon: 127.0.0.1:%d is held by %s - serving on a free "+
		"port instead", pinned, held)
	return 0, false
}

// supervised, the daemon body's third argument, marks a run as the installed unit's daemon
// rather than a rootless `connect --ensure` spawn. It is a PARAMETER and not a package-level
// flag on purpose: a flag set by the run-mode command stays set for the life of the process,
// which in a test binary is the life of every later test, and the first draft of this leaked
// exactly that way into TestRunConnectDaemon_BindFirstGuard.
//
// The two callers have opposite right answers for one question: what a busy pinned port
// means. A rootless spawn that finds our proxy already there IS the duplicate it was worried
// about, and exiting cleanly is correct. A SERVICE was installed and started deliberately,
// so exiting cleanly leaves systemd reporting it active over a host with no egress, the one
// outcome worse than a visible failure. Supervised, a busy port is never "already ensured".

// errNoProjectAgent refuses a project config that names no agent: a connect with no selector lets
// the control plane pick one of the account's agents and replace its peer.
var errNoProjectAgent = usageErr("the project's .whisper/config names no agent, so there is nothing to connect: " +
	"re-run 'whisper init' with --agent {agent} or --name {name}")

// daemonAcceptPlan turns the config's accept section into the process's plan, or returns nil
// when there is nothing to accept or it cannot be honoured.
func daemonAcceptPlan(c *client.Client, cfg projcfg.Config, tier string) (remove func()) {
	req, err := acceptRequestFromConfig(cfg.Accept, daemonLogf)
	if err != nil {
		daemonLogf("whisper: the config's accept section cannot be used (%v), so no port is accepted. The connection is unaffected", err)
		return nil
	}
	if req == nil {
		return nil
	}
	if !isWireGuardTier(tier) {
		daemonLogf("whisper: the config asks to accept %s, which answers on this node's own /128, and only the routed "+
			"tier has one. This config runs %s, so no port is accepted: re-run `whisper service install --tier wireguard --accept ...`",
			strings.Join(cfg.Accept.Ports, ", "), orVal(tier, "socks5"))
		return nil
	}
	fcx, cancel := context.WithTimeout(context.Background(), acceptStartupBudget)
	defer cancel()
	return installAcceptPlan(newAcceptPlan(fcx, c, req, daemonLogf))
}

// refusedRetryEvery is how long a supervised daemon whose connect was definitively refused waits
// before asking again. The refusal may be fixed meanwhile (the agent re-created, the key renewed),
// so it does ask again, just not on the transient schedule. A var so tests run instantly.
var refusedRetryEvery = 5 * time.Minute

// holdRefusedFn is holdRefused; a seam for tests.
var holdRefusedFn = holdRefused

// downRetryEvery is how long a supervised daemon waits between attempts once the quick backoff
// is spent on a transient fault. A var so tests run instantly.
var downRetryEvery = 30 * time.Second

// holdDownFn is holdDown; a seam for tests.
var holdDownFn = holdDown

// holdRefused publishes a "refused" holder record for this daemon's port, so `whisper service
// status` and `service install --now` see the refusal and its reason at once, then waits for a
// stop or the next try. It returns true when the daemon was asked to stop, with the record removed.
// stop is the daemon's (watchDaemonStop).
func holdRefused(addr string, port int, err error, stop <-chan struct{}) (stopped bool) {
	reason := refusalReason(err)
	daemonLogf("whisper: connection daemon: the Whisper side refused this connection (%s); asking again in %s. "+
		"Fix the cause (the agent in the config, or the key), or `whisper service install --agent <id>`", reason, refusedRetryEvery)
	return holdState(addr, port, tunnelRefused, reason, refusedRetryEvery, stop)
}

// holdDown is holdRefused for a transient fault: published as "down", tried again sooner.
func holdDown(addr string, port int, err error, stop <-chan struct{}) (stopped bool) {
	reason := refusalReason(err)
	daemonLogf("whisper: connection daemon: could not connect (%s); trying again in %s", reason, downRetryEvery)
	return holdState(addr, port, tunnelDown, reason, downRetryEvery, stop)
}

// holdState publishes the holder record and waits for the next try or the stop. The stop is the
// daemon's, taken when it started and so before this record is visible: a stop that landed at any
// point since during a connect attempt included, reaches this holder. One that already
// landed publishes nothing.
func holdState(addr string, port int, state, reason string, wait time.Duration, stop <-chan struct{}) (stopped bool) {
	if stopAsked(stop) {
		return true
	}
	now := time.Now()
	path := publishHolderRecord(addr, port, state, reason, now, now.Add(wait))
	defer func() {
		if path != "" && ownsSessionRecord(path) {
			removeSessionRecordAt(path)
		}
	}()
	holderPublished()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-stop:
		return true
	case <-t.C:
		return false
	}
}

// holderPublished runs once a holder's record is visible. A no-op; tests use it to land a stop in
// the window between the publish and the wait.
var holderPublished = func() {}

// publishHolderRecord writes the record of a supervised holder that serves nothing yet: refused,
// or down on a transient fault. Alive (its pid), between sessions (no proxy), and when it asks
// next. The same registries, in the same order, as writeSessionRecord; no credential, since no
// proxy runs.
func publishHolderRecord(addr string, port int, state, reason string, since, next time.Time) string {
	if strings.TrimSpace(addr) == "" || port <= 0 {
		return ""
	}
	rec := sessionRecord{
		Addr: addr, Endpoint: "socks5h://127.0.0.1:" + strconv.Itoa(port), Tier: "socks5", Port: port,
		PID: os.Getpid(), Started: procalive.Self(), TunnelState: state, TunnelSince: since.UTC(), TunnelReason: reason,
		NoProxy: true, ReconnectingAt: next.UTC(), Service: true,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return ""
	}
	name := fmt.Sprintf("%s-%d.json", flattenAddr(addr), port)
	type dst struct {
		dir           string
		mode, dirMode os.FileMode
		machine       bool
	}
	dsts := []dst{{sessionsDirFn(), 0o600, 0o700, false}, {machineSessionsDirFn(), 0o644, 0o755, true}}
	if geteuidFn() == 0 {
		dsts[0], dsts[1] = dsts[1], dsts[0]
	}
	for _, d := range dsts {
		if strings.TrimSpace(d.dir) == "" || makeSessionsDir(d.dir, d.dirMode) != nil || hardenSessionsDir(d.dir, d.machine) != nil {
			continue
		}
		path := filepath.Join(d.dir, name)
		if writeFileAtomic(path, b, d.mode) == nil {
			return path
		}
	}
	return ""
}
