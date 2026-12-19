// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/privilege"
	"github.com/whisper-sec/whisper-cli/internal/procalive"
	"github.com/whisper-sec/whisper-cli/internal/projcfg"
)

// ensure.go is the IDEMPOTENT, detached-daemon backbone behind `whisper connect --ensure`
// and `whisper init claude`:
//
// - probeWhisperProxy - is a LIVE whisper proxy already serving 127.0.0.1:<port>? (a real
// SOCKS5 handshake, so we never reuse a random foreign listener as if it were ours)
// - ensureDaemon - reuse a live one (exit 0), else spawn the tunnel DETACHED (setsid /
// DETACHED_PROCESS), write `.whisper/connect.pid`, and WAIT (bounded) until the port is
// live so --ensure is synchronous-enough for the user/hook.
// - runConnectDaemon - the hidden in-process daemon body the re-exec lands in: bring the
// tunnel up on the PINNED port and hold it (Background-rooted proxy + auto-reconnect).
//
// The daemon is the same op:connect → local proxy/tunnel the interactive `connect` uses, only
// pinned to the project's deterministic port and held headless. NO secret is ever written: the
// pidfile holds a PID, `.whisper/config` holds only the /128 + tier + port; the bearer/WG key
// live in the daemon's memory exactly as in every other connect path.

// ensureProbeTimeout bounds the quick "is the port already ours" handshake. Loopback, so a
// live proxy normally answers in single-digit ms - but a busy daemon (mid op:connect, serving
// other splices, or under a cold control-plane keepalive) can be briefly slower. Too tight a
// timeout false-negatives → a spurious duplicate spawn, so we keep a generous loopback budget;
// a genuinely dead/foreign port still fails fast (the TCP connect itself refuses immediately).
const ensureProbeTimeout = 2 * time.Second

// ensureStartupBudget bounds how long the PARENT waits for the freshly-spawned daemon to
// come up VERIFIED before returning. 10s comfortably covers op:connect + verify on a warm
// path; on a slow path the parent returns a clear (non-fatal for a hook) note and the daemon
// keeps coming up (and retrying) in the background. A var so a test can shrink the wait.
var ensureStartupBudget = 10 * time.Second

// ensurePollInterval is the parent's poll cadence while waiting for the daemon.
const ensurePollInterval = 150 * time.Millisecond

// probeWhisperProxy reports whether a LIVE whisper local proxy is already serving
// 127.0.0.1:<port>. It does a real SOCKS5 greeting offering both "no authentication" and
// username/password, and counts either 0x05 0x00 or 0x05 0x02 as "a whisper forwarder is here".
// A forwarder that wants this caller's credential is a live session refused to this caller by
// policy, and reporting it dead would send the caller to open a second session that replaces its
// tunnel. The probe ends before any credential is sent. This still tells a
// SOCKS5 forwarder from a random TCP listener that merely accepts the connection. Any error /
// unexpected reply means "not ours" (false).
//
// It is a package var so a command test can stub the network decision deterministically.
var probeWhisperProxy = func(port int) bool {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, ensureProbeTimeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ensureProbeTimeout))
	// SOCKS5 greeting: VER=5, NMETHODS=2, METHODS = no-auth, username/password.
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		return false
	}
	reply := make([]byte, 2)
	if _, err := readFull(conn, reply); err != nil {
		return false
	}
	return reply[0] == 0x05 && (reply[1] == 0x00 || reply[1] == 0x02)
}

// readFull reads exactly len(buf) bytes or returns the error (a tiny io.ReadFull without the
// import churn; the buffers here are 2 bytes).
func readFull(conn net.Conn, buf []byte) (int, error) {
	got := 0
	for got < len(buf) {
		n, err := conn.Read(buf[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// ensureDaemon is the idempotent core of `--ensure`. Given the resolved project config, it:
//
// 1. PROBE: if a live whisper proxy already serves cfg.Port AND the session registry holds a
// VERIFIED session for that port, it's already ensured → (port, alreadyLive=true, nil).
// Zero work, zero spawn - safe to call on every SessionStart.
// 2. SPAWN: else (after sweeping any stale registry record that still claims the dead port)
// re-exec THIS binary in the hidden daemon mode, DETACHED (setsid / DETACHED_PROCESS), so
// the tunnel outlives this command and the launching shell. Write the child PID to
// `.whisper/connect.pid`.
// 3. WAIT: poll (bounded by ensureStartupBudget) until the daemon is live AND VERIFIED.
//
// THE VERIFIED GATE (the false-"up" fix): the daemon's proxy binds the port BEFORE its egress
// verify runs (verify fetches the echo THROUGH the proxy), so a bare port-probe can see "live"
// during a verify that is about to FAIL - the daemon then tears down and the parent has already
// printed "connection: up" for a dead port. The port probe alone is therefore NEVER enough to
// report up. The verified marker is the session registry record: every holder (daemon,
// interactive connect, guided hold) writes it only AFTER its verify passes, and removes it on
// teardown - so probe+record together mean "serving AND verified", reusing the one mechanism
// that already exists rather than inventing a second handshake.
//
// It is a package var so command tests can stub the spawn (assert it WOULD start without
// forking a real daemon).
var ensureDaemon = func(p projcfg.Paths, cfg projcfg.Config) (port int, alreadyLive bool, err error) {
	port = cfg.Port
	if port <= 0 {
		return 0, false, &client.ProblemError{Status: 400,
			Detail: "no port in .whisper/config - re-run `whisper init claude`"}
	}
	if probeWhisperProxy(port) {
		if verifiedSessionOnPort(port) {
			return port, true, nil
		}
		// A whisper proxy answers but no verified session backs it yet - most likely a daemon
		// still inside its verify (a concurrent ensure, or a slow echo). The port is held, so
		// spawning a duplicate is pointless; wait (bounded) for the verified marker instead of
		// declaring up early.
		if waitForVerifiedProxy(port) {
			return port, false, nil
		}
		return port, false, ensureNotVerifiedErr(port)
	}
	// Nothing answers on the port, so any registry record still claiming it is a leftover from
	// a crashed/killed holder. Sweep it NOW, before the spawn - otherwise the stale record
	// could satisfy the verified gate while the fresh daemon is still mid-verify, reopening
	// the exact false-"up" race this gate exists to close.
	sweepStaleSessionRecordsForPort(port)
	if err := spawnConnectDaemon(p); err != nil {
		return port, false, err
	}
	// Wait until the daemon is live AND verified (bounded). The common path is sub-second
	// once op:connect returns; a daemon whose verify fails retries with backoff (see
	// runConnectDaemon), so a slow success can also land after this budget - the hook (or a
	// later --ensure) then finds it.
	if waitForVerifiedProxy(port) {
		return port, false, nil
	}
	return port, false, ensureNotVerifiedErr(port)
}

// waitForVerifiedProxy polls (bounded by ensureStartupBudget) until the port answers the
// SOCKS5 probe AND the session registry carries a verified session for it - the two together
// are the honest "up". Returns false when the budget expires first.
func waitForVerifiedProxy(port int) bool {
	deadline := time.Now().Add(ensureStartupBudget)
	for {
		if probeWhisperProxy(port) && verifiedSessionOnPort(port) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(ensurePollInterval)
	}
}

// verifiedSessionOnPort reports whether the session registry holds a record for a
// session serving this local port. Records are written only AFTER a session's egress verify
// passes, so a record is the verified marker the ensure gate needs.
func verifiedSessionOnPort(port int) bool {
	for _, rec := range readSessionRecords() {
		if rec.Port == port && !rec.NoProxy && rec.TunnelState != tunnelRefused {
			return true
		}
	}
	return false
}

// sweepStaleSessionRecordsForPort removes registry records claiming a port whose proxy does
// not answer - leftovers of a crashed/killed holder. Best-effort hygiene (the same lazy sweep
// findLiveSession and status apply), and load-bearing before a spawn: a stale record must
// never stand in as the verified marker for a daemon that hasn't verified yet.
func sweepStaleSessionRecordsForPort(port int) {
	for _, rec := range readSessionRecords() {
		if rec.Port == port && !probeWhisperProxy(rec.Port) && !heldWithoutProxy(rec) {
			removeSessionRecordAt(rec.path)
		}
	}
}

// ensureNotVerifiedErr is the honest not-up-yet result: the connection did not come up
// VERIFIED within the budget. Clear and actionable, never a false success - the daemon may
// still be retrying in the background, and `whisper status` now shows the real state.
func ensureNotVerifiedErr(port int) error {
	return &client.ProblemError{Status: 504,
		Detail: fmt.Sprintf("the Whisper connection didn't come up verified on port %d within %s - the daemon may still be connecting or retrying; check `whisper status`", port, ensureStartupBudget)}
}

// spawnConnectDaemon re-execs this binary in the hidden `__connect-daemon` mode, DETACHED, so
// the tunnel keeps running after the launching command/shell exits. It threads the project's
// config path + the global flags the daemon needs (the control URL override + key file, NOT the
// raw key - the daemon re-resolves the credential from the same ladder), writes the child PID to
// `.whisper/connect.pid`, and returns once the child is started (the parent then WAITs on the
// port). Stdout/stderr/stdin are detached to /dev/null so the daemon never writes to the user's
// terminal.
var spawnConnectDaemon = func(p projcfg.Paths) error {
	self, err := os.Executable()
	if err != nil || strings.TrimSpace(self) == "" {
		return &client.ProblemError{Status: 500,
			Detail: "couldn't locate the whisper binary to start the connection daemon"}
	}
	args := []string{"__connect-daemon", "--config", p.ConfigFile}
	// Forward only the SAFE, non-secret global overrides the daemon needs to re-resolve and
	// reach the control plane. The credential is re-resolved by the daemon from env/file/flag
	// - we forward the key-file override but NEVER the raw --key value on argv (it would show
	// in `ps`). If the run used --key explicitly, forward it via the environment instead.
	if g.controlURL != "" {
		args = append(args, "--control-url", g.controlURL)
	}
	if g.keyFile != "" {
		args = append(args, "--key-file", g.keyFile)
	}

	cmd := exec.Command(self, args...)
	cmd.Dir = p.Root
	// Detach stdio so the daemon never touches the user's terminal.
	if devnull, derr := os.OpenFile(os.DevNull, os.O_RDWR, 0); derr == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
		defer devnull.Close()
	}
	// Pass the raw key (if any) ONLY via the environment, never argv - env is not visible in
	// `ps` to other users and the daemon's key ladder reads WHISPER_API_KEY.
	cmd.Env = daemonEnv(os.Environ())
	applyDetach(cmd) // platform-specific: setsid (unix) / DETACHED_PROCESS (windows)

	if err := cmd.Start(); err != nil {
		return &client.ProblemError{Status: 500,
			Detail: "couldn't start the Whisper connection daemon - please try again"}
	}
	// Record the PID so `whisper status` / a teardown can find the daemon. A failure to write
	// the pidfile must not fail the ensure (the daemon is already running), and must not pass in
	// silence either: the refusal is kept for the verdict, which says it (ensurePIDFileNote).
	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	spawnPIDFileRefused = ""
	if err := writePIDFile(p.PIDFile, pid); err != nil {
		spawnPIDFileRefused = pidfileRefusal(p.PIDFile, err)
	}
	// We deliberately do NOT Wait() the child - it is a detached daemon that must outlive us.
	// Releasing it avoids leaving a zombie if the parent lingers.
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

// spawnPIDFileRefused is the pidfile refusal of this process's own spawn, "" when the write went
// through or nothing was spawned. One ensure runs per process, so one value is the whole story.
var spawnPIDFileRefused string

// ensurePIDFileNote is the pidfile refusal an --ensure verdict carries for the project's session
// on port: the daemon's own, from its record, which is the authoritative write, else the spawn's.
// "" when the pidfile was written.
//
// Only a record whose holder is alive counts, so a crashed daemon's leftover cannot put its old
// refusal on a healthy connection, and only one serving this project's agent, so another
// project's daemon on the same port cannot put its pidfile path in this project's verdict. The
// daemon marks its record a moment after it is verified, so the first ensure after a spawn may
// read the spawn's refusal instead; the two name the same path for the same reason.
func ensurePIDFileNote(port int, agent string) string {
	agent = strings.TrimSpace(agent)
	for _, rec := range readSessionRecords() {
		if rec.Port != port || rec.PIDFileRefused == "" || !pidAlive(rec.PID) || !procalive.SameStart(rec.PID, rec.Started) {
			continue
		}
		if looksLikeV6(agent) && !sameAddr(rec.Addr, agent) {
			continue
		}
		return rec.PIDFileRefused
	}
	return spawnPIDFileRefused
}

// daemonEnv forwards the parent environment to the daemon, injecting the raw --key value as
// WHISPER_API_KEY when one was passed on the command line (so the daemon's key ladder finds it
// WITHOUT the secret ever appearing on argv / in `ps`). Everything else is passed through.
func daemonEnv(base []string) []string {
	key := strings.TrimSpace(g.key)
	if key == "" {
		return base
	}
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if hasEnvKey(kv, "WHISPER_API_KEY") {
			continue // replace any inherited one with the explicit --key
		}
		out = append(out, kv)
	}
	return append(out, "WHISPER_API_KEY="+key)
}

// loadProjectConfig resolves the project config for an --ensure run: --config <path> when
// given, else `.whisper/config` discovered upward from the cwd. A missing config is a clear,
// actionable error ("run whisper init claude"), never an opaque failure.
func loadProjectConfig(configFlag string) (projcfg.Paths, projcfg.Config, error) {
	var p projcfg.Paths
	if cf := strings.TrimSpace(configFlag); cf != "" {
		// The config path pins the project root at its parent's parent (.whisper/config →
		// <root>/.whisper/config), so a hook can run from anywhere with just --config.
		abs, err := filepath.Abs(cf)
		if err == nil {
			cf = abs
		}
		root := filepath.Dir(filepath.Dir(cf)) // strip /.whisper/config
		p = projcfg.PathsFor(root)
		p.ConfigFile = cf // honour the exact path the caller named
		cfg, err := projcfg.Load(p)
		if err != nil {
			return p, projcfg.Config{}, err
		}
		if cfg == nil {
			return p, projcfg.Config{}, &client.ProblemError{Status: 404,
				Detail: fmt.Sprintf("no Whisper config at %s - run `whisper init claude` in the project", cf)}
		}
		return p, *cfg, nil
	}
	// No --config: discover `.whisper/config` from the cwd upward.
	root, cfg, err := discoverProjectConfig()
	if err != nil {
		return projcfg.Paths{}, projcfg.Config{}, err
	}
	return projcfg.PathsFor(root), cfg, nil
}

// discoverProjectConfig walks up from the cwd looking for a `.whisper/config`, returning the
// project root + the parsed config. Not found ⇒ a clear "run whisper init claude" error.
func discoverProjectConfig() (string, projcfg.Config, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", projcfg.Config{}, &client.ProblemError{Status: 500, Detail: "couldn't determine the working directory"}
	}
	dir := cwd
	// Root on unix, elevated or LocalSystem on Windows (privilege.TrustedPathsForFiles is both).
	asRoot := privilege.TrustedPathsForFiles()
	for {
		if asRoot && !projcfg.RootMayTrustDir(dir) {
			// Acting as root, a config is adopted only from a directory that just root or the
			// login that ran sudo can write. A shared directory such as /tmp, or one another
			// login owns, ends the search: anyone who can write there could have left a
			// .whisper/config for root to pick up. Elevated on Windows the rule is the same with
			// SYSTEM, Administrators and the running account in root's place, so the search
			// stops at the volume root, where any user may create C:\.whisper. --config names a
			// file and is not searched.
			if filepath.Dir(dir) == dir {
				// Nothing was skipped but the root itself, which every Windows volume opens to
				// all users: to the person reading, this is the ordinary "no config here".
				return "", projcfg.Config{}, &client.ProblemError{Status: 404,
					Detail: "no .whisper/config found here - run `whisper init claude` first"}
			}
			return "", projcfg.Config{}, &client.ProblemError{Status: 404,
				Detail: fmt.Sprintf("no .whisper/config found in a directory only %s can write (the search stopped at %s, which other users can write to) - pass --config <path>, or run `whisper init claude` in the project", trustedWriters(runtime.GOOS), dir)}
		}
		p := projcfg.PathsFor(dir)
		if cfg, lerr := projcfg.Load(p); lerr != nil {
			return "", projcfg.Config{}, lerr
		} else if cfg != nil {
			return dir, *cfg, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir { // reached the filesystem root
			return "", projcfg.Config{}, &client.ProblemError{Status: 404,
				Detail: "no .whisper/config found here - run `whisper init claude` first"}
		}
		dir = parent
	}
}

// trustedWriters names, for a message, who the config search trusts to have written a directory:
// root on unix; on Windows there is no root, and the elevated search trusts SYSTEM, the
// Administrators group and the running account.
func trustedWriters(goos string) string {
	if goos == "windows" {
		return "you, SYSTEM or Administrators"
	}
	return "you or root"
}
