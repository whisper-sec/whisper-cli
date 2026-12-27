// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/projcfg"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// Every other test meets a control API that is there or a failure it wants at once, so the wait is
// off for them; the tests here switch it on.
func init() {
	controlWaitBudget = 0
	controlReady = func() error { return nil }
}

// controlReadyLive is the real controlReady, read before init puts the stub in its place.
var controlReadyLive = controlReady

const waitLine = "trying again for up to"

func allowControlWait(t *testing.T, budget time.Duration) {
	t.Helper()
	b, s := controlWaitBudget, controlWaitSteps
	controlWaitBudget, controlWaitSteps = budget, []time.Duration{10 * time.Millisecond}
	t.Cleanup(func() { controlWaitBudget, controlWaitSteps = b, s })
}

// onceSaid is a writer that closes seen when what was written to it holds line.
type onceSaid struct {
	line string
	seen chan struct{}
	got  []byte
	done bool
}

func (o *onceSaid) Write(b []byte) (int, error) {
	if o.got = append(o.got, b...); !o.done && bytes.Contains(o.got, []byte(o.line)) {
		o.done = true
		close(o.seen)
	}
	return len(b), nil
}

// lateControl runs start against the address of a control API that refuses connections at first and
// answers with h later: once start has said, through captureStd, that it waits, or, for a start whose
// words are not captured, when after has passed (more than zero). A clock would not do for a test that
// asserts the wait: on a busy host the start's first call can come after any delay chosen here, find the
// API there, and rightly not wait. A start that never says it waits meets no API until it gives up.
//
// When another process took the number meanwhile, start runs again on a fresh one; h was never reached
// then, so what it recorded is the last run's alone.
func lateControl(t *testing.T, h http.Handler, after time.Duration, start func(url string)) {
	t.Helper()
	testenv.NumberedPort(t, func(port int) error {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		lost := make(chan error, 1)
		done := make(chan struct{})
		said := &onceSaid{line: waitLine, seen: make(chan struct{})}
		var due <-chan time.Time
		if after > 0 {
			due = time.After(after)
		}
		stderrTap = said
		defer func() { stderrTap = nil }()
		go func() {
			select {
			case <-said.seen:
			case <-due:
			case <-done: // start ended without a wait: the bind below still tells whether another process answered it
			}
			l, err := net.Listen("tcp", addr)
			if err != nil {
				lost <- fmt.Errorf("%w: %w", testenv.ErrPortTaken, err)
				return
			}
			srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: h}}
			srv.Start()
			<-done
			srv.Close()
			lost <- nil
		}()
		start("http://" + addr)
		close(done)
		return <-lost
	})
}

// faultyControl is a control API with faults put in front of it, and every call it got.
type faultyControl struct {
	*httptest.Server
	mu    sync.Mutex
	calls []recordedCall
	keys  map[string]int // how many registers came under each Idempotency-Key
}

// faulty asks before(w, op, n) first, where n counts that op's calls from 1; true means it answered.
func faulty(t *testing.T, h http.Handler, before func(w http.ResponseWriter, op string, n int) bool) *faultyControl {
	t.Helper()
	f := &faultyControl{keys: map[string]int{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		op := sniffOp(string(raw))
		f.mu.Lock()
		f.calls = append(f.calls, recordedCall{op: op, body: string(raw)})
		if op == "register" {
			f.keys[r.Header.Get(client.IdempotencyKeyHeader)]++
		}
		f.mu.Unlock()
		if !before(w, op, len(f.bodies(op))) {
			r.Body = io.NopCloser(bytes.NewReader(raw))
			h.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *faultyControl) bodies(op string) (out []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c.op == op {
			out = append(out, c.body)
		}
	}
	return out
}

// cutConnection drops the call after it was read, with no reply.
func cutConnection(t *testing.T, w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Errorf("hijack: %v", err)
		return
	}
	_ = conn.Close()
}

func waitLines(stderr string) int { return strings.Count(stderr, waitLine) }

func TestAStartWhileTheControlAPIRefusesWaitsAndMakesOneAgent(t *testing.T) {
	saved := holdUntilSignal
	holdUntilSignal = func(s *egressSession) { s.Stop() }
	defer func() { holdUntilSignal = saved }()
	for _, tc := range []struct {
		name string
		args func(agentFile string) []string
	}{
		{"run", func(af string) []string {
			return []string{"run", "--name", "fresh", "--agent-file", af, "--tier", "wireguard", "--", "true"}
		}},
		{"run auto", func(af string) []string { return []string{"run", "--name", "fresh", "--agent-file", af, "--", "true"} }},
		{"connect", func(af string) []string { return []string{"connect", "--name", "fresh", "--agent-file", af} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pickHarness(t)
			allowControlWait(t, 20*time.Second)
			p := &pickPlane{agents: pickFleet}
			var url, stderr string
			var err error
			lateControl(t, p.serve(t).Config.Handler, 0, func(u string) {
				url = u
				stderr, err = runRoot(t, u, tc.args(filepath.Join(t.TempDir(), "agent"))...)
			})
			if err != nil {
				t.Fatalf("the start succeeds by itself once the control API is back: %v\n%s", err, stderr)
			}
			if n := len(p.bodies("register")); n != 1 {
				t.Fatalf("exactly one agent is made, got %d registers", n)
			}
			if waitLines(stderr) != 1 || !strings.Contains(stderr, strings.TrimPrefix(url, "http://")) {
				t.Fatalf("one line says what is waited for: %s", stderr)
			}
			if c := p.bodies("connect"); len(c) != 1 || !strings.Contains(c[0], "tier:'wireguard'") {
				t.Fatalf("the session lands on the routed tier: %v", c)
			}
		})
	}
}

func TestAControlAPIThatNeverComesBackEndsTheWaitWithItsAddress(t *testing.T) {
	pickHarness(t)
	allowControlWait(t, 400*time.Millisecond)
	addr, _ := testenv.RefusedPort(t)
	start := time.Now()
	stderr, err := runRoot(t, "http://"+addr, "run", "--name", "fresh", "--agent-file", filepath.Join(t.TempDir(), "a"), "--", "true")
	took := time.Since(start)
	var gone *controlAwayError
	if !errors.As(err, &gone) {
		t.Fatalf("the wait ends with its own error, got %v", err)
	}
	for _, want := range []string{addr, "run the same command again"} {
		if !strings.Contains(friendly(err), want) {
			t.Fatalf("the error names %q: %s", want, friendly(err))
		}
	}
	if took < 400*time.Millisecond || took > 10*time.Second {
		t.Fatalf("the wait lasts its budget, took %s", took)
	}
	if waitLines(stderr) != 1 {
		t.Fatalf("the wait is said once: %s", stderr)
	}
}

// When both tiers met an absent API in their own way, the start still waits; the error that names
// both is what a caller without a wait reads.
func TestBothTiersMeetingAnAbsentAPIAreWaitedFor(t *testing.T) {
	away := client.MarkAway(&client.ProblemError{Status: 503, Detail: "try later"}, "it answered 503")
	refused := &client.ProblemError{Status: 503, Detail: "no peer"}
	err := bothTiersFailed(&autoTierFailure{err: away}, &autoTierFailure{err: client.MarkAway(&client.ProblemError{Status: 502, Detail: "bad gateway"}, "it answered 502")})
	if why, ok := client.ControlAway(err); !ok || why != "it answered 502" || !strings.Contains(err.Error(), "couldn't connect on any tier") {
		t.Fatalf("away on both tiers is away, and names both: %v (%q, %v)", err, why, ok)
	}
	if _, ok := client.ControlAway(bothTiersFailed(&autoTierFailure{err: refused}, &autoTierFailure{err: away})); ok {
		t.Fatal("a tier that got an answer of its own ends the wait")
	}
}

func TestARealAnswerEndsTheStartAtOnce(t *testing.T) {
	for name, reply := range map[string]struct {
		status int
		body   string
	}{
		"a rejected key":     {401, `{"ok":false,"status":401,"error":{"status":401,"title":"UNAUTHORIZED","detail":"unknown key"}}`},
		"a missing right":    {403, `{"ok":false,"status":403,"error":{"status":403,"title":"FORBIDDEN","detail":"no scope"}}`},
		"a server's own bug": {500, `{"ok":false,"status":500,"error":{"status":500,"title":"INTERNAL","detail":"broken"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			pickHarness(t)
			allowControlWait(t, 20*time.Second)
			p := &pickPlane{agents: pickFleet}
			srv := faulty(t, p.serve(t).Config.Handler, func(w http.ResponseWriter, _ string, _ int) bool {
				w.WriteHeader(reply.status)
				_, _ = w.Write([]byte(reply.body))
				return true
			})
			stderr, err := runRoot(t, srv.URL, "run", "--name", "fresh", "--agent-file", filepath.Join(t.TempDir(), "a"), "--", "true")
			calls := len(srv.calls)
			if err == nil || calls != 1 || waitLines(stderr) != 0 {
				t.Fatalf("one call, no wait and an error; got %d calls, err %v: %s", calls, err, stderr)
			}
		})
	}
}

func TestAStartWaitsThroughGatewayErrors(t *testing.T) {
	for _, status := range []int{502, 503, 504} {
		pickHarness(t)
		allowControlWait(t, 20*time.Second)
		p := &pickPlane{agents: pickFleet}
		srv := faulty(t, p.serve(t).Config.Handler, func(w http.ResponseWriter, op string, n int) bool {
			if n > 2 {
				return false
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte("<html>try later</html>"))
			return true
		})
		stderr, err := runRoot(t, srv.URL, "run", "--agent", pickDemo, "--tier", "socks5", "--", "true")
		if err != nil || waitLines(stderr) != 1 {
			t.Fatalf("%d is waited out and said once: %v\n%s", status, err, stderr)
		}
	}
}

// The first register arrives and its reply is lost, as when the server stops with it in hand. The
// repeat carries the same arguments and the same Idempotency-Key, and a server tells registers apart
// by one or the other, so its answer names the agent the first one made. That agent is used, and no
// other is made.
func TestARegisterWhoseReplyIsLostIsNotMadeTwice(t *testing.T) {
	made := `{"ok":false,"status":409,"error":{"code":"ALREADY_REGISTERED","message":"an identical registration already produced agent ag_2165","agent":"ag_2165","address":"` + pickMinted + `"}}`
	busy := `{"ok":false,"status":409,"error":{"code":"REGISTER_IN_PROGRESS","message":"in progress"}}`
	running := `{"ok":false,"status":409,"error":{"code":"IDEMPOTENCY_IN_PROGRESS","message":"the same write is still running"}}`
	for name, answers := range map[string][]string{"named at once": {made}, "still being made first": {busy, running, made}} {
		t.Run(name, func(t *testing.T) {
			pickHarness(t)
			allowControlWait(t, 20*time.Second)
			p := &pickPlane{agents: pickFleet}
			srv := faulty(t, p.serve(t).Config.Handler, func(w http.ResponseWriter, op string, n int) bool {
				if op != "register" {
					return false
				}
				if n == 1 {
					cutConnection(t, w)
					return true
				}
				w.WriteHeader(409)
				_, _ = w.Write([]byte(answers[min(n-2, len(answers)-1)]))
				return true
			})
			stderr, err := runRoot(t, srv.URL, "run", "--create", "--name", "fresh", "--agent-file", filepath.Join(t.TempDir(), "a"),
				"--tier", "wireguard", "--", "true")
			if err != nil {
				t.Fatalf("the start goes on with the agent the first try made: %v\n%s", err, stderr)
			}
			bodies := srv.bodies("register")
			if len(bodies) != 1+len(answers) || len(slices.Compact(slices.Clone(bodies))) != 1 {
				t.Fatalf("every try sends the same register, got %q", bodies)
			}
			if len(srv.keys) != 1 || srv.keys[""] != 0 {
				t.Fatalf("every try is one write to a server that goes by the header, got %v", srv.keys)
			}
			if c := p.bodies("connect"); len(c) != 1 || !strings.Contains(c[0], pickMinted) {
				t.Fatalf("the agent the first try made is connected: %v", c)
			}
		})
	}
}

// Without a lost try of its own, a 409 is somebody else's agent and stays a refusal.
func TestAnAgentSomebodyElseMadeIsStillRefused(t *testing.T) {
	pickHarness(t)
	allowControlWait(t, 20*time.Second)
	p := &pickPlane{agents: pickFleet, registerReply: `{"ok":false,"status":409,"error":{"code":"ALREADY_REGISTERED",` +
		`"message":"an identical registration already produced agent ag_1","agent":"ag_1","address":"` + pickMinted + `"}}`}
	var stderr string
	var err error
	lateControl(t, p.serve(t).Config.Handler, 0, func(url string) {
		stderr, err = runRoot(t, url, "run", "--create", "--name", "fresh", "--agent-file", filepath.Join(t.TempDir(), "a"), "--", "true")
	})
	if n := len(p.bodies("register")); n != 1 || waitLines(stderr) != 1 {
		t.Fatalf("the refused tries were waited out and one register arrived, got %d: %s", n, stderr)
	}
	if err == nil || len(p.bodies("connect")) != 0 {
		t.Fatalf("a refused connection is no lost try, so the agent is not taken: %v", err)
	}
}

// A new agent's first routed connect publishes this host's key. A control API that is away for
// that connect has refused nothing, so the next try still offers the key.
func TestABirthOutlivesAnAbsentControlAPI(t *testing.T) {
	pickHarness(t)
	allowControlWait(t, 20*time.Second)
	p := &pickPlane{agents: pickFleet}
	n := 0
	p.connectHook = func(string) (int, string, bool) {
		n++
		return 503, "<html>try later</html>", n <= 4
	}
	stderr, err := runRoot(t, p.serve(t).URL, "run", "--create", "--name", "fresh", "--agent-file", filepath.Join(t.TempDir(), "a"),
		"--tier", "wireguard", "--", "true")
	if err != nil {
		t.Fatalf("run: %v\n%s", err, stderr)
	}
	c := p.bodies("connect")
	if last := c[len(c)-1]; !strings.Contains(last, "identity_public_key") {
		t.Fatalf("the connect that got through still offers this host's key: %s", last)
	}
	if strings.Contains(stderr, "--adopt-key") {
		t.Fatalf("nothing was declined, so nothing says so: %s", stderr)
	}
}

func TestEnsureAsksForTheControlAPIBeforeItStartsADaemon(t *testing.T) {
	pickHarness(t)
	allowControlWait(t, 20*time.Second)
	p := &pickPlane{agents: pickFleet}
	var stderr string
	var err error
	lateControl(t, p.serve(t).Config.Handler, 0, func(url string) {
		g = globalFlags{controlURL: url, key: "whisper_live_test"}
		_, stderr = captureStd(t, func() { err = controlReadyLive() })
	})
	if err != nil || waitLines(stderr) != 1 {
		t.Fatalf("the wait happens, and is said, in the command itself: %v\n%s", err, stderr)
	}

	for status, wantErr := range map[int]bool{401: true, 403: false, 500: false} {
		srv := faulty(t, nil, func(w http.ResponseWriter, _ string, _ int) bool {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"ok":false,"error":{"title":"NO","detail":"no"}}`))
			return true
		})
		g = globalFlags{controlURL: srv.URL, key: "whisper_live_test"}
		if err := controlReadyLive(); (err != nil) != wantErr {
			t.Fatalf("%d: only a rejected key stops the daemon from being started, got %v", status, err)
		}
	}
}

func TestARootlessDaemonRidesOutAnAbsentControlAPI(t *testing.T) {
	stubSessionsDir(t)
	stubMachineDir(t)
	shrinkDaemonBackoff(t, 0) // no tries to spare for a real fault, so only the wait can carry it
	allowControlWait(t, 20*time.Second)
	sig := stubDaemonStopSignals(t)
	t.Cleanup(stubWgBringUp(t, nil))
	stubVerifyEgress(t, func(int) error {
		sig <- os.Interrupt // up: end the daemon
		return nil
	})
	p := &pickPlane{agents: []agentChoice{{name: "scout", addr: pickDemo}}}
	var err error
	lateControl(t, p.serve(t).Config.Handler, 300*time.Millisecond, func(url string) {
		deepencli_globals(t, globalFlags{controlURL: url, key: "whisper_live_test", quiet: true, timeout: 5 * time.Second})
		done := make(chan error, 1)
		go func() {
			done <- runConnectDaemon(projcfg.PathsFor(t.TempDir()), projcfg.Config{Agent: pickDemo, Tier: "socks5"}, false, nil)
		}()
		select {
		case err = <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("the daemon neither came up nor ended")
		}
	})
	if err != nil {
		t.Fatalf("the daemon comes up once the control API is back: %v", err)
	}
	if len(p.bodies("connect")) != 1 {
		t.Fatalf("one connect got through, got %v", p.ops())
	}
}

func TestTheWaitEndsWhenItsHolderIsStopped(t *testing.T) {
	allowControlWait(t, 20*time.Second)
	w := &controlWait{url: "https://control.example/api", say: func(string) {}, stopped: func() error { return errControlWaitStopped }}
	start := time.Now()
	again, err := w.next(&client.UnreachableError{Err: &net.OpError{Op: "dial", Err: errors.New("x")}})
	if again || !errors.Is(err, errControlWaitStopped) || time.Since(start) > 5*time.Second {
		t.Fatalf("a stop ends the wait at once: %v %v", again, err)
	}
}

// A session hook asks with --quiet, and must not hold a session start for the control API: the
// daemon it starts waits by itself. Asked by hand, the same command waits first.
func TestAQuietEnsureLeavesTheWaitToItsDaemon(t *testing.T) {
	stubSessionsDir(t)
	savedReady, savedProbe, savedSpawn, savedG := controlReady, probeWhisperProxy, spawnConnectDaemon, g
	t.Cleanup(func() {
		controlReady, probeWhisperProxy, spawnConnectDaemon, g = savedReady, savedProbe, savedSpawn, savedG
	})
	root := t.TempDir()
	cfg := filepath.Join(root, ".whisper", "config")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(`{"schemaVersion":1,"agent":"2a04:2a01::2","tier":"socks5","port":29091}`), 0o600); err != nil { // agent block: the profile as connect writes it
		t.Fatal(err)
	}
	for quiet, want := range map[bool]int{true: 0, false: 1} {
		live, asked := false, 0
		probeWhisperProxy = func(int) bool { return live }
		controlReady = func() error { asked++; return nil }
		spawnConnectDaemon = func(projcfg.Paths) error {
			live = true
			writeSessionRecord(ownedSession("2a04:2a01::2", "socks5h://127.0.0.1:29091", "socks5")) // agent block: the same agent
			return nil
		}
		g = globalFlags{quiet: quiet}
		var err error
		captureStd(t, func() { err = runEnsure(cfg, 0) })
		if err != nil || !live || asked != want {
			t.Fatalf("quiet=%v: asked the control API %d times, want %d (daemon started %v): %v", quiet, asked, want, live, err)
		}
	}
}

// An enforced run's peer is exclusive to its key, so all tries of one run offer one key.
func TestAnEnforcedRunOffersOneWireGuardKey(t *testing.T) {
	one := &oneWireGuardKey{}
	seen := map[any]bool{}
	for range 3 {
		args := map[string]any{}
		kp, err := wireGuardKey(one.on(t.Context()), tierWireGuard, args)
		if err != nil || kp == nil || args["public_key"] != kp.PublicKeyBase64 {
			t.Fatalf("a try offers the key it holds: %v %v", args, err)
		}
		seen[args["public_key"]] = true
	}
	if len(seen) != 1 {
		t.Fatalf("one run, one key; got %d", len(seen))
	}
	args := map[string]any{}
	if _, err := wireGuardKey(t.Context(), tierWireGuard, args); err != nil || seen[args["public_key"]] {
		t.Fatalf("any other connect makes its own: %v", err)
	}
}
