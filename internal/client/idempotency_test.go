// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every control write carries an Idempotency-Key, and a retry carries the same one.

const okRegister = `{"ok":true,"status":200,"result":{"agent":"a1"}}`

type idemRecorder struct {
	mu   sync.Mutex
	keys []string // the Idempotency-Key of each request, "" when absent
	n    []int    // how many Idempotency-Key headers each request carried
}

func (r *idemRecorder) add(h http.Header) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = append(r.keys, h.Get(IdempotencyKeyHeader))
	r.n = append(r.n, len(h.Values(IdempotencyKeyHeader)))
}

func idemClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(Config{ControlURL: srv.URL, HTTPClient: srv.Client(), Cred: Credential{Value: "k", Source: SourceFlag}})
}

func answer(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// The acceptance test: a node that loses the outcome of a register answers 503 with the op key and
// dedupes on the key. The CLI resends with the same key and the register applies once.
func TestAgents_RetriedRegisterAppliesOnce(t *testing.T) {
	var rec idemRecorder
	var mu sync.Mutex
	applied := map[string]int{} // the node's dedupe: effective op id (here the key) -> applies
	calls := 0
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		rec.add(r.Header)
		k := r.Header.Get(IdempotencyKeyHeader)
		mu.Lock()
		calls++
		first := calls == 1
		if applied[k] == 0 {
			applied[k]++ // the write commits; on the first call the answer is lost
		}
		mu.Unlock()
		if first {
			w.Header().Set(OpKeyHeader, k)
			w.Header().Set("Retry-After", "0")
			answer(w, 503, `{"ok":false,"status":503,"error":{"reason":"WRITE_OUTCOME_UNKNOWN","detail":"retry with the op key"}}`)
			return
		}
		answer(w, 200, okRegister)
	})
	env, err := c.Agents(context.Background(), "register", map[string]any{"name": "bot"})
	if err != nil || env == nil || !env.Ok {
		t.Fatalf("register: env=%+v err=%v", env, err)
	}
	if len(rec.keys) != 2 {
		t.Fatalf("requests = %d, want 2 (one 503, one retry)", len(rec.keys))
	}
	if rec.keys[0] == "" || rec.keys[0] != rec.keys[1] {
		t.Fatalf("keys = %q, want one non-empty key sent twice", rec.keys)
	}
	if len(applied) != 1 || applied[rec.keys[0]] != 1 {
		t.Fatalf("applied = %v, want one register applied once", applied)
	}
}

func TestAgents_EveryWriteCarriesOneFreshKey(t *testing.T) {
	var rec idemRecorder
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		answer(w, 200, okRegister)
	})
	for _, op := range []string{"register", "identity", "policy", "revoke", "connect", "host", "token"} {
		if _, err := c.Agents(context.Background(), op, map[string]any{"agent": "a1", "tier": "wireguard"}); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	seen := map[string]bool{}
	for i, k := range rec.keys {
		if rec.n[i] != 1 || len(k) != 32 || strings.Trim(k, "0123456789abcdef") != "" {
			t.Fatalf("request %d: key %q sent %d times, want one 32-hex key", i, k, rec.n[i])
		}
		if seen[k] {
			t.Fatalf("key %q reused across two different writes", k)
		}
		seen[k] = true
	}
}

func TestAgents_ReadsCarryNoKey(t *testing.T) {
	var rec idemRecorder
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		answer(w, 200, `{"ok":true,"status":200,"result":{}}`)
	})
	for _, op := range []string{"list", "logs", "lookups", "history", "agent", "trace", " LIST "} {
		_, _ = c.Agents(context.Background(), op, map[string]any{})
	}
	if _, err := c.Query(context.Background(), "RETURN 1"); err != nil {
		t.Fatal(err)
	}
	for i, n := range rec.n {
		if n != 0 {
			t.Fatalf("read %d carried an Idempotency-Key %q", i, rec.keys[i])
		}
	}
}

// --idempotency-key rides the register as its argument; the header carries the same value, because
// the node refuses a header and an argument that disagree.
func TestAgents_TheCallersOwnKeyIsTheHeader(t *testing.T) {
	var rec idemRecorder
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		answer(w, 200, okRegister)
	})
	_, _ = c.Agents(context.Background(), "register", map[string]any{"idempotency_key": "job-17"})
	_, _ = c.Agents(context.Background(), "register", map[string]any{"idempotency_key": "bad\nkey"})
	if rec.keys[0] != "job-17" {
		t.Fatalf("header = %q, want the caller's job-17", rec.keys[0])
	}
	if rec.n[1] != 0 {
		t.Fatalf("an invalid caller key sent a header %q; the node names the argument instead", rec.keys[1])
	}
}

// Today's node answers 503 without an op key and does not dedupe: resending would apply twice.
func TestAgents_A503WithoutAnOpKeyIsNotResent(t *testing.T) {
	var rec idemRecorder
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		answer(w, 503, `{"ok":false,"status":503,"error":{"reason":"busy"}}`)
	})
	env, _ := c.Agents(context.Background(), "register", map[string]any{"name": "bot"})
	if len(rec.keys) != 1 {
		t.Fatalf("requests = %d, want 1", len(rec.keys))
	}
	if env == nil || env.Ok {
		t.Fatalf("env = %+v, want the 503 surfaced", env)
	}
}

func TestAgents_ResendsAreBounded(t *testing.T) {
	var rec idemRecorder
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		w.Header().Set(OpKeyHeader, r.Header.Get(IdempotencyKeyHeader))
		w.Header().Set("Retry-After", "0")
		answer(w, 503, `{"ok":false,"status":503,"error":{"reason":"WRITE_OUTCOME_UNKNOWN"}}`)
	})
	_, _ = c.Agents(context.Background(), "register", map[string]any{"name": "bot"})
	if len(rec.keys) != 1+maxWriteRetries {
		t.Fatalf("requests = %d, want %d", len(rec.keys), 1+maxWriteRetries)
	}
	for _, k := range rec.keys {
		if k != rec.keys[0] {
			t.Fatalf("keys = %q, want the same key on every resend", rec.keys)
		}
	}
}

// The node's op key wins on the resend: it is the key the node bound the op to.
func TestAgents_TheResendCarriesTheNodesOpKey(t *testing.T) {
	var rec idemRecorder
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		if len(rec.keys) == 1 {
			w.Header().Set(OpKeyHeader, "node-op-key")
			w.Header().Set("Retry-After", "0")
			answer(w, 503, `{"ok":false,"status":503,"error":{"reason":"NO_WRITER"}}`)
			return
		}
		answer(w, 200, okRegister)
	})
	_, _ = c.Agents(context.Background(), "register", map[string]any{"name": "bot"})
	if len(rec.keys) != 2 || rec.keys[1] != "node-op-key" {
		t.Fatalf("keys = %q, want the resend to carry node-op-key", rec.keys)
	}
}

func TestAgents_AResendWaitsNoLongerThanTheContext(t *testing.T) {
	var rec idemRecorder
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		w.Header().Set(OpKeyHeader, r.Header.Get(IdempotencyKeyHeader))
		w.Header().Set("Retry-After", "3600")
		answer(w, 503, `{"ok":false,"status":503,"error":{"reason":"NO_WRITER"}}`)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	env, err := c.Agents(ctx, "register", map[string]any{"name": "bot"})
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("took %v; the wait must end with the context", took)
	}
	if err != nil || env == nil || env.Status != 503 || len(rec.keys) != 1 {
		t.Fatalf("env=%+v err=%v requests=%d, want the 503 back after one request", env, err, len(rec.keys))
	}
}

// The signed resend after a hosted-proof refusal is a new write: the refusal changed nothing and the
// arguments now differ, so reusing the key would replay the stored refusal.
func TestAgents_TheSignedResendIsANewWrite(t *testing.T) {
	var rec idemRecorder
	prev := HostedProofSigner
	t.Cleanup(func() { HostedProofSigner = prev })
	HostedProofSigner = func(args map[string]any, _ *ProblemError) bool {
		if _, done := args["identity_signature"]; done {
			return false
		}
		args["identity_signature"] = "sig"
		return true
	}
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		if len(rec.keys) == 1 {
			answer(w, 403, `{"ok":false,"status":403,"error":{"reason":"IDENTITY_SIGNATURE_REQUIRED"}}`)
			return
		}
		answer(w, 200, okRegister)
	})
	_, _ = c.Agents(context.Background(), "token", map[string]any{"agent": "a1"})
	if len(rec.keys) != 2 || rec.keys[0] == "" || rec.keys[1] == "" || rec.keys[0] == rec.keys[1] {
		t.Fatalf("keys = %q, want two different keys", rec.keys)
	}
}

func TestRetryWait(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"": time.Second, "x": time.Second, "-1": time.Second, "0": 0, "2": 2 * time.Second, "3600": maxRetryWait,
	} {
		h := http.Header{}
		if in != "" {
			h.Set("Retry-After", in)
		}
		if got := retryWait(h); got != want {
			t.Errorf("Retry-After %q: got %v, want %v", in, got, want)
		}
	}
}

func TestValidIdempotencyKey(t *testing.T) {
	for in, want := range map[string]bool{
		"job-17": true, "a b": true, "": false, "   ": false, "tab\tkey": false, "café": false,
		strings.Repeat("k", maxIdempotencyKey): true, strings.Repeat("k", maxIdempotencyKey+1): false,
	} {
		if got := validIdempotencyKey(in); got != want {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}

// net/http resends a POST it believes idempotent when a reused connection dies before the reply, and a
// canonical Idempotency-Key header is what makes it believe so. The write landed, so that resend would
// apply it twice: the key must not switch that rule on.
func TestAgents_ALostReplyOnAReusedConnectionIsNotResentByTheTransport(t *testing.T) {
	var mu sync.Mutex
	writes := 0
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if r.Header.Get(IdempotencyKeyHeader) == "" {
			answer(w, 200, `{"ok":true,"status":200,"result":{}}`) // the read that leaves a warm connection
			return
		}
		mu.Lock()
		writes++ // the write lands, then the reply is lost with the connection
		mu.Unlock()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_ = conn.Close()
	})
	if _, err := c.Agents(context.Background(), "list", map[string]any{}); err != nil {
		t.Fatalf("warm-up read: %v", err)
	}
	if _, err := c.Agents(context.Background(), "register", map[string]any{"name": "bot"}); err == nil {
		t.Fatal("a reply lost with the connection must surface as an error, not as a second send's answer")
	}
	mu.Lock()
	defer mu.Unlock()
	if writes != 1 {
		t.Fatalf("the write reached the node %d times, want exactly 1", writes)
	}
}

// The caller's own key cannot follow the signed resend: on the header it conflicts with nothing new and
// replays the refusal, and a fresh header would disagree with the argument. Refused, with a clear way out.
func TestAgents_TheSignedResendRefusesTheCallersOwnKey(t *testing.T) {
	var rec idemRecorder
	prev := HostedProofSigner
	t.Cleanup(func() { HostedProofSigner = prev })
	HostedProofSigner = func(args map[string]any, _ *ProblemError) bool {
		args["identity_signature"] = "sig"
		return true
	}
	c := idemClient(t, func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.Header)
		answer(w, 403, `{"ok":false,"status":403,"error":{"reason":"IDENTITY_SIGNATURE_REQUIRED"}}`)
	})
	_, err := c.Agents(context.Background(), "token", map[string]any{"agent": "a1", "idempotency_key": "job-9"})
	var pe *ProblemError
	if !errors.As(err, &pe) || pe.Type != LocalActionableType || !strings.Contains(pe.Detail, "without the key") {
		t.Fatalf("err = %v, want the local refusal naming the way out", err)
	}
	if len(rec.keys) != 1 || rec.keys[0] != "job-9" {
		t.Fatalf("keys = %q, want one request under the caller's key and no resend", rec.keys)
	}
}
