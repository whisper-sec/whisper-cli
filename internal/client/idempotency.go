// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Every control write carries an Idempotency-Key, and every retry of that write carries the same one,
// so a retry after an answer the node could not resolve applies at most once. Without a key the node
// draws a fresh op key per request, and a retried register can mint a second agent.
const (
	// IdempotencyKeyHeader names the client's key for one control write.
	IdempotencyKeyHeader = "Idempotency-Key"
	// idempotencyKeyWire is the header's map key on a request: lower case, so net/http's own replay
	// rule does not read it (see query).
	idempotencyKeyWire = "idempotency-key"
	// OpKeyHeader is where a node puts the op key on a 503 for a write whose outcome it does not know;
	// a retry sends it back as the Idempotency-Key.
	OpKeyHeader = "X-Whisper-Op-Key"
	// maxIdempotencyKey is the longest key the front door accepts and relays.
	maxIdempotencyKey = 255
	// maxWriteRetries bounds the resends of one write after a 503 that named its op key.
	maxWriteRetries = 2
	// maxRetryWait caps a Retry-After hint, so a server that asks for an hour does not hold the CLI.
	maxRetryWait = 5 * time.Second
)

// newIdempotencyKey returns 128 random bits as 32 hex characters: unique per write, never derived
// from anything a second client could also derive.
var newIdempotencyKey = func() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail on a supported platform; a key that is not random would be worse
		// than none, so send none and let the node draw its own.
		return ""
	}
	return hex.EncodeToString(b[:])
}

// validIdempotencyKey mirrors the front door's rule: 1 to 255 printable ASCII characters, not blank.
func validIdempotencyKey(v string) bool {
	if strings.TrimSpace(v) == "" || len(v) > maxIdempotencyKey {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// writeIdempotencyKey picks the key one write carries: none for a read (readOnlyOp, the same allowlist
// the replay guard trusts, so one list decides what is a read); the caller's own
// idempotency_key argument when it gave one (the node reads a header and an argument with different
// values as a conflict, so they are always the same value); else a fresh random key.
func writeIdempotencyKey(op string, args map[string]any) string {
	if readOnlyOp(op) {
		return ""
	}
	if v := callerIdempotencyKey(args); v != "" {
		if validIdempotencyKey(v) {
			return v
		}
		return "" // the node refuses the argument and says why; a different header would only add a conflict
	}
	return newIdempotencyKey()
}

// writeKeyCtx carries the key of one write that its caller may send more than once.
type writeKeyCtx struct{}

// NewWriteKey is a fresh key for WithWriteKey.
func NewWriteKey() string { return newIdempotencyKey() }

// WithWriteKey makes a write sent under ctx carry key as its Idempotency-Key, so the tries of one
// write that a caller repeats itself, after an answer that never came, are one write to a server
// that tells writes apart by that header. It is for one op with unchanged arguments; an
// idempotency_key argument still goes first.
func WithWriteKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, writeKeyCtx{}, key)
}

// heldWriteKey is the key WithWriteKey put on ctx for this write, or "".
func heldWriteKey(ctx context.Context, op string, args map[string]any) string {
	if readOnlyOp(op) || callerIdempotencyKey(args) != "" {
		return ""
	}
	k, _ := ctx.Value(writeKeyCtx{}).(string)
	return k
}

// callerIdempotencyKey is the idempotency_key argument the caller gave, or "".
func callerIdempotencyKey(args map[string]any) string {
	if v, ok := args["idempotency_key"].(string); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return ""
}

// retryWait reads a Retry-After of whole seconds, defaulting to one second and capped at maxRetryWait.
func retryWait(h http.Header) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && s >= 0 {
		if d := time.Duration(s) * time.Second; d < maxRetryWait {
			return d
		}
		return maxRetryWait
	}
	return time.Second
}
