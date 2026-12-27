// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"context"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/egress"
)

// A command gives its calls 30 seconds. The check that a new session really leaves from the agent's
// address goes through the local proxy, and that proxy waits up to egress.DoorBudget for an egress
// that is not ready yet. So `whisper connect` gave up while its own proxy still waited. The check of
// an egress-tier session now has the proxy's time, and a little more for the request itself.
//
// `--timeout` is the person's own word and still bounds everything. The WireGuard tier has no such
// wait, so its check keeps the command's time, and a short time where Tier 1 is only tried first.
// A renewal that falls back to an egress tier keeps its short time on purpose: it is tried again.

// egressCheckLimit is the time of such a check. A var so tests run in moments.
var egressCheckLimit = egress.DoorBudget + 15*time.Second

// timeoutGiven says whether this command line carries --timeout. g.timeout alone cannot: it holds the
// default otherwise.
var timeoutGiven = func() bool { return false }

// commandLifeKey carries, inside a call's context, the context of the command itself: it ends when
// the command is asked to stop and has no time limit.
type commandLifeKey struct{}

// withCommandLife is life with itself put inside, unless the person set a time limit.
func withCommandLife(life context.Context) context.Context {
	if timeoutGiven() {
		return life
	}
	return context.WithValue(life, commandLifeKey{}, life)
}

// commandLife is the life cx carries, or nil when the check has to keep to cx.
func commandLife(cx context.Context) context.Context {
	life, _ := cx.Value(commandLifeKey{}).(context.Context)
	return life
}

// egressCheckContext is the context and the limit for the check of a session on tier.
func egressCheckContext(cx context.Context, tier string) (context.Context, time.Duration, context.CancelFunc) {
	life := commandLife(cx)
	if life == nil || isWireGuardTier(tier) || cx.Err() != nil {
		return cx, client.EchoTimeout, func() {}
	}
	cx, cancel := context.WithTimeout(life, egressCheckLimit)
	return cx, egressCheckLimit, cancel
}
