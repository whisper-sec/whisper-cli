// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"context"
	"net/netip"
	"time"
)

// nameservice_pair.go is a tunnel whose config names two resolvers: the account's own address on
// one node and its twin on the other. The second is asked when the first is silent, so one lost path does
// not take every name with it.
//
// Behind the two stands what stands behind one: at bring-up the ladder in nameservice.go goes on to its
// fallbacks, with the time it always had for them. A refusal by policy, from either, is an answer and ends
// the walk. A config that names one address never gets here.

// secondResolverAfter is how long a lookup waits for one resolver before it asks the other as well. A
// resolver inside the tunnel answers in about 0.1 s, so half a second of silence is worth a second
// question and is short enough to sit through. The first may still answer after that and is then used.
const secondResolverAfter = 500 * time.Millisecond

// resolverPair is the two resolvers of the config, in its order.
type resolverPair struct {
	first, second netip.Addr
	// secondRefused: the second refused the control question by policy, so names stay on it.
	secondRefused bool
}

// pairOf is the pair of named and the first of second, or nil when that is not two addresses.
func pairOf(named netip.Addr, second []netip.Addr) *resolverPair {
	if !named.IsValid() || len(second) == 0 || !second[0].IsValid() || second[0] == named {
		return nil
	}
	return &resolverPair{first: named, second: second[0]}
}

// other is the one of the pair that r is not.
func (p *resolverPair) other(r netip.Addr) netip.Addr {
	if r == p.second {
		return p.first
	}
	return p.second
}

// probePair asks the pair the control question: the second once the first has been silent for
// secondResolverAfter, or at once when the first gave no usable answer. Both share the one slice of the
// bring-up budget that a single resolver has, so the fallbacks keep theirs. The first is heard out before
// the second counts: its answer is preferred, and its refusal by policy is final.
func (n *nameService) probePair(ctx context.Context, stack tunnelStack) (first, second probeResult) {
	ctx, cancel := context.WithTimeout(ctx, deadlinesFor(stack).perResolver)
	defer cancel()
	ask := func(r netip.Addr) <-chan probeResult {
		out := make(chan probeResult, 1) // room for the result, so the goroutine is never left behind
		go func() { out <- n.probeRecursion(ctx, stack, r) }()
		return out
	}
	fromFirst := ask(n.pair.first)
	var fromSecond <-chan probeResult
	timer := time.NewTimer(secondAfter(stack))
	defer timer.Stop()
	select {
	case first = <-fromFirst:
	case <-timer.C:
		fromSecond = ask(n.pair.second)
		first = <-fromFirst
	}
	if first.ok || first.policyRefusal() {
		return first, probeResult{}
	}
	if fromSecond == nil {
		fromSecond = ask(n.pair.second)
	}
	return first, <-fromSecond
}

// judgeSecond reads the second's reply after the first gave no usable answer: the sentence to add, the
// resolver to use, and the outcome. probeSilent here means "nothing settled", and the ladder goes on.
func (n *nameService) judgeSecond(res probeResult) (string, netip.Addr, probeOutcome) {
	second := n.pair.second
	switch {
	case res.ok:
		return "Names are being resolved through " + second.String() + ", the second resolver of this" +
			" tunnel's config, so they still leave from your /128.", second, probeConfirmed
	case res.policyRefusal():
		n.pair.secondRefused, n.policyRefused = true, true
		return "The second resolver of its config, " + second.String() + ", refused the control query by" +
			" policy: " + res.reason + ". Names stay on it, so that policy keeps applying; names it allows" +
			" still resolve.", netip.Addr{}, probeAnswered
	case res.replied:
		return "The second resolver of its config, " + second.String() + ", does not resolve them either. ",
			netip.Addr{}, probeSilent
	}
	return "The second resolver of its config, " + second.String() + ", did not reply either. ",
		netip.Addr{}, probeSilent
}

// secondAfter is stack's own wait before the second question, or secondResolverAfter.
func secondAfter(stack tunnelStack) time.Duration {
	if wait := deadlinesFor(stack).second; wait > 0 {
		return wait
	}
	return secondResolverAfter
}

// lookup asks the resolver in use one question. With a pair it asks the other one too once the first has
// been silent for secondResolverAfter, or at once when it cannot be reached. Everything ends with ctx, so
// a lookup takes no longer than it did with one resolver.
//
// Any reply of the resolver in use settles it: a refusal is an answer, never a reason to ask elsewhere.
// The other one settles it with an address or with "no such name"; its errors wait for the first.
// A reply that policy emptied ends in a *policyRefused, whichever of the two sent it.
func (n *nameService) lookup(
	ctx context.Context, stack tunnelStack, name string, qtype uint16,
) (uint8, []netip.Addr, error) {
	if n.pair == nil {
		rcode, answers, raw, _, err := dnsQueryRaw(ctx, stack, n.resolver, name, qtype)
		return rcode, answers, whyNoAddress(raw, answers, err)
	}
	type result struct {
		inUse   bool
		rcode   uint8
		answers []netip.Addr
		raw     []byte
		replied bool
		err     error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, 2) // room for both, so neither goroutine is left behind
	ask := func(server netip.Addr, inUse bool) {
		rcode, answers, raw, replied, err := dnsQueryRaw(ctx, stack, server, name, qtype)
		results <- result{inUse, rcode, answers, raw, replied, err}
	}
	timer := time.NewTimer(secondAfter(stack))
	defer timer.Stop()
	go ask(n.resolver, true)
	asked := false
	askOther := func() {
		if !asked {
			asked = true
			go ask(n.pair.other(n.resolver), false)
		}
	}
	var kept *result // what to say when nothing settles it: the other's error reply, or the silence
	for got := 0; got < 2; {
		select {
		case <-timer.C:
			askOther()
		case r := <-results:
			got++
			if r.replied && (r.inUse || (r.err == nil && (r.rcode == 0 || r.rcode == 3))) {
				return r.rcode, r.answers, whyNoAddress(r.raw, r.answers, r.err)
			}
			if kept == nil || (r.replied && !kept.replied) {
				kept = &r
			}
			askOther()
		}
	}
	return kept.rcode, kept.answers, whyNoAddress(kept.raw, kept.answers, kept.err)
}
