// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"hash/maphash"
	"net/netip"
	"time"
)

// budget.go holds the relay's budgets, each charged by outcome to the party that caused it and never
// relay-wide, so one abusive party cannot spend another's share:
//
//   - failures (a bad MAC, an unknown key, an unknown relay key) to the SOURCE prefix, 50 per second;
//   - successful verifications to their own tunnel key, 1,000 per 10 s;
//   - nonce replies to their destination address AND port, 50 per second.
//
// Each is a fixed window per key. The first two are maps, swept when a key's window ends: a failure is only
// charged after a good nonce, which is bound to the address it was sent to, and a success to a listed tunnel
// key, so neither key can be spoofed and each map is bounded by real senders or by the list. The third is
// keyed by the remote address and port of a nonce request, which is spoofable at packet rate, so it is a
// fixed array of slots instead (slotCounter): its memory never grows and nothing has to walk it.

// windowCounter counts events per key in fixed windows.
type windowCounter[K comparable] struct {
	limit  int           `relay:"config"`
	window time.Duration `relay:"config"`
	m      map[K]*window `relay:"counter"`
}

type window struct {
	start time.Time `relay:"time"`
	n     int       `relay:"counter"`
}

func newWindowCounter[K comparable](limit int, every time.Duration) *windowCounter[K] {
	return &windowCounter[K]{limit: limit, window: every, m: map[K]*window{}}
}

// allow charges one event to k and reports whether it was inside the budget.
func (c *windowCounter[K]) allow(now time.Time, k K) bool {
	w := c.m[k]
	if w == nil || now.Sub(w.start) >= c.window {
		w = &window{start: now}
		c.m[k] = w
	}
	if w.n >= c.limit {
		return false
	}
	w.n++
	return true
}

// sweep forgets every key whose window has ended.
func (c *windowCounter[K]) sweep(now time.Time) {
	for k, w := range c.m {
		if now.Sub(w.start) >= c.window {
			delete(c.m, k)
		}
	}
}

// nonceSlots is the size of the nonce-reply limiter: 2^18 slots of 8 bytes, 2 MiB for the life of the
// process. A uniform spoofed flood fills a slot only at 50 x 2^18, about 13 million requests per second at one
// relay, beyond the packet rate of a 10 Gb/s port; below that every mapping keeps its own 50 per second.
const nonceSlots = 1 << 18

// slotCounter is a windowCounter for spoofable keys. Each key hashes to one slot under a seed drawn at random
// for this process, so an outsider cannot choose addresses that share a victim's slot; two mappings share one
// only by chance, 1 in 2^18, and then share a budget, which only ever makes the cap stricter. There is no
// relay-wide ceiling: each slot is its own budget.
type slotCounter struct {
	limit  uint32        `relay:"config"`
	window time.Duration `relay:"config"`
	seed   maphash.Seed  `relay:"secret-limiter-seed"`
	slots  []slot        `relay:"counter"`
}

type slot struct {
	epoch uint32 `relay:"counter"` // the window number, truncated: a slot from another window starts again
	n     uint32 `relay:"counter"`
}

func newSlotCounter(limit int, every time.Duration, size int) *slotCounter {
	return &slotCounter{limit: uint32(limit), window: every, seed: maphash.MakeSeed(), slots: make([]slot, size)}
}

// allow charges one event to the mapping a and reports whether it was inside the budget.
func (c *slotCounter) allow(now time.Time, a netip.AddrPort) bool {
	var k [18]byte
	ip := a.Addr().Unmap().As16()
	copy(k[:16], ip[:])
	k[16], k[17] = byte(a.Port()>>8), byte(a.Port())
	s := &c.slots[maphash.Bytes(c.seed, k[:])%uint64(len(c.slots))]
	e := uint32(now.UnixNano() / int64(c.window))
	if s.epoch != e {
		s.epoch, s.n = e, 0
	}
	if s.n >= c.limit {
		return false
	}
	s.n++
	return true
}

// sourcePrefix is the unit a failure is charged to: the /64 of an IPv6 source, the address of an IPv4 one.
// Many nodes behind one address therefore share a failure budget only with whoever there sends bad MACs.
func sourcePrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}
