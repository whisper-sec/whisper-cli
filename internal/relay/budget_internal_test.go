// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// budget_internal_test.go holds the nonce-reply limiter to its two promises under a spoofed flood: its
// memory does not grow with the number of source addresses, and each mapping still gets its own 50 per
// second.

func heapAfterGC() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func TestNonceLimiter_SpoofedFloodKeepsMemoryFlatAndStillLimitsEachMapping(t *testing.T) {
	r, err := New(Config{V4Site: netip.MustParseAddr("192.0.2.10")}, [KeySize]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort("192.0.2.10:50000")
	req := NonceRequest{}.Marshal()
	now := time.Unix(1_800_000_000, 0) // the start of a window
	slots := len(r.nonces.slots)
	first := &r.nonces.slots[0]
	victim := netip.MustParseAddrPort("[2001:db8:9::1]:51820")
	other := netip.MustParseAddrPort("198.51.100.7:4500")

	before := heapAfterGC()
	const flood = 200_000
	victimReplies, otherReplies := 0, 0
	for i := 0; i < flood; i++ {
		// Each spoofed request comes from an address and port never seen before.
		src := netip.AddrPortFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0xee, 0, 0, 0, 0, 0, 0, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i), 1}), uint16(i))
		r.Handle(now, local, src, req)
		if i%1000 == 0 {
			// 200 requests from each real mapping inside the same second.
			victimReplies += len(r.Handle(now, local, victim, req))
			otherReplies += len(r.Handle(now, local, other, req))
		}
	}
	r.Sweep(now)
	after := heapAfterGC()
	runtime.KeepAlive(r)

	if len(r.nonces.slots) != slots || &r.nonces.slots[0] != first {
		t.Fatalf("the limiter's storage changed under the flood: %d slots, was %d", len(r.nonces.slots), slots)
	}
	if grew := int64(after) - int64(before); grew > 4<<20 {
		t.Fatalf("the heap grew by %d bytes over %d spoofed sources: the limiter keeps per-address state", grew, flood)
	}
	// Each real mapping is capped at its own 50. A spoofed source may share a slot by chance (about 0.8
	// expected here, under a seed the sender cannot know), which only makes the cap stricter.
	for name, n := range map[string]int{"victim": victimReplies, "other": otherReplies} {
		if n > nonceLimit || n < nonceLimit-10 {
			t.Errorf("%s got %d replies in one second, want its own %d", name, n, nonceLimit)
		}
	}
	// And the cap resets with the window.
	if len(r.Handle(now.Add(time.Second), local, victim, req)) != 1 {
		t.Fatal("the victim's cap did not reset in the next second")
	}
}

func TestNonceLimiter_SeedIsPerProcessRandom(t *testing.T) {
	a := newSlotCounter(nonceLimit, nonceWindow, nonceSlots)
	b := newSlotCounter(nonceLimit, nonceWindow, nonceSlots)
	now := time.Unix(1_800_000_000, 0)
	// Two limiters place the same 64 mappings in different slots: the placement is not a function of the
	// address alone, so a sender cannot precompute addresses that land on a victim's slot.
	same := 0
	for i := 0; i < 64; i++ {
		ap := netip.MustParseAddrPort(fmt.Sprintf("[2001:db8::%x]:%d", i+1, 1000+i))
		a.allow(now, ap)
		b.allow(now, ap)
	}
	for i := range a.slots {
		if a.slots[i].n != 0 && b.slots[i].n != 0 {
			same++
		}
	}
	if same > 8 {
		t.Fatalf("%d of 64 mappings landed in the same slot under two seeds", same)
	}
}
