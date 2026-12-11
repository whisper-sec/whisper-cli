// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package netstack

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	local  = netip.MustParseAddr("2001:db8::1")
	remote = netip.AddrPortFrom(netip.MustParseAddr("2001:db8::2"), 9)
)

// writeOne sends one UDP datagram out of the stack. The stack hands it to the device through
// WriteNotify on this same goroutine, so with no reader the call blocks inside WriteNotify.
func writeOne(t *testing.T, n *Net) error {
	t.Helper()
	c, err := n.DialUDPAddrPort(netip.AddrPort{}, remote)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("x"))
	return err
}

// waitForGoroutineIn polls the goroutine dump until one goroutine is inside fn. It is how the
// test knows the writer is in WriteNotify (at or on its way to the hand-off), rather than
// guessing with a sleep.
func waitForGoroutineIn(t *testing.T, fn string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	deadline := time.Now().Add(10 * time.Second) // hang guard only
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		if strings.Contains(string(buf[:n]), fn) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no goroutine reached %s", fn)
}

// A packet the stack is handing to the device while nobody reads it must not outlive Close.
// Upstream closed incomingPacket under that sender, which panics with "send on closed channel"
// and takes the whole process down.
func TestCloseReleasesAWriterBlockedHandingAPacketToTheDevice(t *testing.T) {
	dev, n, err := CreateNetTUN([]netip.Addr{local}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	// The EventUp sent at creation; nothing else reads the device in this test.
	<-dev.Events()

	done := make(chan error, 1)
	go func() { done <- writeOne(t, n) }()
	waitForGoroutineIn(t, "(*netTun).WriteNotify")

	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-done: // released; the datagram itself is dropped, which is what a closed device does
	case <-time.After(10 * time.Second): // hang guard only
		t.Fatal("the writer is still blocked handing its packet to a closed device")
	}
}

// Read after Close reports os.ErrClosed, a second Close is harmless, and the event channel is
// closed as before.
func TestReadAfterCloseIsErrClosedAndCloseIsIdempotent(t *testing.T) {
	dev, _, err := CreateNetTUN([]netip.Addr{local}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	bufs := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	if _, err := dev.Read(bufs, sizes, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Read after Close = %v, want os.ErrClosed", err)
	}
	for range dev.Events() { // drains the EventUp, then ends because Close closed it
	}
}

// Writers, a reader and Close all at once, many times over. Under -race this is the shape the
// tunnel tests tripped on in teardown (Close against a WriteNotify still sending); it must
// report nothing and panic nowhere.
func TestCloseDuringTrafficIsRaceFree(t *testing.T) {
	for round := 0; round < 50; round++ {
		dev, n, err := CreateNetTUN([]netip.Addr{local}, nil, 1420)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			bufs := [][]byte{make([]byte, 1500)}
			sizes := []int{0}
			for {
				if _, err := dev.Read(bufs, sizes, 0); err != nil {
					return
				}
			}
		}()
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 20; i++ {
					if writeOne(t, n) != nil {
						return // closed under us: expected once Close has run
					}
				}
			}()
		}
		if round%2 == 1 {
			runtime.Gosched()
		}
		_ = dev.Close()
		wg.Wait()
	}
}

// A TCP send holds its endpoint's lock down into WriteNotify, and stack.Close aborts every
// endpoint under that lock. With no reader, a Close that released the writer only at its end
// would wait forever on the writer it was meant to release.
func TestCloseReleasesATCPWriterHoldingItsEndpointLock(t *testing.T) {
	dev, n, err := CreateNetTUN([]netip.Addr{local}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	<-dev.Events()

	dialed := make(chan struct{})
	go func() {
		defer close(dialed)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if c, err := n.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(remote.Addr(), 80)); err == nil {
			_ = c.Close()
		}
	}()
	waitForGoroutineIn(t, "(*netTun).WriteNotify")

	closed := make(chan struct{})
	go func() { _ = dev.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(10 * time.Second): // hang guard only
		t.Fatal("Close is still waiting on the TCP writer it should release")
	}
	select {
	case <-dialed:
	case <-time.After(30 * time.Second): // hang guard only
		t.Fatal("the dial never returned after Close")
	}
}

// The copy names the upstream version it came from; go.mod moving to another means the file
// must be copied again from that version (and this fix re-applied, or dropped if upstream has it).
func TestCopyMatchesThePinnedUpstreamVersion(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*golang\.zx2c4\.com/wireguard (\S+)`).FindSubmatch(mod)
	if m == nil {
		t.Fatal("go.mod does not require golang.zx2c4.com/wireguard")
	}
	if regexp.MustCompile(`(?m)^\s*(replace\s+)?golang\.zx2c4\.com/wireguard(\s+\S+)?\s*=>`).Match(mod) {
		t.Fatal("go.mod replaces golang.zx2c4.com/wireguard: internal/netstack was copied from the released module, so check the copy against what the replacement carries")
	}
	if got := string(m[1]); got != upstreamVersion {
		t.Fatalf("go.mod pins wireguard-go %s but internal/netstack was copied from %s: copy tun/netstack/tun.go from %s again and re-apply the Close change", got, upstreamVersion, got)
	}
}
