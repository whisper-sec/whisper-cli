// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"errors"
	"net"
	"testing"
)

var errTaken = errors.New("address already in use")

func TestBindBothAsksForAnotherPortWhenTheSystemsPickIsTakenOnTCP(t *testing.T) {
	calls := 0
	pc, ln, err := bindBoth("127.0.0.1:0", func(network, address string) (net.Listener, error) {
		if calls++; calls <= 2 {
			return nil, errTaken
		}
		return net.Listen(network, address)
	})
	if err != nil {
		t.Fatalf("no port in %d tries: %v", calls, err)
	}
	defer func() { _ = pc.Close(); _ = ln.Close() }()
	if calls < 3 {
		t.Fatalf("bound after %d tries, want the two refusals passed over", calls)
	}
	if pc.LocalAddr().String() != ln.Addr().String() {
		t.Fatalf("UDP is on %s and TCP on %s, want one port", pc.LocalAddr(), ln.Addr())
	}
}

func TestBindBothGivesUpWhenEveryPickIsTaken(t *testing.T) {
	calls := 0
	_, _, err := bindBoth("127.0.0.1:0", func(string, string) (net.Listener, error) {
		calls++
		return nil, errTaken
	})
	if !errors.Is(err, errTaken) || calls != bindTries {
		t.Fatalf("err = %v after %d tries, want the bind error after %d", err, calls, bindTries)
	}
}

func TestBindBothTriesANamedPortOnce(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	calls := 0
	_, _, err = bindBoth(held.Addr().String(), func(network, address string) (net.Listener, error) {
		calls++
		return net.Listen(network, address)
	})
	// No call at all is possible: the same number may be held on UDP.
	if err == nil || calls > 1 {
		t.Fatalf("err = %v after %d tries, want the refusal at once for a port the caller named", err, calls)
	}
}
