// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package fleetdns

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

func TestRemoveTakesOnlyOurRoutes(t *testing.T) {
	ev := Evidence{Routes: []ExistingRoute{
		{Domain: "corp.internal"}, {Domain: "old.internal", Ours: true}, {Domain: "acme.internal", Ours: true},
	}}
	var got []string
	removed, err := removeOurs(ev, func() bool { return false }, func(d string) error { got = append(got, d); return nil })
	want := []string{"acme.internal", "old.internal"}
	if err != nil || !slices.Equal(got, want) || !slices.Equal(removed, want) {
		t.Fatalf("got %v removed %v err %v", got, removed, err)
	}
}

func TestRemoveKeepsWhatIsInUseOrUnread(t *testing.T) {
	never := func(string) error { t.Fatal("nothing may be removed"); return nil }
	ours := []ExistingRoute{{Domain: "acme.internal", Ours: true}}
	if _, err := removeOurs(Evidence{Routes: ours}, func() bool { return true }, never); !errors.Is(err, ErrListenerInUse) ||
		!strings.Contains(err.Error(), "acme.internal") {
		t.Fatalf("a served route is kept and named: %v", err)
	}
	if _, err := removeOurs(Evidence{Routes: ours, Unread: "/etc/resolver"}, nil, never); err == nil {
		t.Fatal("settings that could not be read must not pass as none")
	}
	asked := func() bool { t.Fatal("nothing of ours, nothing to ask"); return false }
	if removed, err := removeOurs(Evidence{Routes: []ExistingRoute{{Domain: "corp.internal"}}}, asked, never); removed != nil || err != nil {
		t.Fatalf("%v %v", removed, err)
	}
}

func TestOneRouteThatStaysDoesNotStopTheOthers(t *testing.T) {
	ev := Evidence{Routes: []ExistingRoute{{Domain: "a.internal", Ours: true}, {Domain: "b.internal", Ours: true}}}
	removed, err := removeOurs(ev, nil, func(d string) error {
		if d == "a.internal" {
			return errors.New("denied")
		}
		return nil
	})
	if !slices.Equal(removed, []string{"b.internal"}) || err == nil || !strings.Contains(err.Error(), "a.internal") {
		t.Fatalf("removed %v err %v", removed, err)
	}
}

func TestAddrInUseSeesEitherTransport(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if !addrInUse(ln.Addr().String()) {
		t.Fatal("a held TCP port reads as free")
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	if !addrInUse(pc.LocalAddr().String()) {
		t.Fatal("a held UDP port reads as free")
	}
	testenv.NumberedPort(t, func(port int) error {
		if addrInUse(net.JoinHostPort("127.0.0.1", strconv.Itoa(port))) {
			return fmt.Errorf("a free port reads as in use: %w", testenv.ErrPortTaken)
		}
		return nil
	})
}
