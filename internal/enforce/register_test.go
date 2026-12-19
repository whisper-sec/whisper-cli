// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestNewRegisterRefusesNoSessionBadPortAndNoResolver(t *testing.T) {
	rs := []netip.Addr{netip.MustParseAddr("2a04:2a00::53")}
	for _, c := range []struct {
		asid int32
		port int
		rs   []netip.Addr
		want string
	}{
		{0, 1080, rs, "audit session"},
		{-1, 1080, rs, "audit session"},
		{42, 0, rs, "port"},
		{42, 70000, rs, "port"},
		{42, 1080, nil, "resolver"},
	} {
		if _, err := NewRegister(c.asid, c.port, c.rs, "x"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%+v: got %v", c, err)
		}
	}
	r, err := NewRegister(42, 1080, rs, "2a04:2a01::1")
	if err != nil {
		t.Fatal(err)
	}
	line := r.Encode()
	if line[len(line)-1] != '\n' || strings.Count(string(line), "\n") != 1 {
		t.Fatalf("one line per message: %q", line)
	}
	var back Register
	if err := json.Unmarshal(line, &back); err != nil || back.ASID != 42 || back.ProxyPort != 1080 ||
		back.Op != "register" || len(back.Resolvers) != 1 || back.Resolvers[0] != "2a04:2a00::53" {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}

func TestCheckReplyConfirmsOnlyThisSession(t *testing.T) {
	if err := CheckReply([]byte(`{"op":"ok","asid":42}`), 42); err != nil {
		t.Fatalf("matching ok: %v", err)
	}
	for line, want := range map[string]string{
		`{"op":"ok","asid":43}`:                "not 42",
		`{"op":"ok"}`:                          "not 42",
		`{"op":"refused","reason":"no proxy"}`: "no proxy",
		`{"op":"refused"}`:                     "no reason",
		`{"op":"ping"}`:                        "not a confirmation",
		`garbage`:                              "unreadable",
	} {
		if err := CheckReply([]byte(line), 42); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got %v", line, err)
		}
	}
}
