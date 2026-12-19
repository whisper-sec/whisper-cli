// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

import (
	"bufio"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shortSockDir is a fresh directory for a unix socket, removed at cleanup. A socket path must
// fit sun_path (108 bytes on Linux and Windows, 104 on macOS), and t.TempDir() nests under the
// test's own name: on the Windows runner TestRegisteredRefusesAWrongSessionARefusalAndSilence's
// came to about 115 bytes and bind failed with "invalid argument". A short prefix
// directly under the system temp dir keeps every test's path well inside the limit.
func shortSockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "we")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// fakeExtension answers one registration with reply (or nothing), then pings while alive.
func fakeExtension(t *testing.T, reply string, ping bool) (string, chan Register, func()) {
	t.Helper()
	path := filepath.Join(shortSockDir(t), "x.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan Register, 1)
	done := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, err := bufio.NewReader(c).ReadBytes('\n')
		if err != nil {
			return
		}
		var r Register
		_ = json.Unmarshal(line, &r)
		got <- r
		if reply != "" {
			_, _ = c.Write([]byte(reply + "\n"))
		}
		for ping {
			select {
			case <-done:
				return
			case <-time.After(200 * time.Millisecond):
				if _, err := c.Write([]byte(`{"op":"ping"}` + "\n")); err != nil {
					return
				}
			}
		}
		<-done
	}()
	return path, got, func() { close(done); ln.Close() }
}

func reg42(t *testing.T) Register {
	r, err := NewRegister(42, 1080, []netip.Addr{netip.MustParseAddr("2a04:2a00::53")}, "2a04:2a01::1")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRegisteredOnlyOnThisSessionsConfirmation(t *testing.T) {
	path, got, stop := fakeExtension(t, `{"op":"ok","asid":42}`, true)
	defer stop()
	r, err := Registered(path, reg42(t), 2*time.Second)
	if err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	defer r.Close()
	if g := <-got; g.ASID != 42 || g.ProxyPort != 1080 {
		t.Fatalf("the extension got %+v", g)
	}
	select {
	case <-r.Lost():
		t.Fatal("a beating extension is not lost")
	case <-time.After(HeartbeatLost + 500*time.Millisecond):
	}
}

func TestRegisteredRefusesAWrongSessionARefusalAndSilence(t *testing.T) {
	for reply, want := range map[string]string{
		`{"op":"ok","asid":7}`:             "not 42",
		`{"op":"refused","reason":"busy"}`: "busy",
		"":                                 "did not confirm",
	} {
		path, _, stop := fakeExtension(t, reply, false)
		_, err := Registered(path, reg42(t), 500*time.Millisecond)
		stop()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("reply %q: got %v", reply, err)
		}
	}
}

func TestRegisteredSaysHowToInstallWhenNothingListens(t *testing.T) {
	_, err := Registered(filepath.Join(shortSockDir(t), "none.sock"), reg42(t), 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "not taking registrations") || !strings.Contains(err.Error(), "System Settings") ||
		!strings.Contains(err.Error(), "Whisper.app") {
		t.Fatalf("got %v", err)
	}
}

func TestLostClosesWhenTheExtensionStopsBeating(t *testing.T) {
	path, _, stop := fakeExtension(t, `{"op":"ok","asid":42}`, false)
	r, err := Registered(path, reg42(t), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	select {
	case <-r.Lost():
	case <-time.After(HeartbeatLost + 2*time.Second):
		t.Fatal("a silent extension must be declared lost")
	}
	stop()
}

func TestCloseIsNotALoss(t *testing.T) {
	path, _, stop := fakeExtension(t, `{"op":"ok","asid":42}`, true)
	defer stop()
	r, err := Registered(path, reg42(t), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	select {
	case <-r.Lost():
		t.Fatal("the CLI's own deregistration was reported as the extension going away")
	case <-time.After(HeartbeatLost + time.Second):
	}
}
