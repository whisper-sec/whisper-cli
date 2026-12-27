// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/resolverprofile"
)

func valuesHost() resolverprofile.Host {
	return resolverprofile.Host{ResolvedActive: true, Elevated: true, ForwarderKind: "cloudflared", ForwarderPath: "/x", ForwarderVersion: "2025.11.1"}
}

func plainState() resolverState {
	return resolverState{Token: t2rTok, Address: t2rAddr, DoHURL: t2rDoH, ResolverIP: t2rIP, Suffix: "t1.agents.whisper.online"}
}

// A saved file with one value that is not plain is refused whole on every system: nothing is applied,
// reverted or asked of the control plane, the file stays, and the message says how to repair it.
func TestResolverRefusesASavedValueThatIsNotPlain(t *testing.T) {
	for name, change := range map[string]func(*resolverState){
		"address":        func(s *resolverState) { s.ResolverIP = "x y" },
		"address zone":   func(s *resolverState) { s.ResolverIP = "fe80::1%x y" },
		"second address": func(s *resolverState) { s.ResolverIPs = []string{t2rIP, "x\ny"} },
		"doh host":       func(s *resolverState) { s.DoHURL = "https://x;y.example/hidden/dns-query" },
		"doh path":       func(s *resolverState) { s.DoHURL = "https://doh.example/hidden\ny" },
		"token":          func(s *resolverState) { s.Token = "hidden y" },
		"suffix":         func(s *resolverState) { s.Suffix = "x y.example" },
	} {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, args := range [][]string{{}, {"--resolver"}, {"--doh"}, {"--print"}, {"--off"}, {"--off", "--print"}} {
				t.Run(name+"/"+goos+"/"+strings.Join(args, " "), func(t *testing.T) {
					fake := &t2rFakeApplier{host: valuesHost()}
					t2rSetup(t, goos, fake)
					var ops []string
					srv := t2rControlServer(t, &ops)
					defer srv.Close()
					g.controlURL, g.key = srv.URL, "whisper_live_test"
					st := plainState()
					change(&st)
					saveResolverState(st)
					before, rerr := os.ReadFile(resolverStatePathFn())
					if rerr != nil {
						t.Fatal(rerr)
					}

					stdout, _, err := t2rRun(t, args...)
					if err == nil || !strings.Contains(err.Error(), resolverStatePathFn()) || !strings.Contains(err.Error(), "nothing was changed") ||
						!strings.Contains(err.Error(), "move the file away") {
						t.Fatalf("want a refusal that names the file and the repair, got %v", err)
					}
					if strings.Contains(err.Error(), "hidden") {
						t.Fatalf("the message repeats a credential: %v", err)
					}
					if len(fake.applied)+len(fake.reverted)+len(ops) != 0 || strings.TrimSpace(stdout) != "" {
						t.Fatalf("something ran: applied=%v reverted=%v ops=%v stdout=%q", fake.applied, fake.reverted, ops, stdout)
					}
					if after, _ := os.ReadFile(resolverStatePathFn()); string(after) != string(before) {
						t.Fatal("the saved file was changed")
					}
				})
			}
		}
	}
}

// Every shape we save ourselves still loads and applies.
func TestResolverAcceptsEverySavedShape(t *testing.T) {
	for name, change := range map[string]func(*resolverState){
		"as minted":     func(*resolverState) {},
		"v4 address":    func(s *resolverState) { s.ResolverIP = "192.0.2.53" },
		"two addresses": func(s *resolverState) { s.ResolverIPs = []string{t2rIP, "2001:db8:0:53::78"} },
		"doh with port": func(s *resolverState) { s.DoHURL = "https://doh.example.com:8443/tok/dns-query" },
		"no suffix":     func(s *resolverState) { s.Suffix = "" },
	} {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, args := range [][]string{{"--resolver"}, {"--doh"}} {
				t.Run(name+"/"+goos+"/"+args[0], func(t *testing.T) {
					fake := &t2rFakeApplier{host: valuesHost()}
					t2rSetup(t, goos, fake)
					var ops []string
					srv := t2rControlServer(t, &ops)
					defer srv.Close()
					g.controlURL, g.key = srv.URL, "whisper_live_test"
					st := plainState()
					change(&st)
					saveResolverState(st)
					if _, stderr, err := t2rRun(t, args...); err != nil {
						t.Fatalf("refused: %v (%s)", err, stderr)
					}
					if len(fake.applied) != 1 || fake.applied[0].DoHURL != st.DoHURL || fake.applied[0].ResolverIP != st.ResolverIP || len(ops) != 0 {
						t.Fatalf("the saved values must be used as they are: %+v ops=%v", fake.applied, ops)
					}
				})
			}
		}
	}
}

// valuesServer answers op:register and op:resolver with one row each.
func valuesServer(t *testing.T, register, resolver map[string]any) *httptest.Server {
	t.Helper()
	answer := func(w http.ResponseWriter, rec map[string]any) {
		cols, row := []string{}, []any{}
		for k, v := range rec {
			cols, row = append(cols, k), append(row, v)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": 200, "result": map[string]any{"columns": cols, "rows": []any{row}}})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), "op:'register'") {
			answer(w, register)
			return
		}
		answer(w, resolver)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// An answer with a value that is not plain never reaches a plan or the saved file: an optional value
// is left out, and without a usable resolver address the command stops.
func TestResolverRefusesAnAnswerThatIsNotPlain(t *testing.T) {
	const odd = "x;y"
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, addr := range []string{odd, "fe80::1%" + odd, "192.0.2.1\n" + odd} {
			t.Run(goos+"/address "+addr, func(t *testing.T) {
				fake := &t2rFakeApplier{host: valuesHost()}
				t2rSetup(t, goos, fake)
				srv := valuesServer(t,
					map[string]any{"token": t2rTok, "doh_url": t2rDoH, "address": t2rAddr, "resolver_ip": addr, "resolver_ips": []any{addr}},
					map[string]any{"address": addr, "addresses": []any{addr}, "state": "active"})
				g.controlURL, g.key = srv.URL, "whisper_live_test"
				_, _, err := t2rRun(t, "--resolver")
				if err == nil || !strings.Contains(err.Error(), "not a plain IP address") || len(fake.applied) != 0 {
					t.Fatalf("want a refusal and no apply, got err=%v applied=%v", err, fake.applied)
				}
				if b, _ := os.ReadFile(resolverStatePathFn()); strings.Contains(string(b), odd) {
					t.Fatalf("the value was saved: %s", b)
				}
			})
		}
		t.Run(goos+"/doh and names", func(t *testing.T) {
			fake := &t2rFakeApplier{host: valuesHost()}
			t2rSetup(t, goos, fake)
			srv := valuesServer(t,
				map[string]any{"token": t2rTok, "doh_url": "https://" + odd + ".example/dns-query", "address": t2rAddr},
				map[string]any{"address": t2rIP, "state": "active"})
			g.controlURL, g.key = srv.URL, "whisper_live_test"
			if _, stderr, err := t2rRun(t, "--doh"); err != nil {
				t.Fatalf("%v (%s)", err, stderr)
			}
			if len(fake.applied) != 1 || fake.applied[0].DoHURL != resolverprofile.BareDoHURL {
				t.Fatalf("the unusable address must be left out: %+v", fake.applied)
			}
		})
		t.Run(goos+"/suffix", func(t *testing.T) {
			fake := &t2rFakeApplier{host: valuesHost()}
			t2rSetup(t, goos, fake)
			srv := valuesServer(t,
				map[string]any{"token": t2rTok, "doh_url": t2rDoH, "address": t2rAddr, "member": "db-01." + odd + ".example."},
				map[string]any{"address": t2rIP, "state": "active"})
			g.controlURL, g.key = srv.URL, "whisper_live_test"
			_, _, err := t2rRun(t, "--resolver")
			if err == nil || !strings.Contains(err.Error(), "not a DNS name") || len(fake.applied) != 0 {
				t.Fatalf("want a refusal and no apply, got err=%v applied=%v", err, fake.applied)
			}
			if _, serr := os.Stat(resolverStatePathFn()); !os.IsNotExist(serr) {
				t.Fatalf("the answer was saved: %v", serr)
			}
		})
	}
}

// The other readers of the saved file refuse it too, and say so.
func TestWhaleDNSSaysTheSavedProfileCannotBeUsed(t *testing.T) {
	t2rSetup(t, "linux", nil)
	st := plainState()
	st.ResolverIP = "x y"
	saveResolverState(st)
	addr, via := whaleResolverAddr("")
	if strings.Contains(addr, "x y") || !strings.Contains(via, "the saved Whisper profile cannot be used") {
		t.Fatalf("addr=%q via=%q", addr, via)
	}
	cmd := newWhaleDNSStatusCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "cannot be used") {
		t.Fatalf("status must refuse the file: %v", err)
	}
}
