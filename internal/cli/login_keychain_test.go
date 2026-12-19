// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/keychain"
	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// memKeychain is an in-memory stand-in for /usr/bin/security that answers the command lines
// internal/keychain sends: find (exit 44 when absent), delete, and an add on the stdin of -i.
type memKeychain struct {
	value    string
	present  bool
	argv     [][]string
	denyRead bool
	dropAdd  bool // the tool takes the add line but stores nothing (a locked or missing keychain)
	denyDel  bool // the delete fails (a locked keychain)
}

func (m *memKeychain) run(_ context.Context, stdin string, args ...string) ([]byte, int, error) {
	m.argv = append(m.argv, args)
	switch args[0] {
	case "find-generic-password":
		if m.denyRead {
			return nil, 51, errors.New("exit status 51")
		}
		if !m.present {
			return nil, 44, errors.New("exit status 44")
		}
		return []byte(m.value + "\n"), 0, nil
	case "delete-generic-password":
		if m.denyDel {
			return nil, 51, errors.New("exit status 51")
		}
		if !m.present {
			return nil, 44, errors.New("exit status 44")
		}
		m.present, m.value = false, ""
		return nil, 0, nil
	case "-i":
		f := strings.Fields(stdin)
		update := false
		for _, a := range f {
			update = update || a == "-U"
		}
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "-w" && !m.dropAdd && (update || !m.present) {
				m.value, m.present = f[i+1], true
			}
		}
		return nil, 0, nil
	}
	return nil, 2, errors.New("unexpected security call")
}

// useMemKeychain makes this test's login keychain an in-memory one, on any OS.
func useMemKeychain(t *testing.T) *memKeychain {
	t.Helper()
	m := &memKeychain{}
	savedSup, savedItem := keychainSupported, loginKeychain
	keychainSupported = func() bool { return true }
	loginKeychain = func() keychain.Item {
		return keychain.Item{Service: keychain.Service, Account: keychain.Account, Run: m.run}
	}
	t.Cleanup(func() { keychainSupported, loginKeychain = savedSup, savedItem })
	return m
}

// events decodes `--json` output: one object per line, nothing else on stdout.
func events(t *testing.T, out string) []loginEvent {
	t.Helper()
	var evs []loginEvent
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var ev loginEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("stdout line is not one JSON event: %q (%v)", line, err)
		}
		evs = append(evs, ev)
	}
	return evs
}

// listingServer answers the verify op:list with a real (empty) account listing.
func listingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"status":200,"result":{"columns":["agent"],"rows":[]}}`))
	}))
}

func runLogin(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newLoginCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true // as the root command sets them
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	var err error
	captureStd(t, func() { err = cmd.Execute() })
	return out.String(), err
}

func TestLogin_Keychain_StoresMigratesAndReports(t *testing.T) {
	srv := listingServer(t)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("whisper_live_oldfile"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := withGlobals(t, keyFile, srv.URL, func() (string, error) { return "whisper_live_fromdevice", nil })
	defer restore()
	g.jsonOut = true
	m := useMemKeychain(t)

	out, err := runLogin(t, "--web", "--keychain")
	if err != nil {
		t.Fatalf("login --web --keychain: %v", err)
	}
	if !m.present || m.value != "whisper_live_fromdevice" {
		t.Fatalf("keychain = %q (present %v), want the device-flow key", m.value, m.present)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("the old key file must be gone once the keychain holds the key (stat: %v)", err)
	}
	evs := events(t, out)
	last := evs[len(evs)-1]
	if last.Event != "signed_in" || last.Store != "keychain" || !last.KeyFileRemoved || !last.Verified {
		t.Fatalf("last event = %+v, want signed_in/keychain/key_file_removed/verified", last)
	}
	if strings.Contains(out, "whisper_live_fromdevice") || strings.Contains(out, "whisper_live_oldfile") {
		t.Fatal("--json output must never carry the key")
	}
}

func TestLogin_Migrate_MovesTheKeyFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("  whisper_live_terminal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := withGlobals(t, keyFile, "https://unused.example", func() (string, error) {
		t.Fatal("--migrate must not sign in")
		return "", nil
	})
	defer restore()
	g.jsonOut = true
	m := useMemKeychain(t)

	out, err := runLogin(t, "--migrate")
	if err != nil {
		t.Fatalf("login --migrate: %v", err)
	}
	if m.value != "whisper_live_terminal" {
		t.Fatalf("keychain = %q, want the file's key", m.value)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("the key file must be removed after the move")
	}
	if evs := events(t, out); len(evs) != 1 || evs[0].Event != "migrated" || !evs[0].KeyFileRemoved {
		t.Fatalf("events = %+v, want one migrated event", evs)
	}

	// No key file left: a clear usage error, reported as a JSON error line too.
	out, err = runLogin(t, "--migrate")
	if err == nil || !strings.Contains(err.Error(), "no key file") {
		t.Fatalf("second --migrate = %v, want the no-key-file guidance", err)
	}
	if evs := events(t, out); len(evs) != 1 || evs[0].Event != "error" || evs[0].Code != "usage" {
		t.Fatalf("events = %+v, want one usage error event", evs)
	}
}

// A keychain that will not take the key leaves the key file exactly where it was.
func TestLogin_Keychain_FailedStoreKeepsTheFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("whisper_live_keepme"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := withGlobals(t, keyFile, "https://unused.example", func() (string, error) { return "", nil })
	defer restore()
	m := useMemKeychain(t)
	m.denyRead = true

	if _, err := runLogin(t, "--migrate"); err == nil || !strings.Contains(err.Error(), "login keychain") {
		t.Fatalf("--migrate with a refusing keychain = %v, want a keychain error", err)
	}
	if b, _ := os.ReadFile(keyFile); string(b) != "whisper_live_keepme" {
		t.Fatalf("key file = %q, want it untouched", b)
	}
}

func TestLogin_Keychain_RefusedWhereThereIsNone(t *testing.T) {
	restore := withGlobals(t, filepath.Join(t.TempDir(), "key"), "https://unused.example", func() (string, error) {
		t.Fatal("no sign-in without a keychain to put the key in")
		return "", nil
	})
	defer restore()
	saved := keychainSupported
	keychainSupported = func() bool { return false }
	t.Cleanup(func() { keychainSupported = saved })

	for _, args := range [][]string{{"--web", "--keychain"}, {"--migrate"}} {
		if _, err := runLogin(t, args...); err == nil || !strings.Contains(err.Error(), "macOS login keychain") {
			t.Fatalf("%v without a keychain = %v, want a clear refusal", args, err)
		}
	}
}

func TestLogin_MigrateTakesNoOtherSource(t *testing.T) {
	restore := withGlobals(t, filepath.Join(t.TempDir(), "key"), "https://unused.example", func() (string, error) { return "", nil })
	defer restore()
	useMemKeychain(t)
	for _, args := range [][]string{{"--migrate", "whisper_live_x"}, {"--migrate", "--web"}, {"--migrate", "--manual"}} {
		if _, err := runLogin(t, args...); err == nil || !strings.Contains(err.Error(), "--migrate") {
			t.Fatalf("%v = %v, want a usage error", args, err)
		}
	}
}

// The real device flow against a stub console: --json reports the code and the URL, then
// waiting, then signed_in; --no-browser opens nothing; the device_code never leaves.
func TestLogin_JSON_RealDeviceFlowEvents(t *testing.T) {
	ctl := listingServer(t)
	defer ctl.Close()
	var polls atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/device/authorize":
			_, _ = w.Write([]byte(`{"device_code":"dc_secret_123","user_code":"WXYZ-1234","verification_uri":"https://console.example/device","verification_uri_complete":"https://console.example/device?code=WXYZ-1234","interval":1,"expires_in":60}`))
		case "/api/device/token":
			polls.Add(1)
			_, _ = w.Write([]byte(`{"status":"approved","api_key":"whisper_live_approved"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer console.Close()

	keyFile := filepath.Join(t.TempDir(), "key")
	savedG, savedFlow, savedOpen := g, deviceFlowFn, platformOpenBrowser
	t.Cleanup(func() { g, deviceFlowFn, platformOpenBrowser = savedG, savedFlow, savedOpen })
	g = globalFlags{keyFile: keyFile, controlURL: ctl.URL, consoleURL: console.URL, timeout: 5 * time.Second, jsonOut: true}
	deviceFlowFn = runDeviceFlow
	opened := false
	platformOpenBrowser = func(string) error { opened = true; return nil }
	m := useMemKeychain(t)

	out, err := runLogin(t, "--web", "--keychain", "--no-browser")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if opened {
		t.Fatal("--no-browser must not open a browser")
	}
	if m.value != "whisper_live_approved" {
		t.Fatalf("keychain = %q", m.value)
	}
	evs := events(t, out)
	if len(evs) != 3 || evs[0].Event != "code" || evs[1].Event != "waiting" || evs[2].Event != "signed_in" || !evs[2].Verified {
		t.Fatalf("events = %+v, want code, waiting, signed_in", evs)
	}
	c := evs[0]
	if c.UserCode != "WXYZ-1234" || c.OpenURL != "https://console.example/device?code=WXYZ-1234" ||
		c.VerificationURI != "https://console.example/device" || c.ExpiresIn != 60 || c.Interval != 1 {
		t.Fatalf("code event = %+v", c)
	}
	if strings.Contains(out, "dc_secret_123") || strings.Contains(out, "whisper_live_approved") {
		t.Fatal("--json output must carry neither the device_code nor the key")
	}
}

func TestLogin_JSON_ExpiredCodeIsAnErrorEvent(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/device/authorize" {
			_, _ = w.Write([]byte(`{"device_code":"dc","user_code":"AAAA-BBBB","verification_uri":"https://console.example/device","interval":1,"expires_in":60}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"expired"}`))
	}))
	defer console.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	savedG, savedFlow, savedOpen := g, deviceFlowFn, platformOpenBrowser
	t.Cleanup(func() { g, deviceFlowFn, platformOpenBrowser = savedG, savedFlow, savedOpen })
	g = globalFlags{keyFile: keyFile, consoleURL: console.URL, timeout: 5 * time.Second, jsonOut: true}
	deviceFlowFn = runDeviceFlow
	platformOpenBrowser = func(string) error { return nil }

	out, err := runLogin(t, "--web", "--no-browser")
	if err == nil {
		t.Fatal("an expired code must fail the run")
	}
	evs := events(t, out)
	if last := evs[len(evs)-1]; last.Event != "error" || last.Code != "expired" {
		t.Fatalf("last event = %+v, want error/expired", last)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("no key file may be written when the code expired")
	}
}

func TestLogout_RemovesKeychainItemAndKeyFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("whisper_live_f"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := withGlobals(t, keyFile, "https://unused.example", func() (string, error) { return "", nil })
	defer restore()
	g.jsonOut = true
	m := useMemKeychain(t)
	m.value, m.present = "whisper_live_k", true

	run := func() (loginEvent, error) {
		cmd := newLogoutCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{}) // non-nil: cobra reads os.Args for a nil slice
		var err error
		captureStd(t, func() { err = cmd.Execute() })
		evs := events(t, out.String())
		if len(evs) != 1 {
			t.Fatalf("logout events = %+v, want one", evs)
		}
		return evs[0], err
	}
	ev, err := run()
	if err != nil || ev.Event != "signed_out" || !ev.KeychainRemoved || !ev.KeyFileRemoved {
		t.Fatalf("logout = %+v, %v; want both removed", ev, err)
	}
	if m.present {
		t.Fatal("the keychain item must be gone")
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("the key file must be gone")
	}
	// Twice is fine, and says nothing was there.
	ev, err = run()
	if err != nil || ev.Event != "signed_out" || ev.KeychainRemoved || ev.KeyFileRemoved {
		t.Fatalf("second logout = %+v, %v; want a clean no-op", ev, err)
	}
}

func TestLogout_WithoutKeychainRemovesTheFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("whisper_live_f"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := withGlobals(t, keyFile, "https://unused.example", func() (string, error) { return "", nil })
	defer restore()
	saved := keychainSupported
	keychainSupported = func() bool { return false }
	t.Cleanup(func() { keychainSupported = saved })

	cmd := newLogoutCmd()
	cmd.SetArgs([]string{}) // non-nil: cobra reads os.Args for a nil slice
	var err error
	captureStd(t, func() { err = cmd.Execute() })
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("the key file must be gone")
	}
}

// A keychain that will not take a freshly minted key must not lose it: it goes to the key
// file, the run still succeeds, and the event says where the key is and why (I1).
func TestLogin_Keychain_FailedStoreFallsBackToTheKeyFile(t *testing.T) {
	srv := listingServer(t)
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	restore := withGlobals(t, keyFile, srv.URL, func() (string, error) { return "whisper_live_minted", nil })
	defer restore()
	g.jsonOut = true
	m := useMemKeychain(t)
	m.value, m.present = "whisper_live_earlier", true
	m.dropAdd = true

	out, err := runLogin(t, "--web", "--keychain")
	if err != nil {
		t.Fatalf("login with a refusing keychain = %v, want a degraded success", err)
	}
	if b, err := os.ReadFile(keyFile); err != nil || string(b) == "" || !strings.Contains(string(b), "whisper_live_minted") {
		t.Fatalf("key file = %q, %v; want the minted key kept there", b, err)
	}
	if !m.present || m.value != "whisper_live_earlier" {
		t.Fatalf("keychain = %q (present %v); the earlier item must be left as it was", m.value, m.present)
	}
	evs := events(t, out)
	last := evs[len(evs)-1]
	if last.Event != "signed_in" || last.Store != "key-file" || last.Warning != "keychain_unavailable" || last.Message == "" {
		t.Fatalf("last event = %+v, want signed_in/key-file with the keychain_unavailable warning", last)
	}
	if strings.Contains(out, "whisper_live_minted") {
		t.Fatal("--json output must never carry the key")
	}
}

// Logout never reads the secret to report: a keychain that refuses reads still has its item
// removed, and the event says so (I2).
func TestLogout_ReportsTheDeleteWithoutReading(t *testing.T) {
	restore := withGlobals(t, filepath.Join(t.TempDir(), "key"), "https://unused.example", func() (string, error) { return "", nil })
	defer restore()
	g.jsonOut = true
	m := useMemKeychain(t)
	m.value, m.present, m.denyRead = "whisper_live_k", true, true

	cmd := newLogoutCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{}) // non-nil: cobra reads os.Args for a nil slice
	var err error
	captureStd(t, func() { err = cmd.Execute() })
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	evs := events(t, out.String())
	if len(evs) != 1 || !evs[0].KeychainRemoved {
		t.Fatalf("events = %+v, want keychain_item_removed", evs)
	}
	for _, a := range m.argv {
		if a[0] == "find-generic-password" {
			t.Fatalf("logout read the key: %v", m.argv)
		}
	}
}

// A keychain that cannot be read never breaks a keyless command: it carries on without a key.
// A command that needs the key gets the clear keychain error (B2).
func TestResolveClient_KeychainFailureIsKeylessForKeylessCommands(t *testing.T) {
	restore := withGlobals(t, filepath.Join(t.TempDir(), "key"), "https://unused.example", func() (string, error) { return "", nil })
	defer restore()
	for _, k := range []string{"WHISPER_API_KEY", "WHISPER_KEY"} {
		t.Setenv(k, "")
	}
	privilege.SetForTest(t, privilege.None) // a root CI runner would skip the keychain rung
	undo := client.SetKeychainReaderForTest(func() (string, error) {
		return "", errors.New("exit status 36 user interaction is not allowed")
	})
	t.Cleanup(undo)

	var c *client.Client
	var err error
	captureStd(t, func() { c, err = resolveClient(false, false) })
	if err != nil || c == nil {
		t.Fatalf("keyless resolve with an unreadable keychain = %v, want a keyless client", err)
	}
	captureStd(t, func() { _, err = resolveClient(true, false) })
	var ke *client.KeychainError
	if err == nil || !errors.As(err, &ke) || !strings.Contains(err.Error(), "login keychain") {
		t.Fatalf("keyed resolve with an unreadable keychain = %v, want the keychain error", err)
	}
}

// A keychain whose item cannot be deleted still loses the key file, and logout fails with the
// keychain's reason (review N4).
func TestLogout_KeychainFailureStillRemovesTheKeyFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("whisper_live_f"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := withGlobals(t, keyFile, "https://unused.example", func() (string, error) { return "", nil })
	defer restore()
	m := useMemKeychain(t)
	m.value, m.present, m.denyDel = "whisper_live_k", true, true

	cmd := newLogoutCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{})
	var err error
	captureStd(t, func() { err = cmd.Execute() })
	if err == nil || !strings.Contains(err.Error(), "login keychain") {
		t.Fatalf("logout with a locked keychain = %v, want the keychain error", err)
	}
	if _, serr := os.Stat(keyFile); !os.IsNotExist(serr) {
		t.Fatal("the key file must go even when the keychain item cannot")
	}
}

// The panel says the keychain could not be read, rather than "no key" (review N3).
func TestPanelKeyFrom_UnreadableKeychain(t *testing.T) {
	if k := panelKeyFrom(client.Credential{}, &client.KeychainError{Err: errors.New("locked")}); k.Present || k.Source != panelKeySourceKeychainUnreadable {
		t.Fatalf("panel key = %+v, want keychain-unreadable", k)
	}
	if k := panelKeyFrom(client.Credential{Value: "whisper_live_x", Source: client.SourceFile}, nil); !k.Present || k.Source != "key-file" {
		t.Fatalf("panel key = %+v, want the key file", k)
	}
	if k := panelKeyFrom(client.Credential{Source: client.SourceNone}, nil); k.Present {
		t.Fatalf("panel key = %+v, want none", k)
	}
}
