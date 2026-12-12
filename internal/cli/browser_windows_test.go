// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// urlHandlerFlag makes this test binary a URL handler: registered for a scratch scheme, the shell
// starts it as `<exe> -whisper-test-url-handler <out> <url>`, and it writes the URL it was handed
// to <out> and exits before any test runs.
const urlHandlerFlag = "-whisper-test-url-handler"

func init() {
	if len(os.Args) == 4 && os.Args[1] == urlHandlerFlag {
		err := os.WriteFile(os.Args[2], []byte(os.Args[3]), 0o600)
		if err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
}

// registerURLHandler registers this test binary under HKCU as the handler of a scratch scheme for
// the rest of the test, and returns the scheme and the file the handler writes.
func registerURLHandler(t *testing.T) (scheme, out string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	scheme = fmt.Sprintf("whisper-test-%d", os.Getpid())
	out = filepath.Join(t.TempDir(), "handed.txt")
	base := `Software\Classes\` + scheme
	k, _, err := registry.CreateKey(registry.CURRENT_USER, base, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, sub := range []string{`\shell\open\command`, `\shell\open`, `\shell`, ``} {
			_ = registry.DeleteKey(registry.CURRENT_USER, base+sub)
		}
	})
	if err := k.SetStringValue("", "URL:whisper test"); err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("URL Protocol", ""); err != nil {
		t.Fatal(err)
	}
	_ = k.Close()
	c, _, err := registry.CreateKey(registry.CURRENT_USER, base+`\shell\open\command`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetStringValue("", fmt.Sprintf(`"%s" %s "%s" "%%1"`, exe, urlHandlerFlag, out)); err != nil {
		t.Fatal(err)
	}
	return scheme, out
}

// The real Windows opener, end to end: a URL holding `&` (cmd.exe's command separator) and the
// other cmd.exe metacharacters reaches the registered handler as one argument, byte for byte. Under
// the old `cmd /c start "" <url>` everything after the first `&` ran as a second command.
func TestShellOpenHandsAnAmpersandURLToItsHandlerWhole(t *testing.T) {
	scheme, out := registerURLHandler(t)
	u := scheme + "://device/activate?user_code=WXYZ-1234&next=done&x=a|b^c"
	if err := shellOpen(u); err != nil {
		t.Fatalf("ShellExecute: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		b, err := os.ReadFile(out)
		if err == nil && len(b) > 0 {
			if string(b) != u {
				t.Fatalf("the handler was handed %q, want %q", b, u)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the handler never ran (last read: %v)", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The production opener is the shell's URL open, not a command line.
func TestWindowsOpenerIsTheShellNotACommandLine(t *testing.T) {
	if reflect.ValueOf(platformOpenBrowser).Pointer() != reflect.ValueOf(shellOpen).Pointer() {
		t.Fatal("platformOpenBrowser is not shellOpen")
	}
	src, err := os.ReadFile("browser_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	code := stripGoComments(string(src))
	for _, bad := range []string{"cmd", "rundll32", "exec.", "sysexec."} {
		if strings.Contains(code, bad) {
			t.Errorf("browser_windows.go's code names %q", bad)
		}
	}
}

// stripGoComments drops // comments, which is all browser_windows.go has.
func stripGoComments(src string) string {
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// Real elevation, no seam: a hosted CI runner is elevated, and there `whisper login` prints the
// URL instead of starting a browser. On a developer's unelevated shell there is nothing to read,
// so it says so; under CI, where the runner is elevated by construction, that is a failure.
func TestOpenBrowserUnderRealElevationStandsDown(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("this CI runner is not elevated, so the elevated login path went unmeasured")
		}
		t.Skip("not elevated: run from an elevated shell to measure the elevated login path")
	}
	got := recordOpener(t)
	if err := openBrowser("https://login.example.com/device?user_code=WXYZ-1234&next=x"); !errors.Is(err, errBrowserWhilePrivileged) {
		t.Fatalf("got %v, want the privileged refusal", err)
	}
	if len(*got) != 0 {
		t.Fatalf("an elevated login opened %q", *got)
	}
}
