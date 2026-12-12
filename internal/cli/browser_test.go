// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"runtime"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// recordOpener stands in for the platform opener for the rest of the test and returns what it was
// handed, one entry per call.
func recordOpener(t *testing.T) *[]string {
	t.Helper()
	var got []string
	saved := platformOpenBrowser
	platformOpenBrowser = func(u string) error {
		got = append(got, u)
		return nil
	}
	t.Cleanup(func() { platformOpenBrowser = saved })
	return &got
}

// What a device flow sends is accepted as it stands, query string and all.
func TestBrowserURLAcceptsADeviceFlowURL(t *testing.T) {
	for _, u := range []string{
		"https://login.example.com/device?user_code=WXYZ-1234",
		"https://login.example.com/device?user_code=WXYZ-1234&next=%2Fagents",
		"HTTPS://login.example.com/device",
		"http://localhost:8080/device?a=1&b=2",
		"https://[2a04:2a01::1]/device?x=a|b^c",
	} {
		if err := browserURL(u); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
}

// Anything that would reach a program other than the browser, or reach it split, is refused.
func TestBrowserURLRefusesWhatIsNotAWebURL(t *testing.T) {
	for _, u := range []string{
		`C:\Windows\System32\calc.exe`,
		"file:///C:/Windows/System32/calc.exe",
		"javascript:alert(1)",
		"mailto:someone@example.invalid",
		"-a Calculator",
		"--help",
		"https:opaque&calc",
		"https:///no-host",
		"https://example.invalid/a b",
		`https://example.invalid/"&calc.exe&"`,
		"https://example.invalid/\tx",
		"https://example.invalid/\nx",
		"https://example.invalid/\x7f",
		"ms-settings:privacy",
		"whisper-test://x",
	} {
		if err := browserURL(u); !errors.Is(err, errBrowserURLRefused) {
			t.Errorf("%q: got %v, want a refusal", u, err)
		}
	}
}

// The opener is handed the URL exactly, an `&` included: nothing between openBrowser and the
// platform's opener rewrites, quotes or splits it.
func TestOpenBrowserHandsTheURLOverWhole(t *testing.T) {
	privilege.SetForTest(t, privilege.None)
	got := recordOpener(t)
	const u = "https://login.example.com/device?user_code=WXYZ-1234&next=%2Fagents&x=a|b^c"
	if err := openBrowser(u); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0] != u {
		t.Fatalf("opener was handed %q, want exactly [%q]", *got, u)
	}
}

// A refused URL reaches no opener, and the caller is told why, so login says to open it by hand.
func TestOpenBrowserRefusedURLReachesNoOpener(t *testing.T) {
	privilege.SetForTest(t, privilege.None)
	got := recordOpener(t)
	if err := openBrowser("file:///C:/Windows/System32/calc.exe"); !errors.Is(err, errBrowserURLRefused) {
		t.Fatalf("got %v, want the URL refusal", err)
	}
	if len(*got) != 0 {
		t.Fatalf("an opener ran for a refused URL: %q", *got)
	}
	if err := openBrowser(""); err != nil || len(*got) != 0 {
		t.Fatalf("empty URL: err %v, opener %q", err, *got)
	}
}

// Every reach beyond a plain user's opens nothing, the two Windows ones included, through
// the production predicate rather than a stubbed one. Each platform proves the reaches it can hold
// (the seam refuses the others), so the Windows ones are proven on the Windows job.
func TestOpenBrowserWithElevatedRightsOpensNothing(t *testing.T) {
	ran := 0
	for _, r := range []privilege.Reach{privilege.AnyCaps, privilege.FileCaps, privilege.Root,
		privilege.WindowsElevated, privilege.LocalSystem} {
		if !privilege.Possible(r) {
			continue
		}
		ran++
		t.Run(r.String(), func(t *testing.T) {
			privilege.SetForTest(t, r)
			got := recordOpener(t)
			if err := openBrowser("https://login.example.com/device?user_code=WXYZ-1234"); !errors.Is(err, errBrowserWhilePrivileged) {
				t.Fatalf("got %v, want the privileged refusal", err)
			}
			if len(*got) != 0 {
				t.Fatalf("an opener ran with %s: %q", r, *got)
			}
		})
	}
	if ran == 0 {
		t.Fatalf("no elevated reach is possible on %s, so nothing was proven", runtime.GOOS)
	}
}

// The refusal does not call an elevated Windows process root.
func TestBrowserPrivilegedErrorDoesNotSayRoot(t *testing.T) {
	if s := errBrowserWhilePrivileged.Error(); s != "not opening a browser with elevated rights" {
		t.Fatalf("got %q", s)
	}
}
