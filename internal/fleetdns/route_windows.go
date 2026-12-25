// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package fleetdns

import (
	"bytes"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/whisper-sec/whisper-cli/internal/privilege"
)

// Windows: one name resolution policy rule per domain, tagged with Marker in its Comment, read and
// written through the system PowerShell named by its absolute path.

// ListenAddr is where this platform's listener binds.
const ListenAddr = WindowsListen

// Install decides and applies the routes for domains, and removes our own rules for domains that
// no longer answer. It never touches a rule without Marker.
func Install(domains []string) []Decision {
	ev := windowsGather()
	decisions := Decide(domains, ev)
	r := privilege.Current()
	elevated := r == privilege.WindowsElevated || r == privilege.LocalSystem
	ip, _, _ := net.SplitHostPort(ListenAddr)
	for i, d := range decisions {
		if !d.Install {
			continue
		}
		if !elevated {
			decisions[i].Install, decisions[i].State = false, StateNeedsAdmin
			decisions[i].Note = "names: a route for " + d.Domain + " needs an elevated process; run the whale service as installed"
			continue
		}
		if hasOurs(ev, d.Domain) {
			continue // already in place, nothing to rewrite
		}
		script, err := WindowsAddRuleScript(d.Domain, ip)
		if err == nil {
			_, err = runPowerShell(script)
		}
		if err != nil {
			decisions[i].State, decisions[i].Note = StateFailed, "names: the rule for "+d.Domain+" could not be added: "+err.Error()
		}
	}
	if elevated && ev.Unread == "" {
		for _, s := range Stale(domains, ev) {
			if script, err := WindowsRemoveRuleScript(s.Domain); err == nil {
				_, _ = runPowerShell(script)
			}
		}
	}
	return decisions
}

// Remove removes every rule of ours and names the domains. A process that is not elevated could not
// have added one, and touches nothing.
func Remove(inUse func() bool) ([]string, error) {
	if r := privilege.Current(); r != privilege.WindowsElevated && r != privilege.LocalSystem {
		return nil, nil
	}
	return removeOurs(windowsGather(), inUse, func(domain string) error {
		script, err := WindowsRemoveRuleScript(domain)
		if err != nil {
			return err
		}
		_, err = runPowerShell(script)
		return err
	})
}

func hasOurs(ev Evidence, domain string) bool {
	for _, r := range ev.Routes {
		if r.Ours && norm(r.Domain) == domain {
			return true
		}
	}
	return false
}

func windowsGather() Evidence {
	out, err := runPowerShell(WindowsGatherScript)
	if err != nil {
		return Evidence{Unread: "the name resolution policy table"}
	}
	nrpt, suffix, err := SplitWindowsGather(out)
	if err != nil {
		return Evidence{Unread: "the name resolution policy table"}
	}
	ev, err := WindowsEvidence(nrpt, suffix)
	if err != nil {
		return Evidence{Unread: err.Error()}
	}
	return ev
}

// powerShellExe is the system PowerShell by absolute path, never a PATH lookup.
func powerShellExe() string {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil || dir == "" {
		dir = `C:\Windows`
	}
	return filepath.Join(dir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

func runPowerShell(script string) (string, error) {
	argv := []string{powerShellExe(), "-NoProfile", "-NonInteractive", "-Command", script}
	cmd := exec.Command(argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return stdout.String(), nil
}
