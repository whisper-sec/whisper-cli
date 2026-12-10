// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package resolverprofile

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// winrun_test.go proves the Windows applier hands PowerShell its script on stdin: the argv names
// no file and carries no part of the script, and (where a PowerShell is installed) the bootstrap
// runs a multi-line script whole, with its exit code intact.

func TestWinPowerShellArgvNamesNoFileAndNoScript(t *testing.T) {
	argv := winPowerShellArgv()
	joined := strings.Join(argv, " ")
	for _, bad := range []string{"-File", ".ps1", "-EncodedCommand", "dns-query"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("the PowerShell argv must not carry %q: %v", bad, argv)
		}
	}
	// argv[0] is an absolute path ending in the System32 PowerShell, never a bare name that an
	// elevated PATH lookup could resolve to a planted copy.
	if !strings.HasSuffix(strings.ToLower(argv[0]), `\system32\windowspowershell\v1.0\powershell.exe`) ||
		!(len(argv[0]) > 3 && argv[0][1] == ':' && argv[0][2] == '\\') {
		t.Fatalf("argv[0] must be the full System32 PowerShell path: %q", argv[0])
	}
	if argv[len(argv)-2] != "-Command" || argv[len(argv)-1] != winStdinBootstrap {
		t.Fatalf("the argv must end in -Command <bootstrap>: %v", argv)
	}
	if !strings.Contains(winStdinBootstrap, "OpenStandardInput") || !strings.Contains(winStdinBootstrap, "ReadToEnd") {
		t.Fatalf("the bootstrap must read the whole script from stdin: %s", winStdinBootstrap)
	}
}

// runBootstrap runs the applier's argv against a local PowerShell, with the script on stdin.
func runBootstrap(t *testing.T, script string) (string, int) {
	t.Helper()
	ps, err := exec.LookPath("pwsh")
	if err != nil {
		if ps, err = exec.LookPath("powershell"); err != nil {
			t.Skip("no PowerShell on this host")
		}
	}
	argv := winPowerShellArgv()
	cmd := exec.Command(ps, argv[1:]...)
	cmd.Stdin = strings.NewReader(script)
	b, err := cmd.CombinedOutput()
	var xe *exec.ExitError
	if errors.As(err, &xe) {
		return string(b), xe.ExitCode()
	}
	if err != nil {
		t.Fatalf("could not run PowerShell: %v", err)
	}
	return string(b), 0
}

func TestWinStdinBootstrapRunsAMultiLineScriptWithItsExitCode(t *testing.T) {
	script := winWrapScript("$v = @'\nhere-string line\n'@\nif ($true) {\n  Write-Output $v\n}\nexit 7\n")
	out, code := runBootstrap(t, script)
	if code != 7 || !strings.Contains(out, "here-string line") {
		t.Fatalf("exit %d, output %q: want 7 and the here-string", code, out)
	}
}

func TestWinStdinBootstrapFailsOnATerminatingError(t *testing.T) {
	out, code := runBootstrap(t, winWrapScript("Get-Item 'no-such-item-here'\nWrite-Output 'kept going'\n"))
	if code == 0 || strings.Contains(out, "kept going") {
		t.Fatalf("a terminating error must stop the script with a non-zero exit: %d %q", code, out)
	}
}
