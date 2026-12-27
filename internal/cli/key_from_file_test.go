// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/whisper-sec/whisper-cli/internal/projcfg"
)

// typedKey finds a line that has a key, or a place to type one, on a command line: whoever pastes it
// leaves the key in the shell's history.
var typedKey = regexp.MustCompile(`(API_KEY|WHISPER_KEY|_SECRET)=(\{|<|whisper_|\.\.\.)|login (\{|<|whisper_)|(--from-literal=api-key|\becho \{key)`)

func TestNoTextAsksForAKeyOnACommandLine(t *testing.T) {
	for _, bad := range []string{
		"WHISPER_API_KEY={the key} whisper connect", "whisper login <key>", "echo {key} | whisper login -",
		"kubectl create secret generic whisper --from-literal=api-key=x", "export TS_API_KEY=...",
	} {
		if !typedKey.MatchString(bad) {
			t.Fatalf("the check does not find %q, so it proves nothing", bad)
		}
	}
	check := func(where, text string) {
		if m := typedKey.FindString(text); m != "" {
			t.Errorf("%s has %q: read the key from a file instead (key_from_file.go)", where, m)
		}
	}
	seen := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		seen++
		check(c.CommandPath(), c.Long+"\n"+c.Example+"\n"+c.Flags().FlagUsages())
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(NewRootCommand())
	if seen < 50 {
		t.Fatalf("only %d commands were read", seen)
	}
	for _, s := range sysPolicySpecs() {
		check("syspolicy "+s.Name, s.Help)
	}
	check("notebook cell", strings.Join(notebookCell(1080), "\n"))
	for _, target := range []string{"compose", "k8s"} {
		_, printed := captureStd(t, func() {
			printInitContainerSummary(projcfg.PathsFor(t.TempDir()), projcfg.Config{Port: 1080}, target, "m.yml", true, projcfg.PyEnvResult{}, nil, "")
		})
		check("init "+target, printed)
		p, cfg := projcfg.PathsFor(t.TempDir()), projcfg.Config{Port: 1080}
		write, manifest := func() (bool, error) { return projcfg.WriteComposeSidecar(p, cfg, "") }, "compose.yml"
		if target == "k8s" {
			write, manifest = func() (bool, error) { return projcfg.WriteK8sSidecar(p, cfg) }, "whisper-sidecar.yaml"
		}
		if err := os.MkdirAll(p.WhisperDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := write(); err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(filepath.Join(p.WhisperDir, manifest))
		if err != nil {
			t.Fatal(err)
		}
		check(manifest, string(text))
		// In a project the key lies where git ignores it: every line names the file in .whisper/.
		for where, s := range map[string]string{"init " + target: printed, manifest: string(text)} {
			all, in := strings.Count(s, "whisper.key"), strings.Count(s, ".whisper/whisper.key")
			if all == 0 || all != in {
				t.Errorf("%s names the key file %d times, %d of them in .whisper/", where, all, in)
			}
		}
	}
	check("the refusal of a managed sign-in", sysPolicyLoginRefusal().Error())
}

func TestCreateSaysHowTheNodeJoins(t *testing.T) {
	c, _, err := NewRootCommand().Find([]string{"create"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{saveKeyFileCmd, joinFromKeyFileCmd} {
		if !strings.Contains(c.Long, want) {
			t.Errorf("the help of create does not have %q", want)
		}
	}
}

func TestEnvFromFileFitsTheShell(t *testing.T) {
	for goos, want := range map[string]string{
		"linux":   `export WHISPER_API_KEY="$(cat whisper.key)"`,
		"darwin":  `export WHISPER_API_KEY="$(cat whisper.key)"`,
		"windows": `$env:WHISPER_API_KEY = cat whisper.key`,
	} {
		if got := envFromFile(goos, "WHISPER_API_KEY", "whisper.key"); got != want {
			t.Errorf("%s: %q, want %q", goos, got, want)
		}
	}
}

// The commands we print name a file in the folder they are run in. The key has to land in it, and the
// folder keeps its rights.
func TestTheKeyLandsInTheNamedFile(t *testing.T) {
	srv := recordingServer(t, nil, nil)
	defer srv.Close()
	dir := t.TempDir()
	t.Chdir(dir)
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	savedG := g
	defer func() { g = savedG }()
	root := NewRootCommand()
	root.SetIn(strings.NewReader("whisper_live_notarealkey0\n"))
	root.SetArgs([]string{"login", "-", "--key-file", "whisper.key", "--control-url", srv.URL})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "whisper.key"))
	if err != nil || string(got) != "whisper_live_notarealkey0" {
		t.Fatalf("the file holds %q (%v)", got, err)
	}
	if after, err := os.Stat(dir); err != nil || after.Mode() != before.Mode() {
		t.Fatalf("the folder's rights moved from %v to %v (%v)", before.Mode(), after.Mode(), err)
	}
}
