// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package resolverprofile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// stage_test.go proves the macOS DoH profile is staged at an absolute path in a fresh directory
// of its own, by the applier and by the printed script alike, and never at the bare name in the
// directory the command runs from.

func keylessDarwinDoH() Rendered {
	return Profile{Mode: ModeDoH, OS: "darwin", DohTemplate: "https://doh.whisper.online/dns-query"}.Render(Host{})
}

func keyedDarwinDoH() Rendered {
	return Profile{Mode: ModeDoH, OS: "darwin", DohTemplate: "https://doh.whisper.online/t/dns-query",
		AppleProfileURL: "https://resolver.whisper.online/apple/t.mobileconfig"}.Render(Host{})
}

func TestStageMobileconfigRewritesEveryMentionToOneAbsolutePath(t *testing.T) {
	for name, r := range map[string]Rendered{"keyless": keylessDarwinDoH(), "keyed": keyedDarwinDoH()} {
		steps, dir, err := stageMobileconfig(r.Apply)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		if !filepath.IsAbs(dir) {
			t.Fatalf("%s: staging dir %q is not absolute", name, dir)
		}
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() {
			t.Fatalf("%s: staging dir %v err %v, want a fresh directory", name, fi, err)
		}
		// Windows has no mode bits to read back: Go synthesises 0777 or 0555 from the read-only
		// attribute, so 0755 is a unix property and is held only there.
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s: staging dir mode %v, want 0755", name, fi.Mode().Perm())
		}
		want := filepath.Join(dir, darwinMobileconfigFile)
		if mentionsMobileconfig(steps) {
			t.Fatalf("%s: a bare-name mention survived staging: %v", name, steps)
		}
		seen := 0
		for _, s := range steps {
			if s.File != nil && s.File.Path == want {
				seen++
			}
			for _, a := range s.Cmd {
				if a == want {
					seen++
				}
			}
		}
		if seen != 2 { // write+open, or curl -o + open
			t.Fatalf("%s: want the staged path in exactly two places, got %d: %v", name, seen, steps)
		}
		// The rendered plan itself is left as it was: staging copies.
		if !mentionsMobileconfig(r.Apply) {
			t.Fatalf("%s: staging changed the caller's plan", name)
		}
	}
}

func TestStageMobileconfigMakesAFreshDirectoryEachTime(t *testing.T) {
	_, a, err := stageMobileconfig(keylessDarwinDoH().Apply)
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := stageMobileconfig(keylessDarwinDoH().Apply)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(a); _ = os.RemoveAll(b) })
	if a == b {
		t.Fatalf("two stagings shared %s", a)
	}
}

func TestStageMobileconfigLeavesOtherPlansAlone(t *testing.T) {
	r := Profile{Mode: ModeDNS53, OS: "darwin", ResolverIPs: []string{"2a04:2a01:0:53::42"}}.Render(Host{})
	steps, dir, err := stageMobileconfig(r.Apply)
	if err != nil || dir != "" || len(steps) != len(r.Apply) {
		t.Fatalf("a plan with no profile must come back unchanged: dir %q err %v", dir, err)
	}
}

func TestWriteStagedFileCreatesTheFileAtItsMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), darwinMobileconfigFile)
	if err := writeStagedFile(p, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("staged file %v err %v", fi, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "<plist/>" {
		t.Fatalf("content %q", b)
	}
}

func TestWriteStagedFileRefusesANameAlreadyThere(t *testing.T) {
	p := filepath.Join(t.TempDir(), darwinMobileconfigFile)
	if err := os.WriteFile(p, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeStagedFile(p, []byte("new"), 0o644); err == nil {
		t.Fatal("a staged create must be exclusive")
	}
	if b, _ := os.ReadFile(p); string(b) != "keep" {
		t.Fatalf("the existing file was written into: %q", b)
	}
}

func TestPrintedDarwinScriptStagesInAFreshDirectory(t *testing.T) {
	for name, r := range map[string]Rendered{"keyless": keylessDarwinDoH(), "keyed": keyedDarwinDoH()} {
		script := r.ApplyScript()
		if !strings.Contains(script, `stage="$(mktemp -d /tmp/whisper-dns.XXXXXX)"`) {
			t.Fatalf("%s: the printed script must make its own staging directory:\n%s", name, script)
		}
		if !strings.Contains(script, `open "$stage/whisper-dns.mobileconfig"`) {
			t.Fatalf("%s: open must name the staged path:\n%s", name, script)
		}
		for _, line := range strings.Split(script, "\n") {
			for _, f := range strings.Fields(line) {
				if f == darwinMobileconfigFile {
					t.Fatalf("%s: the bare relative name is still a target: %q", name, line)
				}
			}
		}
	}
	if s := keylessDarwinDoH().ApplyScript(); !strings.Contains(s, "set -C\ncat > \"$stage/whisper-dns.mobileconfig\" <<'WHISPER_EOF'") {
		t.Fatalf("the local profile must be created exclusively in the staging directory:\n%s", s)
	}
	if s := keyedDarwinDoH().ApplyScript(); !strings.Contains(s, `curl -fsSL -o "$stage/whisper-dns.mobileconfig" `) {
		t.Fatalf("the download must land in the staging directory:\n%s", s)
	}
}

func TestPrintedLinuxScriptHasNoStagingDirectory(t *testing.T) {
	r := Profile{Mode: ModeDoH, OS: "linux", DohTemplate: "https://doh.whisper.online/dns-query"}.Render(Host{})
	if strings.Contains(r.ApplyScript(), "mktemp") {
		t.Fatal("only the darwin profile is staged")
	}
}
