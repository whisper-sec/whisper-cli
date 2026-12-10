// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build windows

package cli

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

// Elevated, an agent or bind file the guarded read refuses (a junction on its path,
// an owner the guard does not trust, a directory others can change) is not "absent". Read as
// absent, connect would bind another agent or mint a new one, and enroll would register a
// second identity over the one the marker records. Each acting caller stops with the reason.

func refusedByOwner(t *testing.T, p string) {
	t.Helper()
	testenv.SetOwnerOrSkip(t, p, testenv.UsersSID(t))
}

func TestElevatedConnectRefusesARefusedAgentFile(t *testing.T) {
	testenv.HermeticHome(t)
	if err := client.SaveAgent("", "db-01"); err != nil {
		t.Fatal(err)
	}
	refusedByOwner(t, client.DefaultAgentFile())
	secfile.ActElevatedForTest(t)
	sel, fromFile, err := resolveAgentSelectorSource("", "")
	if err == nil {
		t.Fatalf("a refused agent file read as no saved agent (sel %q fromFile %v): connect would mint a new agent", sel, fromFile)
	}
	if !strings.Contains(err.Error(), client.DefaultAgentFile()) || !strings.Contains(err.Error(), "while elevated") {
		t.Fatalf("the refusal should name the file and say why: %v", err)
	}
	if savedAgentAbsent("") {
		t.Fatal("a refused agent file counted as absent, so a new pin would be written over it")
	}
	// An explicit --agent still wins without reading the file.
	if sel, _, err := resolveAgentSelectorSource("db-02", ""); err != nil || sel != "db-02" {
		t.Fatalf("an explicit --agent: %q %v", sel, err)
	}
}

func TestElevatedEnrollRefusesARefusedBindMarker(t *testing.T) {
	testenv.HermeticHome(t)
	addr := netip.MustParseAddr("2a04:2a01:9:1:aaaa:bbbb:cccc:dddd")
	if err := client.WriteBoundFile(client.DefaultBoundFile(), "register", addr, "host.whisper.online", "ag_bound"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	refusedByOwner(t, client.DefaultBoundFile())
	secfile.ActElevatedForTest(t)
	res, err := runEnroll("", false)
	if err == nil {
		t.Fatalf("enroll went on past a refused marker: %+v", res)
	}
	// Without the refusal the marker would read as "unbound" and enroll would go on to the control
	// plane; with no key here that fails too, but for the wrong reason. The error must be the marker's.
	if !strings.Contains(err.Error(), client.DefaultBoundFile()) || !strings.Contains(err.Error(), "while elevated") {
		t.Fatalf("enroll should stop on the refused marker, naming it: %v", err)
	}
	if _, serr := os.Stat(client.DefaultBoundFile()); serr != nil {
		t.Fatalf("the marker is gone: %v", serr)
	}
}

func TestElevatedEnrollRefusesAMarkerThroughAJunction(t *testing.T) {
	home := testenv.HermeticHome(t)
	real := t.TempDir()
	addr := netip.MustParseAddr("2a04:2a01:9:1::7")
	if err := client.WriteBoundFile(filepath.Join(real, "bound"), "register", addr, "n", "a"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
		t.Fatal(err)
	}
	testenv.Junction(t, real, filepath.Join(home, ".config", "whisper"))
	secfile.ActElevatedForTest(t)
	if _, err := runEnroll("", false); err == nil || !strings.Contains(err.Error(), "while elevated") {
		t.Fatalf("a marker reached through a junction must stop enroll with the reason: %v", err)
	}
}
