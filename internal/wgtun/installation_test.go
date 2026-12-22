// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// useLabInstallation points this process at a small installation for one test.
func useLabInstallation(t *testing.T) {
	t.Helper()
	doc := filepath.Join(t.TempDir(), "installation.yaml")
	body := "installation: { name: lab, base_domain: example.net }\n" +
		"network: { asn: 64496, agent_prefix: 2001:db8:a000::/35 }\n"
	if err := os.WriteFile(doc, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(instcfg.EnvVar, doc)
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	if instcfg.Current().Name != "lab" {
		t.Fatalf("control: the lab installation is not in effect: %+v", instcfg.Current())
	}
}

func labAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestAgentPlaneFollowsTheInstallation(t *testing.T) {
	t.Setenv(WhisperPublicResolverEnv, "")
	pub := fallbackResolvers()
	if len(pub) != 3 || pub[0] != labAddr("2a04:2a01:0:53::1") || pub[1] != labAddr("2a04:2a01:0:53:8000::1") || pub[2] != labAddr("2a04:2a00::53") {
		t.Fatalf("public ladder = %v", pub)
	}
	if !agentBlock().Contains(labAddr("2a04:2a01::5")) {
		t.Fatal("public agent block")
	}
	useLabInstallation(t)
	lab := fallbackResolvers()
	if len(lab) != 2 || lab[0] != labAddr("2001:db8:a000:53::1") || lab[1] != labAddr("2001:db8:a000:53:8000::1") {
		t.Fatalf("lab ladder = %v (no infra block stated, so no office resolver)", lab)
	}
	if !agentBlock().Contains(labAddr("2001:db8:a000::5")) || agentBlock().Contains(labAddr("2a04:2a01::5")) {
		t.Fatalf("lab agent block = %v", agentBlock())
	}
}
