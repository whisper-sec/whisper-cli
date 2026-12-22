// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package whale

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

func TestAgentBlockFollowsTheInstallation(t *testing.T) {
	if AgentsPrefix().String() != "2a04:2a01::/32" || WhisperRange() != AgentsPrefix() || agentBlock() != AgentsPrefix() {
		t.Fatalf("public: %v %v %v", AgentsPrefix(), WhisperRange(), agentBlock())
	}
	useLabInstallation(t)
	for _, p := range []netip.Prefix{AgentsPrefix(), WhisperRange(), agentBlock()} {
		if !p.Contains(labAddr("2001:db8:a000::5")) || p.Contains(labAddr("2a04:2a01::5")) {
			t.Fatalf("lab agent block = %v", p)
		}
	}
}

// A node of any installation refuses to advertise its own agent block and, still, the
// public pair's blocks.
func TestReservedRoutesFollowTheInstallation(t *testing.T) {
	useLabInstallation(t)
	for _, cidr := range []string{"2001:db8:a000::/48", "2001:db8:a000::/35", "2a04:2a01::/48", "2a04:2a00::/40"} {
		if _, err := ParseRoute(cidr); err == nil {
			t.Errorf("ParseRoute(%s) was accepted under the lab installation", cidr)
		}
	}
	if _, err := ParseRoute("2001:db8:c000::/48"); err != nil {
		t.Errorf("control: an ordinary prefix outside every Whisper block was refused: %v", err)
	}
}
