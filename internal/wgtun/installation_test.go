// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package wgtun

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// useLabInstallation points this process at a small installation for one test.
func useLabInstallation(t *testing.T) {
	t.Helper()
	useLabInstallationWith(t, "")
}

// useLabInstallationWith adds more network keys, each one with a comma in front.
func useLabInstallationWith(t *testing.T, network string) {
	t.Helper()
	doc := filepath.Join(t.TempDir(), "installation.yaml")
	body := "installation: { name: lab, base_domain: example.net }\n" +
		"network: { asn: 64496, agent_prefix: 2001:db8:a000::/35" + network + " }\n"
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

// With no resolver to ask, IPv4 is wrapped into the installation's own NAT64 when it has one, and
// never into the public installation's.
func TestAnUnconfirmedTunnelNeverWrapsIntoAnotherInstallationsPrefix(t *testing.T) {
	t.Setenv(nat64PrefixEnv, "")
	silent := func() *nameService {
		return newNameService(context.Background(), &dnsStack{refuseConnect: true}, resolverAddr(), netip.Prefix{})
	}
	asItWas, _ := NAT64Prefix()
	public := netip.MustParsePrefix("2a04:2a00:64::/96")
	if ns := silent(); ns.prefix != public {
		t.Fatalf("control: the public installation wraps into %v, want %v", ns.prefix, public)
	}
	t.Run("none stated", func(t *testing.T) {
		useLabInstallation(t)
		ns := silent()
		if ns.prefix != asItWas || strings.Contains(ns.verdict, public.String()) || !strings.Contains(ns.verdict, "network.nat64_prefix") {
			t.Fatalf("prefix = %v, verdict %q; want %v kept and the missing key named", ns.prefix, ns.verdict, asItWas)
		}
	})
	t.Run("stated", func(t *testing.T) {
		useLabInstallationWith(t, `, nat64_prefix: "2001:db8:64::/96"`)
		if ns := silent(); ns.prefix != netip.MustParsePrefix("2001:db8:64::/96") {
			t.Fatalf("prefix = %v, want the installation's own", ns.prefix)
		}
	})
}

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
