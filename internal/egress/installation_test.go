// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package egress

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// The bearer of an installation's agent goes to that installation's egress, whatever the connect answer named.
func TestTheBearerStaysInTheInstallation(t *testing.T) {
	doc := filepath.Join(t.TempDir(), "installation.yaml")
	const yaml = "installation:\n  name: corp\n  base_domain: corp.example\nnetwork:\n  asn: 65000\n  agent_prefix: 2001:db8:a000::/36\n"
	if err := os.WriteFile(doc, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(instcfg.EnvVar, doc)
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	const own, other = "egress.corp.example:443", "egress.whisper.online:443"
	for _, c := range []struct {
		host string
		alts []string
		ok   bool
	}{{own, nil, true}, {other, nil, false}, {own, []string{other}, false}} {
		p, err := StartLocalProxy(t.Context(), c.host, "et_x", Options{Alternates: c.alts})
		if p != nil {
			p.Stop()
		}
		if c.ok != (err == nil) || !c.ok && !errors.Is(err, instcfg.ErrOutside) {
			t.Errorf("%s %v: %v", c.host, c.alts, err)
		}
	}
}
