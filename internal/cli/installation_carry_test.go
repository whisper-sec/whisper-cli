// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
	"github.com/whisper-sec/whisper-cli/internal/testenv"
)

const corpDoc = "installation:\n  name: corp\n  base_domain: corp.example\nnetwork:\n  asn: 65000\n  agent_prefix: 2001:db8:a000::/36\n"

func inCorp(t *testing.T) {
	t.Helper()
	t.Setenv(instcfg.EnvVar, "")
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	if _, err := instcfg.Save([]byte(corpDoc)); err != nil {
		t.Fatal(err)
	}
}

// The key a bind gives a host service comes with the document, or the service would send it to the public installation.
func TestABindGivesTheServiceItsInstallation(t *testing.T) {
	testenv.HermeticHome(t)
	inCorp(t)
	sys := systemProfileDir(t)
	withServiceContext(t, sensorHost(sys, true))
	withHostname(t, "WIN-FRONTDESK-01")
	enrollRecording(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(sys, "key")) {
		t.Fatal("the service has no key")
	}
	if in := profileInstallation(sys); in.Name != "corp" || in.Warning != "" {
		t.Fatalf("the service is in %+v", in)
	}

	// Back to the public installation: the key there is corp's, so the service stays in corp and keeps its document.
	if _, err := instcfg.Save([]byte(instcfg.PublicName)); err != nil {
		t.Fatal(err)
	}
	if _, err := runEnroll("", true); err == nil {
		t.Fatal("a service changed installation under a key of the other")
	}
	if in := profileInstallation(sys); in.Name != "corp" {
		t.Fatalf("the service is in %s", in.Name)
	}
}

// Root in the unit's own home, with the installation in the environment only: the unit does not see the environment.
func TestABindUnderTheVariableLeavesTheDocument(t *testing.T) {
	testenv.HermeticHome(t)
	doc := filepath.Join(t.TempDir(), "corp.yaml")
	if err := os.WriteFile(doc, []byte(corpDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(instcfg.EnvVar, doc)
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	withServiceContext(t, serviceIdentityContext{Installed: true, Service: "whisper-sensor", Sensor: true, Account: "root", Self: true, Elevated: true, CanRead: true})
	withHostname(t, "lab-01")
	enrollRecording(t, nil)
	if _, err := runEnroll("", false); err != nil {
		t.Fatal(err)
	}
	if in := instcfg.InProfile(instcfg.UserFile()); in.Name != "corp" || in.Warning != "" {
		t.Fatalf("the service is in %+v", in)
	}
	if err := checkOwnProfile(); err != nil {
		t.Fatal(err)
	}

	// A key that is there without its document: neither a bind nor an install goes on.
	if err := os.Remove(instcfg.UserFile()); err != nil {
		t.Fatal(err)
	}
	instcfg.Reset()
	if err := os.WriteFile(filepath.Join(filepath.Dir(instcfg.UserFile()), "key"), []byte("whisper_live_x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOwnProfile(); err == nil {
		t.Error("a service was installed that does not see its installation")
	}
	if _, err := runEnroll("", true); err == nil {
		t.Error("a bind went on")
	}
}

func TestAProfileChangesInstallationOnlyWithoutAKey(t *testing.T) {
	testenv.HermeticHome(t)
	inCorp(t)
	dir := systemProfileDir(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("whisper_live_x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := carryInstallation(instcfg.Current(), dir); err == nil || exists(filepath.Join(dir, installationFile)) {
		t.Fatalf("a profile with a public key joined corp (%v)", err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	for _, in := range []instcfg.Installation{instcfg.Current(), instcfg.Public()} {
		if err := carryInstallation(in, dir); err != nil {
			t.Fatal(err)
		}
		if got := profileInstallation(dir); got.Name != in.Name {
			t.Fatalf("the profile is in %s, wanted %s", got.Name, in.Name)
		}
	}
	if err := carryInstallation(instcfg.Installation{Warning: "refused"}, dir); err == nil {
		t.Fatal("a document that was refused was carried")
	}
}

// An installation that adds its NAT64 or changes its AS number keeps its backends. A profile with the document from
// before gets the new one, key or no key.
func TestAChangedDocumentReachesAProfileThatIsInTheInstallation(t *testing.T) {
	testenv.HermeticHome(t)
	inCorp(t)
	dir := systemProfileDir(t)
	if err := carryInstallation(instcfg.Current(), dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte("whisper_live_x"), 0o600); err != nil {
		t.Fatal(err)
	}
	withNAT64 := corpDoc + "  nat64_prefix: 2001:db8:64::/96\n"
	for _, doc := range []string{withNAT64, strings.Replace(withNAT64, "65000", "65001", 1), corpDoc} {
		if _, err := instcfg.Save([]byte(doc)); err != nil {
			t.Fatal(err)
		}
		instcfg.Reset()
		want := instcfg.Current()
		if err := carryInstallation(want, dir); err != nil {
			t.Fatal(err)
		}
		if got := profileInstallation(dir); got.NAT64 != want.NAT64 || got.ASN != want.ASN || got.Name != "corp" {
			t.Fatalf("the profile has NAT64 %v and AS%d, wanted %v and AS%d", got.NAT64, got.ASN, want.NAT64, want.ASN)
		}
	}
}
