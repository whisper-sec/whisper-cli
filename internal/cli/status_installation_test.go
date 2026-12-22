// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
	"github.com/whisper-sec/whisper-cli/internal/instcfg"
)

// status_installation_test.go proves the installation story from the entry point a user starts
// at: a client enrolled in another installation names that installation's backend in
// `whisper status`, and a public client's status is exactly what it was.

// labInstallation is the smallest document an installation states. Its nameservers derive
// from the base domain.
const labInstallation = `installation: { name: lab, base_domain: example.net }
network:      { asn: 64496, agent_prefix: 2001:db8:a000::/35 }
`

// isolatedInstallation gives a test its own HOME and session registry, no WHISPER_INSTALLATION and no managed
// path, and puts all three back afterwards.
func isolatedInstallation(t *testing.T) string {
	t.Helper()
	// stubSessionsDir re-homes the process (testenv.HermeticHome); the installation's
	// enrolment file lives in that home, so it runs once, first, and never again mid-test.
	stubSessionsDir(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(instcfg.EnvVar, "")
	instcfg.SetManagedPath("")
	t.Cleanup(func() { instcfg.SetManagedPath("") })
	return home
}

func statusTable(t *testing.T) string {
	t.Helper()
	deepencli_globals(t, globalFlags{})
	stdout, _ := captureStd(t, func() {
		if err := deepencli_exec(t, newStatusCmd(), "--agent-file", filepath.Join(t.TempDir(), "absent")); err != nil {
			t.Errorf("status errored: %v", err)
		}
	})
	return stdout
}

func TestStatus_PublicClientIsUnchanged(t *testing.T) {
	isolatedInstallation(t)
	out := statusTable(t)
	if strings.Contains(out, "backend") || strings.Contains(out, "installation") {
		t.Fatalf("a public client's status gained an installation line:\n%s", out)
	}
	if !strings.Contains(out, "connection") {
		t.Fatalf("control: the table did not print at all:\n%s", out)
	}
	st := statusJSON(t)
	if _, ok := st["installation"]; ok {
		t.Fatalf("a public client's status --json gained an installation object: %v", st)
	}
	if _, ok := st["backend"]; ok {
		t.Fatalf("a public client's status --json gained a backend: %v", st)
	}
}

func TestStatus_EnrolledClientNamesItsBackend(t *testing.T) {
	home := isolatedInstallation(t)
	doc := filepath.Join(t.TempDir(), "installation.yaml")
	if err := os.WriteFile(doc, []byte(labInstallation), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := enrollInstallation(doc); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(home, ".config", "whisper", "installation.yaml")
	if _, err := os.Stat(saved); err != nil {
		t.Fatalf("enrolment did not save the document where the client reads it: %v", err)
	}
	out := statusTable(t)
	if !strings.Contains(out, "backend") || !strings.Contains(out, "ns1.example.net (installation lab, enrolment "+saved+")") {
		t.Fatalf("an enrolled client's status does not name its backend:\n%s", out)
	}
	st := statusJSON(t)
	if st["backend"] != "ns1.example.net" {
		t.Fatalf("status --json backend = %v", st["backend"])
	}
	inst, _ := st["installation"].(map[string]any)
	if inst["name"] != "lab" || inst["agent_prefix"] != "2001:db8:a000::/35" {
		t.Fatalf("status --json installation = %v", st["installation"])
	}
	if _, has := inst["infra_prefix"]; has {
		t.Fatalf("an installation with no infra block prints one: %v", inst)
	}
	// And the rest of the client follows it: the report fallback and the agent block.
	if got := strings.Join(client.DefaultReportFallbackBases(), " "); got != "https://ns1.example.net https://ns2.example.net" {
		t.Fatalf("report fallback = %s", got)
	}
	if !inWhisperRange("2001:db8:a000::5") || inWhisperRange("2a04:2a01::5") {
		t.Fatal("`whisper ip` does not check against the enrolled installation's agent block")
	}

	// public puts the client back, and the status line goes with it.
	if err := enrollInstallation("public"); err != nil {
		t.Fatal(err)
	}
	if out := statusTable(t); strings.Contains(out, "backend") {
		t.Fatalf("after going back to public the backend line stayed:\n%s", out)
	}
}

func TestEnrollRefusesADocumentThatDoesNotParse(t *testing.T) {
	home := isolatedInstallation(t)
	doc := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(doc, []byte("installation: { name: lab }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := enrollInstallation(doc)
	if err == nil || !strings.Contains(err.Error(), "base_domain is required") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(home, ".config", "whisper", "installation.yaml")); !os.IsNotExist(serr) {
		t.Fatalf("a refused document was saved: %v", serr)
	}
	if err := enrollInstallation(" "); err == nil {
		t.Fatal("an empty --installation was accepted")
	}
}

// The managed setting reaches the client from the root command, as every other one does,
// and a document that cannot be read is said in status rather than silently dropped.
func TestManagedInstallationDocumentReachesStatus(t *testing.T) {
	isolatedInstallation(t)
	doc := filepath.Join(t.TempDir(), "installation.yaml")
	if err := os.WriteFile(doc, []byte(labInstallation), 0o644); err != nil {
		t.Fatal(err)
	}
	withSysPolicy(t, map[string]any{"InstallationDocument": doc}, "/etc/whisper/policy.json")
	root := NewRootCommand()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"whale", "syspolicy", "list", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := instcfg.Current(); got.Backend() != "ns1.example.net" || got.Source != "managed "+doc {
		t.Fatalf("the managed InstallationDocument never reached the client: %+v", got)
	}
	if out := statusTable(t); !strings.Contains(out, "ns1.example.net (installation lab, managed "+doc+")") {
		t.Fatalf("status does not name the managed backend:\n%s", out)
	}

	missing := filepath.Join(t.TempDir(), "absent.yaml")
	instcfg.SetManagedPath(missing)
	out := statusTable(t)
	if strings.Contains(out, "backend") || !strings.Contains(out, "installation") || !strings.Contains(out, missing) {
		t.Fatalf("a refused managed document is not reported in status:\n%s", out)
	}
}

func TestManagedInstallationDocumentIsCheckedLiberally(t *testing.T) {
	for raw, want := range map[any]string{
		"PUBLIC":                          "public",
		managedKeyFileForHost() + ".yaml": managedKeyFileForHost() + ".yaml",
	} {
		var p sysPolicy
		got, note := applySysPolicySetting(&p, sysPolicySpec{Name: "InstallationDocument", Kind: "string"}, raw)
		if got != want || note != "" {
			t.Errorf("InstallationDocument %v = %q (%q), want %q", raw, got, note, want)
		}
	}
	var p sysPolicy
	if got, note := applySysPolicySetting(&p, sysPolicySpec{Name: "InstallationDocument", Kind: "string"}, "relative.yaml"); got != "" || !strings.Contains(note, "absolute path") {
		t.Errorf("a relative InstallationDocument was accepted: %q %q", got, note)
	}
}
