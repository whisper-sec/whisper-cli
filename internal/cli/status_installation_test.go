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

// A profile goes to other machines, of other systems too. Made in another installation it names that installation twice,
// by its control address and by its document, at a place that is the same on every machine and never the maker's own.
func TestTheTemplateNamesTheInstallationItWasMadeIn(t *testing.T) {
	isolatedInstallation(t)
	places := map[string]string{
		"linux":   "/etc/whisper/installation.yaml",
		"darwin":  "/Library/Application Support/Whisper/installation.yaml",
		"windows": `C:\ProgramData\Whisper\installation.yaml`,
	}
	values := func(goos string) (control, document, body string) {
		body, err := sysPolicyTemplate(goos)
		if err != nil {
			t.Fatal(err)
		}
		return sysPolicyTemplateValue(sysPolicySpec{Name: "ControlURL"}, goos),
			sysPolicyTemplateValue(sysPolicySpec{Name: "InstallationDocument"}, goos), body
	}
	const note = "InstallationDocument is where"
	for goos := range places {
		control, document, body := values(goos)
		if control != client.DefaultControlURL || document != instcfg.PublicName || strings.Contains(body, note) {
			t.Errorf("the public %s template changed: %q %q", goos, control, document)
		}
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "own.yaml"), []byte(labInstallation), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv(instcfg.EnvVar, "own.yaml")
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	for goos, place := range places {
		control, document, body := values(goos)
		if !strings.Contains(control, "ns1.example.net") {
			t.Errorf("%s: ControlURL = %q, want the installation's own", goos, control)
		}
		if document != place {
			t.Errorf("%s: InstallationDocument = %q, want %q", goos, document, place)
		}
		if !strings.Contains(body, note) || strings.Contains(body, "own.yaml") {
			t.Errorf("%s: the template does not say that the document has to be put there, or names the maker's:\n%s", goos, body)
		}
	}
}

// A document nobody can read names no installation, and the public one in effect then is nobody's choice.
func TestAServiceIsNotInstalledUnderADocumentThatCannotBeRead(t *testing.T) {
	isolatedInstallation(t)
	t.Setenv(instcfg.EnvVar, filepath.Join(t.TempDir(), "absent.yaml"))
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	if err := checkOwnProfile(); err == nil || !strings.Contains(err.Error(), "absent.yaml") {
		t.Fatalf("err = %v, want a refusal that names the document", err)
	}
}

// The variable says public on a machine whose managed policy says otherwise: no enrolment cures that.
func TestTheRefusalNamesACureThatWorksUnderAManagedPolicy(t *testing.T) {
	isolatedInstallation(t)
	doc := filepath.Join(t.TempDir(), "installation.yaml")
	if err := os.WriteFile(doc, []byte(labInstallation), 0o644); err != nil {
		t.Fatal(err)
	}
	instcfg.SetManagedPath(doc)
	t.Setenv(instcfg.EnvVar, instcfg.PublicName)
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	err := checkOwnProfile()
	if err == nil || !strings.Contains(err.Error(), "Unset "+instcfg.EnvVar) || strings.Contains(err.Error(), "enroll") {
		t.Fatalf("err = %v, want one that says to unset the variable", err)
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

// Every line that asks for a key sends a client of the public installation to our console, and one of another
// installation, or one whose document was refused, to its operator: a key of our console is of no use there, and it
// would be sent to that installation's server.
func TestTheKeyAdviceNamesOurConsoleOnlyOnThePublicInstallation(t *testing.T) {
	isolatedInstallation(t)
	deepencli_globals(t, globalFlags{})
	instcfg.Reset()
	t.Cleanup(instcfg.Reset)
	deepencli_pipeStdin(t, "") // a pipe is not a terminal, so login takes its headless branch

	const operator = "the operator of this installation makes one for you"
	lines := func() map[string]string {
		_, emptyStdin := readKeyStdin(strings.NewReader(""))
		_, prompt := captureStd(t, func() {
			deepencli_pipeStdin(t, "\n")
			_, _ = promptForKey()
		})
		_, choice := captureStd(t, func() {
			deepencli_pipeStdin(t, "\n")
			_, _ = promptLoginChoice()
		})
		return map[string]string{
			"no key":             noKeyProblem().Detail,
			"an empty key":       saveAndVerify("").Error(),
			"an empty stdin":     emptyStdin.Error(),
			"login":              deepencli_exec(t, newLoginCmd()).Error(),
			"login --manual":     deepencli_exec(t, newLoginCmd(), "--manual").Error(),
			"the resolver":       errResolverNeedsKey().Error(),
			"the key prompt":     prompt,
			"the sign-in choice": choice,
		}
	}
	for name, text := range lines() {
		want := "get one at " + client.APIKeysURL
		if name == "the sign-in choice" {
			want = "Press Enter to sign in at " + hostOf(client.DefaultConsoleURL)
		}
		if !strings.Contains(text, want) || strings.Contains(text, "operator") {
			t.Errorf("public, %s: %q does not say %q", name, text, want)
		}
	}
	if _, _, how := scopeSentence("Missing required scope: s"); !strings.Contains(how, client.DefaultConsoleURL) {
		t.Errorf("public: the missing scope: %q", how)
	}
	if cell := strings.Join(notebookCell(1080), "\n"); !strings.Contains(cell, "https://cli.whisper.online/dl/") {
		t.Errorf("public: the notebook cell lost its download:\n%s", cell)
	}

	doc := filepath.Join(t.TempDir(), "installation.yaml")
	if err := os.WriteFile(doc, []byte(labInstallation), 0o644); err != nil {
		t.Fatal(err)
	}
	for which, path := range map[string]string{"another installation": doc, "a refused document": doc + ".absent"} {
		t.Setenv(instcfg.EnvVar, path)
		instcfg.Reset()
		for name, text := range lines() {
			if !strings.Contains(text, operator) || strings.Contains(text, "whisper.security") || strings.Contains(text, "--web") {
				t.Errorf("%s, %s: %q", which, name, text)
			}
		}
		if _, _, how := scopeSentence("Missing required scope: s"); !strings.HasPrefix(how, "Ask the operator of this installation") ||
			strings.Contains(how, "whisper.security") {
			t.Errorf("%s, the missing scope: %q", which, how)
		}
		if cell := strings.Join(notebookCell(1080), "\n"); strings.Contains(cell, "whisper.online") {
			t.Errorf("%s: the notebook cell downloads the public client:\n%s", which, cell)
		}
	}

	// A console the person names is the one named, there too.
	g.consoleURL = "https://console.example.net"
	if got := keyAdvice(); got != "get one at https://console.example.net/api-keys" {
		t.Errorf("with --console-url: %q", got)
	}
}
