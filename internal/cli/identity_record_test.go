// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/testenv"
	"github.com/whisper-sec/whisper-cli/internal/trustverify"
)

func TestIdentityRecord_IsRegisteredUnderIdentity(t *testing.T) {
	cmd := newIdentityCmd()
	sub, _, err := cmd.Find([]string{"record"})
	if err != nil || sub.Name() != "record" {
		t.Fatalf("identity record is not registered: %v", err)
	}
	if !strings.Contains(cmd.Long, "whisper identity record") {
		t.Fatal("the identity help lists record")
	}
	if sub.Flags().Lookup("resolver") == nil || sub.Flags().Lookup("agent-file") == nil {
		t.Fatal("record takes --resolver and --agent-file")
	}
}

func TestIdentityRecord_TargetNeedsNoKeyForAnAddressOrAName(t *testing.T) {
	testenv.HermeticHome(t)
	for _, in := range []string{"2a04:2a01:9::abcd", "mac-1.t1.agents.whisper.online", "mac-1.t1.agents.whisper.online."} {
		got, err := recordTarget(in, "")
		if err != nil || got != in {
			t.Fatalf("%q: %q %v", in, got, err)
		}
	}
}

func TestIdentityRecord_TargetFromTheAgentFile(t *testing.T) {
	dir := testenv.HermeticHome(t)
	file := filepath.Join(dir, "agent")
	if err := os.WriteFile(file, []byte("2a04:2a01:9::e08\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := recordTarget("", file)
	if err != nil || got != "2a04:2a01:9::e08" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := recordTarget("", filepath.Join(dir, "missing")); err == nil ||
		!strings.Contains(err.Error(), "whisper connect") {
		t.Fatalf("no agent: %v", err)
	}
}

func TestIdentityRecord_StateWordsAreTheCards(t *testing.T) {
	for state, want := range map[string]string{
		trustverify.RecordValidated:  "Passed",
		trustverify.RecordFailed:     "Failed",
		trustverify.RecordAbsent:     "None published",
		trustverify.RecordUnchecked:  "Not checked",
		trustverify.RecordUnanchored: "Key not anchored",
		"":                           "Not checked",
	} {
		if got := recordStateWord(state); got != want {
			t.Fatalf("%q: %q", state, got)
		}
	}
}

func TestIdentityRecord_RenderShowsTheLedgersOwnWords(t *testing.T) {
	rec := &trustverify.PublicRecord{
		Address: "2a04:2a01:9::e08", FQDN: "mac-1.t1.agents.whisper.online", CheckedAt: "2026-12-17T07:00:00Z",
		Resolver: "system",
		Name:     trustverify.NameProof{State: trustverify.RecordValidated, Detail: "proven"},
		Records: []trustverify.PublishedRecord{
			{Kind: "dane", Owner: "_443._tcp.mac-1.t1.agents.whisper.online", Type: "TLSA",
				State: trustverify.RecordValidated, Values: []string{"3 1 1 abcd"}},
			{Kind: "smime", Owner: "x._smimecert.mac-1.t1.agents.whisper.online", Type: "SMIMEA",
				State: trustverify.RecordAbsent, Values: []string{}, Detail: "no SMIMEA is published"},
		},
		RDAP: trustverify.RDAPRecord{State: trustverify.RecordValidated, URL: "https://rdap.example/ip/x"},
		Transparency: trustverify.TransparencyRecord{State: trustverify.RecordValidated,
			Inclusion: trustverify.RecordValidated, IncludedLeaves: 1, TreeSize: 9,
			Events: []trustverify.TransparencyEvent{{Action: "issuance", Time: "2026-03-03T10:00:00Z"}}},
		Checkpoint: trustverify.CheckpointRead{State: trustverify.RecordValidated, TreeSize: 9,
			Claim: "a claim the ledger made", Cosigners: 2, CosignersVerified: 1},
	}
	var b bytes.Buffer
	renderPublicRecord(&b, rec)
	out := b.String()
	for _, want := range []string{"Key pin (DANE)", "3 1 1 abcd", "None published", "no SMIMEA is published",
		"Registry record (RDAP)", "2026-03-03T10:00:00Z  issuance", `The ledger says: "a claim the ledger made"  Witnesses: 2`,
		"1 of the 2 cosignature(s)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	rec.Checkpoint.Claim = ""
	b.Reset()
	renderPublicRecord(&b, rec)
	if !strings.Contains(b.String(), "(the ledger stated no claim)") {
		t.Fatal(b.String())
	}
	// A checkpoint whose key is not anchored is never shown as passed, and says why.
	rec.Transparency.State = trustverify.RecordUnanchored
	rec.Transparency.Inclusion = trustverify.RecordUnanchored
	rec.Transparency.Detail = "the ledger key is not anchored, so the inclusion verifies only under the published key"
	rec.Checkpoint.State = trustverify.RecordUnanchored
	rec.Checkpoint.Detail = "signed by key d40e573a, which verifies only under the key the service publishes"
	b.Reset()
	renderPublicRecord(&b, rec)
	if out := b.String(); !strings.Contains(out, "checkpoint: Key not anchored, tree of 9") ||
		!strings.Contains(out, rec.Checkpoint.Detail) || strings.Contains(out, "checkpoint: Passed") ||
		!strings.Contains(out, "inclusion: Key not anchored") || !strings.Contains(out, "Public record  Key not anchored") ||
		!strings.Contains(out, rec.Transparency.Detail) || strings.Contains(out, "inclusion: Passed") {
		t.Fatal(out)
	}
}
