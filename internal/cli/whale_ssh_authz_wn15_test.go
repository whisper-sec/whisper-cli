// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"strings"
	"testing"

	"github.com/whisper-sec/whisper-cli/internal/client"
)

// The capability row once said the WhaleACL ssh block was "carried verbatim, not
// compiled into reachability yet", while it had already shipped compiled per node and enforced
// at login. This test pins the enforcement through the whole client chain in one place,
// so the row can never drift from the code again without a red test:
//
//	the rows the control plane sends -> install --write -> the ACL file -> check, as sshd runs it.
//
// Both agents carry a valid DNSSEC-proven key and both sit in a fleet the flags admit, so any
// refusal below is the ssh block's and nothing else's. The control at the end removes the file
// and shows the flags alone would have let the denied caller in.
func TestWN15TheSshBlockIsEnforcedAtLoginFromTheViewTheControlPlaneSends(t *testing.T) {
	run, _, _, acl := installWithACL(t)

	// The view exactly as `list {kind:'whale', view:'ssh'}` returns it: one ssh rule admits
	// db-01 as deploy, and nothing admits mac-01 at all.
	r := &client.Result{Columns: []string{"type", "item"}}
	for _, it := range []map[string]any{
		{"state": "ok", "governed": true, "node": aclTestNode, "acl_hash": aclTestHash, "artifact_hash": aclTestHash, "entries": 1},
		{"src": authzSource, "names": []any{authzName}, "users": []any{"deploy"}},
	} {
		r.Rows = append(r.Rows, []any{"whale-ssh", it})
	}
	view, err := sshAuthzViewFrom(&client.Envelope{Ok: true, Status: 200, Result: r})
	if err != nil {
		t.Fatalf("the view did not parse: %v", err)
	}
	stubACLView(t, aclTestNode, &viewStub{view: view})
	if _, stderr, err := run(); err != nil {
		t.Fatalf("install --write: %v (%s)", err, stderr)
	}

	z, typA, b64A := authzFixture(t)
	typB, b64B := addAgentB(t, z, authzTenantB)
	logged := stubAuthz(t, z)
	fleets := []string{"check", "--fleet", "tfleet", "--fleet", authzTenantB}
	login := func(withACL bool, user, typ, b64, src string) string {
		t.Helper()
		args := append([]string{}, fleets...)
		if withACL {
			args = append(args, "--acl-file", acl)
		}
		args = append(args, "--", user, typ, b64, src, "50022", authzSelf, "22")
		out, _, err := runAuthz(t, args...)
		if err != nil {
			t.Fatalf("check %v: %v", args, err)
		}
		return out
	}

	// Allowed: the rule's source, as the rule's account. sshd gets the key line.
	if out := login(true, "deploy", typA, b64A, authzSource); out != typA+" "+b64A+" whisper:"+authzNameBare+"\n" {
		t.Fatalf("the allowed login was not admitted: %q %+v", out, *logged)
	}
	if e := lastLog(t, logged); !e.admit || !strings.Contains(e.line, "an ACL ssh rule admits "+authzNameBare+" as deploy") {
		t.Fatalf("allowed log = %+v", e)
	}

	// Denied: the rule's source as an account no rule grants. No key line, so sshd refuses it.
	if out := login(true, "postgres", typA, b64A, authzSource); out != "" {
		t.Fatalf("an account no ssh rule grants got a key line: %q", out)
	}
	if e := lastLog(t, logged); e.admit || !strings.Contains(e.line, "acl: no ssh rule admits "+authzNameBare+" as postgres") {
		t.Fatalf("denied-account log = %+v", e)
	}

	// Denied: a proven agent of an admitted fleet that no ssh rule names.
	if out := login(true, "deploy", typB, b64B, authzSourceB); out != "" {
		t.Fatalf("a source no ssh rule names got a key line: %q", out)
	}
	if e := lastLog(t, logged); e.admit || !strings.Contains(e.line, "acl: no ssh rule admits "+authzSourceB+" as deploy") {
		t.Fatalf("denied-source log = %+v", e)
	}

	// Control: without the ACL file the flags alone admit both refusals above, so it was the
	// ssh block that refused them.
	if out := login(false, "postgres", typA, b64A, authzSource); out == "" {
		t.Fatalf("control: the flags alone refused db-01 as postgres, so the denial above proves nothing: %+v", *logged)
	}
	if out := login(false, "deploy", typB, b64B, authzSourceB); out == "" {
		t.Fatalf("control: the flags alone refused mac-01, so the denial above proves nothing: %+v", *logged)
	}
}
