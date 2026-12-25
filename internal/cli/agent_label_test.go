// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// `whisper agent` takes every name `whisper list` prints: the label too, not only the id and the
// address.

const (
	labelAddr      = "2a04:2a01:9::a1"
	labelOtherAddr = "2a04:2a01:9::b2"
	labelRow       = `["agents",{"agent":"agent-a1","label":"scout-relay","address":"` + labelAddr + `","state":"active"}]`
	labelOtherRow  = `["agents",{"agent":"agent-b2","label":"other","address":"` + labelOtherAddr + `","state":"active"}]`
)

// labelPlane answers op:agent for agent-a1 by id (either spelling) or address, with a 404 for
// anything else, and op:list with the given body. It records the op:agent bodies and counts lists.
type labelPlane struct {
	asked []string
	lists int
}

func serveLabelPlane(t *testing.T, list string, jsonOut bool) *labelPlane {
	t.Helper()
	p := &labelPlane{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(body, "op:'list'") {
			p.lists++
			_, _ = io.WriteString(w, list)
			return
		}
		p.asked = append(p.asked, body)
		if strings.Contains(body, "'agent-a1'") || strings.Contains(body, "'a1'") || strings.Contains(body, "'"+labelAddr+"'") {
			_, _ = io.WriteString(w, agentReply([]string{"agent", "address", "label", "state", "state_at"},
				[]string{`"agent-a1"`, `"` + labelAddr + `"`, `"scout-relay"`, `"active"`, `null`}))
			return
		}
		_, _ = io.WriteString(w, `{"ok":false,"status":404,"result":null,"error":{"code":"NOT_FOUND",`+
			`"message":"agent not found","retryable":false,"reason":"no_record"}}`)
	}))
	t.Cleanup(srv.Close)
	saved := g
	g = globalFlags{controlURL: srv.URL, key: "whisper_live_test", timeout: 5 * time.Second, quiet: true, jsonOut: jsonOut}
	t.Cleanup(func() { g = saved })
	return p
}

func TestAgentCmd_TakesEveryNameTheListPrints(t *testing.T) {
	for _, c := range []struct {
		name, sel string
		lists     int
	}{
		{"label", "scout-relay", 1},
		{"label in another case, with spaces around it", " Scout-Relay ", 1},
		{"prefixed id", "agent-a1", 0},
		{"bare id", "a1", 0},
		{"address", labelAddr, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := serveLabelPlane(t, listPage(labelRow, labelOtherRow), false)
			err, out, _ := runCmd(t, "agent", c.sel)
			if err != nil || !strings.Contains(out, "agent-a1") || !strings.Contains(out, labelAddr) {
				t.Fatalf("%q must show agent-a1: %v\n%s", c.sel, err, out)
			}
			if p.lists != c.lists {
				t.Errorf("%d listings read, want %d", p.lists, c.lists)
			}
			if last := p.asked[len(p.asked)-1]; !strings.Contains(last, "tombstones") {
				t.Errorf("the lifecycle was not asked for: %s", last)
			}
		})
	}
}

func TestAgentCmd_ALabelUnderJSONPrintsOneReply(t *testing.T) {
	serveLabelPlane(t, listPage(labelRow), true)
	err, out, _ := runCmd(t, "agent", "scout-relay")
	if err != nil || strings.Contains(out, "NOT_FOUND") || strings.Count(out, `"status"`) != 1 {
		t.Fatalf("--json must print the agent's reply and not the 404 before it: %v\n%s", err, out)
	}
}

func TestAgentCmd_AnUnknownNameKeepsTheAnswerThatNamesList(t *testing.T) {
	p := serveLabelPlane(t, listPage(labelRow, labelOtherRow), false)
	err, _, _ := runCmd(t, "agent", "nobody")
	if err == nil || !strings.Contains(friendly(err), "whisper list") {
		t.Fatalf("an unknown name must point at whisper list, got %v", err)
	}
	if len(p.asked) != 1 {
		t.Fatalf("nothing matched, so op:agent is asked once, got %v", p.asked)
	}
}

func TestAgentCmd_ASharedLabelIsRefusedNamingBoth(t *testing.T) {
	twin := strings.Replace(labelOtherRow, `"other"`, `"scout-relay"`, 1)
	p := serveLabelPlane(t, listPage(labelRow, twin), false)
	err, _, _ := runCmd(t, "agent", "scout-relay")
	if err == nil || !isUsageError(err) || !strings.Contains(err.Error(), labelAddr) || !strings.Contains(err.Error(), labelOtherAddr) {
		t.Fatalf("a shared label must be refused with both agents named, got %v", err)
	}
	if len(p.asked) != 1 {
		t.Fatalf("neither agent may be picked, got %v", p.asked)
	}
}

func TestAgentCmd_AListingThatDoesNotAnswerIsNotNotFound(t *testing.T) {
	serveLabelPlane(t, `{"ok":false,"status":503,"result":null,"error":{"code":"STORE_UNAVAILABLE","message":"try later"}}`, false)
	err, _, _ := runCmd(t, "agent", "scout-relay")
	if !isAccountReadError(err) {
		t.Fatalf("without the listing the label may exist, so the read is what failed; got %v", err)
	}
}
