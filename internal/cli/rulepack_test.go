// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/whisper-sec/whisper-cli/internal/rulepack"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// keygen -> sign -> the sensor's own verify, with the key read back from the
// printed record exactly as an operator would copy it.
func TestRulePackKeygenSignVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "rp.key")
	var out bytes.Buffer
	if err := runRulePackKeygen(&out, keyPath, "corp.example."); err != nil {
		t.Fatal(err)
	}
	// Verify reads the mode bits, or on Windows, which keeps none, the DACL.
	if err := secfile.Verify(keyPath); err != nil {
		t.Fatalf("key file: %v", err)
	}
	m := regexp.MustCompile(`_whisper-rulepack\.corp\.example\. IN TXT "v=whisper1; k=ed25519; p=([A-Za-z0-9+/=]+)"`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no record line:\n%s", out.String())
	}
	if err := runRulePackKeygen(&out, keyPath, ""); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("overwrite not refused: %v", err)
	}

	pack := filepath.Join(dir, "pack")
	for p, b := range map[string]string{
		"sigma/a.yml":      "title: a\n",
		"sigma/README.md":  "skipped",
		"watch/db.json":    `{"role":"database"}`,
		"watch/.hidden.js": "skipped",
	} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(pack, p)), 0o755)
		if err := os.WriteFile(filepath.Join(pack, p), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	packOut := filepath.Join(dir, "pack.json")
	out.Reset()
	now := time.Unix(1_800_000_000, 0)
	if err := runRulePackSign(&out, pack, keyPath, packOut, rulepack.Release{Account: "acct-a", Epoch: 1, Published: now}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(packOut)
	pinned, _ := rulepack.ParseKeys([]string{m[1]})
	p, err := rulepack.Verify(raw, rulepack.NewTrustedKeys(pinned...))
	if err != nil {
		t.Fatalf("the signed pack does not verify against the printed key: %v", err)
	}
	if p.Manifest.Version != 1_800_000_000 || p.Manifest.Epoch != 1 || p.Manifest.Audience != "acct-a" || len(p.Files) != 2 {
		t.Fatalf("pack: %+v", p.Manifest)
	}
	if !strings.Contains(out.String(), "signed v1800000000 (epoch 1) for acct-a") {
		t.Fatalf("sign output: %s", out.String())
	}

	// A version a sensor would refuse is refused here, and nothing is written.
	if err := os.Remove(packOut); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint64{1_800_000_000 + 24*60*60 + 1, 1_800_000_000_000, math.MaxUint64} {
		if err := runRulePackSign(&out, pack, keyPath, packOut, rulepack.Release{Account: "acct-a", Epoch: 1, Version: v, Published: now}); !errors.Is(err, rulepack.ErrFuture) {
			t.Errorf("--version %d: %v, want ErrFuture", v, err)
		}
	}
	if err := runRulePackSign(&out, pack, keyPath, packOut, rulepack.Release{Account: "acct-a", Published: now}); !errors.Is(err, rulepack.ErrMalformed) {
		t.Errorf("--epoch 0: %v, want ErrMalformed", err)
	}
	// No account, no pack: the error says where to find it.
	if err := runRulePackSign(&out, pack, keyPath, packOut, rulepack.Release{Epoch: 1, Published: now}); err == nil || !strings.Contains(err.Error(), "whisper whoami") {
		t.Errorf("no --account: %v", err)
	}
	if err := runRulePackSign(&out, pack, keyPath, packOut, rulepack.Release{Account: "a/b", Epoch: 1, Published: now}); !errors.Is(err, rulepack.ErrAccount) {
		t.Errorf("--account a/b: %v, want ErrAccount", err)
	}
	if _, err := os.Stat(packOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused pack was written: %v", err)
	}
}

func TestRulePackSignRefusesEmptyAndBadKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "rp.key")
	var out bytes.Buffer
	if err := runRulePackKeygen(&out, keyPath, ""); err != nil {
		t.Fatal(err)
	}
	someone := rulepack.Release{Account: "acct-a", Epoch: 1, Published: time.Now()}
	if err := runRulePackSign(&out, dir, keyPath, filepath.Join(dir, "p.json"), someone); err == nil || !strings.Contains(err.Error(), "no sigma") {
		t.Fatalf("empty dir: %v", err)
	}
	bad := filepath.Join(dir, "bad.key")
	_ = os.WriteFile(bad, []byte("not pem"), 0o600)
	if err := runRulePackSign(&out, dir, bad, filepath.Join(dir, "p.json"), someone); err == nil {
		t.Fatalf("bad key accepted")
	}
	if err := runRulePackSign(&out, dir, filepath.Join(dir, "missing.key"), filepath.Join(dir, "p.json"), someone); err == nil || !strings.Contains(err.Error(), "whisper rulepack keygen") {
		t.Fatalf("missing key: %v", err)
	}
}
