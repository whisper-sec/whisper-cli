// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package rulepack

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/golden.json is a pack and the key that signed it, made outside this
// package. The control plane's reader is held to the same file, so the two cannot
// come to read a pack differently.
func TestGoldenPackVerifies(t *testing.T) {
	b, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Key      string `json:"key"`
		KeyID    string `json:"key_id"`
		Digest   string `json:"digest"`
		Document string `json:"document"`
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(g.Key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Verify([]byte(g.Document), NewTrustedKeys(ed25519.PublicKey(pub)))
	if err != nil {
		t.Fatal(err)
	}
	if p.KeyID != g.KeyID || p.ManifestSHA256 != g.Digest || p.Manifest.Audience != "acct-a" || p.Manifest.Version != 1_800_000_000 || len(p.Files) != 2 {
		t.Fatalf("read as %+v, key %s, digest %s", p.Manifest, p.KeyID, p.ManifestSHA256)
	}
	if !strings.Contains(g.Document, gzipMark) {
		t.Fatal("the golden pack carries no compressed file")
	}
}

func TestLongFilesTravelCompressedAndReadBack(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	long := []byte("title: long\n" + strings.Repeat("# the same line again\n", 2000))
	raw, err := Sign(Release{Account: "acct-a", Epoch: 1, Version: 1, Published: time.Unix(1_800_000_000, 0)}, map[string][]byte{"sigma/long.yml": long, "sigma/s.yml": []byte("a: b\n")}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > len(long)/4 {
		t.Fatalf("%d bytes for a file of %d that repeats itself", len(raw), len(long))
	}
	p, err := Verify(raw, NewTrustedKeys(pub))
	if err != nil || !bytes.Equal(p.Files["sigma/long.yml"], long) {
		t.Fatalf("not read back: %v", err)
	}

	// A file that unpacks to more than its manifest says is refused, and not unpacked whole.
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	var bomb bytes.Buffer
	z := gzip.NewWriter(&bomb)
	for range 64 {
		_, _ = z.Write(make([]byte, 1<<20))
	}
	_ = z.Close()
	for _, bad := range []string{gzipMark + base64.StdEncoding.EncodeToString(bomb.Bytes()), gzipMark + "AAAA", gzipMark} {
		env.Files["sigma/long.yml"] = bad
		b, _ := json.Marshal(env)
		if _, err := Verify(b, NewTrustedKeys(pub)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%.20q: %v", bad, err)
		}
	}
}
