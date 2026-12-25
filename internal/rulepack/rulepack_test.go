// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package rulepack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

func key(t *testing.T, seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(s)
	return priv.Public().(ed25519.PublicKey), priv
}

func sampleFiles() map[string][]byte {
	return map[string][]byte{
		"sigma/tmp_exec.yml":     []byte("title: tmp exec\n"),
		"watch/database.json":    []byte(`{"role":"database","paths":["/var/lib/postgresql"]}`),
		"watch/workstation.json": []byte(`{"role":"workstation","paths":["~/Documents"]}`),
	}
}

func signed(t *testing.T, v uint64, priv ed25519.PrivateKey, files map[string][]byte) []byte {
	t.Helper()
	return signedAt(t, 1, v, priv, files)
}

func signedAt(t *testing.T, epoch, v uint64, priv ed25519.PrivateKey, files map[string][]byte) []byte {
	t.Helper()
	raw, err := Sign(Release{Account: "acct-a", Epoch: epoch, Version: v, Published: t0}, files, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return raw
}

func TestVerifyRoundTrip(t *testing.T) {
	pub, priv := key(t, 1)
	p, err := Verify(signed(t, 7, priv, sampleFiles()), NewTrustedKeys(pub))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if p.Manifest.Version != 7 || len(p.Files) != 3 || p.KeyID != KeyID(pub) {
		t.Fatalf("unexpected pack: v%d files=%d key=%s", p.Manifest.Version, len(p.Files), p.KeyID)
	}
	if string(p.Files["sigma/tmp_exec.yml"]) != "title: tmp exec\n" {
		t.Fatalf("content lost")
	}
}

func TestVerifyRefusesUntrustedKey(t *testing.T) {
	_, priv := key(t, 1)
	other, _ := key(t, 2)
	_, err := Verify(signed(t, 1, priv, sampleFiles()), NewTrustedKeys(other))
	if !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("want ErrUnknownKey, got %v", err)
	}
}

func TestVerifyRefusesForgedKeyID(t *testing.T) {
	// A pack signed by an untrusted key that claims a trusted key's id must
	// fail on the signature, not slip through on the id.
	trusted, _ := key(t, 1)
	_, attacker := key(t, 2)
	raw := signed(t, 1, attacker, sampleFiles())
	var env Envelope
	_ = json.Unmarshal(raw, &env)
	env.KeyID = KeyID(trusted)
	raw, _ = json.Marshal(env)
	if _, err := Verify(raw, NewTrustedKeys(trusted)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func mutate(t *testing.T, raw []byte, f func(*Envelope)) []byte {
	t.Helper()
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	f(&env)
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyRefusesTamperedManifest(t *testing.T) {
	pub, priv := key(t, 1)
	raw := mutate(t, signed(t, 3, priv, sampleFiles()), func(e *Envelope) {
		mb, _ := base64.StdEncoding.DecodeString(e.Manifest)
		e.Manifest = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(mb), `"version":3`, `"version":9`, 1)))
	})
	if _, err := Verify(raw, NewTrustedKeys(pub)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestVerifyRefusesTamperedFile(t *testing.T) {
	pub, priv := key(t, 1)
	raw := mutate(t, signed(t, 3, priv, sampleFiles()), func(e *Envelope) {
		e.Files["sigma/tmp_exec.yml"] = base64.StdEncoding.EncodeToString([]byte("title: tmp eXec\n"))
	})
	if _, err := Verify(raw, NewTrustedKeys(pub)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("want ErrMalformed, got %v", err)
	}
}

func TestVerifyRefusesExtraAndMissingFiles(t *testing.T) {
	pub, priv := key(t, 1)
	base := signed(t, 3, priv, sampleFiles())
	extra := mutate(t, base, func(e *Envelope) {
		e.Files["sigma/smuggled.yml"] = base64.StdEncoding.EncodeToString([]byte("x"))
	})
	if _, err := Verify(extra, NewTrustedKeys(pub)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("extra file: want ErrMalformed, got %v", err)
	}
	missing := mutate(t, base, func(e *Envelope) { delete(e.Files, "watch/database.json") })
	if _, err := Verify(missing, NewTrustedKeys(pub)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("missing file: want ErrMalformed, got %v", err)
	}
	swapped := mutate(t, base, func(e *Envelope) {
		b := e.Files["watch/database.json"]
		delete(e.Files, "watch/database.json")
		e.Files["watch/other.json"] = b
	})
	if _, err := Verify(swapped, NewTrustedKeys(pub)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("renamed file: want ErrMalformed, got %v", err)
	}
}

func TestSignAndVerifyConfinePaths(t *testing.T) {
	_, priv := key(t, 1)
	for _, p := range []string{
		"../etc/passwd", "/etc/passwd", "sigma/../watch/x.json", "sigma/a/b.yml",
		"sigma/.hidden.yml", "sigma/x.sh", "watch/x.yml", "other/x.json", "", "sigma/", "sigma/c:x.yml",
		"sigma//x.yml", "./sigma/x.yml",
	} {
		if _, err := Sign(Release{Account: "acct-a", Epoch: 1, Version: 1, Published: t0}, map[string][]byte{p: []byte("x")}, priv); !errors.Is(err, ErrMalformed) {
			t.Errorf("path %q: want ErrMalformed, got %v", p, err)
		}
	}
	// Liberal: a backslash reads as a slash, and the suffix is case-blind.
	for _, p := range []string{`sigma\x.yml`, "sigma/X.YAML", "watch/Laptop.JSON"} {
		if _, err := Sign(Release{Account: "acct-a", Epoch: 1, Version: 1, Published: t0}, map[string][]byte{p: []byte("x")}, priv); err != nil {
			t.Errorf("path %q: want accepted, got %v", p, err)
		}
	}
}

// A signed manifest that lists a hostile path is still refused at verify:
// the signature proves who, not that the content is safe.
func TestVerifyRefusesSignedHostilePath(t *testing.T) {
	pub, priv := key(t, 1)
	body := []byte("x")
	sum := sha256.Sum256(body)
	m := Manifest{Schema: SchemaVersion, Audience: "acct-a", Epoch: 1, Version: 1, Published: t0, Files: []FileEntry{{Path: "../x.yml", Size: 1, SHA256: hex.EncodeToString(sum[:])}}}
	mb, _ := json.Marshal(m)
	raw, _ := json.Marshal(Envelope{
		Manifest: base64.StdEncoding.EncodeToString(mb), KeyID: KeyID(pub),
		Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signedMessage(mb))),
		Files: map[string]string{"../x.yml": base64.StdEncoding.EncodeToString(body)},
	})
	if _, err := Verify(raw, NewTrustedKeys(pub)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("want ErrMalformed, got %v", err)
	}
}

func TestVerifyRefusesUnknownSchemaAndMissingNumbers(t *testing.T) {
	pub, priv := key(t, 1)
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	files := `"rules":1,"overrides":[],"disables":[],"files":[{"path":"sigma/a.yml","size":0,"sha256":"` + empty + `"}]`
	for name, c := range map[string]struct {
		manifest string
		want     error
	}{
		"good":           {`{"schema":3,"audience":"acct-a","epoch":1,"version":1,"published":"2026-12-17T09:00:00Z",` + files + `}`, nil},
		"schema 1":       {`{"schema":1,"version":1,"published":"2026-12-17T09:00:00Z",` + files + `}`, ErrSchemaVersion},
		"schema 2":       {`{"schema":2,"audience":"acct-a","epoch":1,"version":1,` + files + `}`, ErrSchemaVersion},
		"schema 4":       {`{"schema":4,"epoch":1,"version":1,"new_field":true,` + files + `}`, ErrSchemaVersion},
		"no schema":      {`{"epoch":1,"version":1,` + files + `}`, ErrSchemaVersion},
		"version 0":      {`{"schema":3,"audience":"acct-a","epoch":1,"version":0,` + files + `}`, ErrMalformed},
		"no epoch":       {`{"schema":3,"audience":"acct-a","version":1,` + files + `}`, ErrMalformed},
		"negative":       {`{"schema":3,"audience":"acct-a","epoch":-1,"version":1,` + files + `}`, ErrMalformed},
		"no audience":    {`{"schema":3,"epoch":1,"version":1,` + files + `}`, ErrMalformed},
		"empty audience": {`{"schema":3,"audience":"","epoch":1,"version":1,` + files + `}`, ErrMalformed},
		"an unclean one": {`{"schema":3,"audience":"Acct-A","epoch":1,"version":1,` + files + `}`, ErrMalformed},
		"a path as one":  {`{"schema":3,"audience":"../a","epoch":1,"version":1,` + files + `}`, ErrMalformed},
		"unknown":        {`{"schema":3,"audience":"acct-a","epoch":1,"version":1,"extra":1,` + files + `}`, ErrMalformed},
	} {
		if _, err := Verify(signManifest(pub, priv, c.manifest, map[string]string{"sigma/a.yml": ""}), NewTrustedKeys(pub)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// signManifest signs a manifest exactly as written, so a test can sign what Sign
// would refuse to.
func signManifest(pub ed25519.PublicKey, priv ed25519.PrivateKey, manifest string, files map[string]string) []byte {
	raw, _ := json.Marshal(Envelope{
		Manifest: base64.StdEncoding.EncodeToString([]byte(manifest)), KeyID: KeyID(pub),
		Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signedMessage([]byte(manifest)))),
		Files: files,
	})
	return raw
}

// The envelope survives a JSON round-trip through a generic map (what any
// store or proxy in between may do): reordered keys, same signature.
func TestVerifySurvivesGenericJSONRoundTrip(t *testing.T) {
	pub, priv := key(t, 1)
	var generic map[string]any
	if err := json.Unmarshal(signed(t, 2, priv, sampleFiles()), &generic); err != nil {
		t.Fatal(err)
	}
	again, _ := json.MarshalIndent(generic, "", "  ")
	if _, err := Verify(again, NewTrustedKeys(pub)); err != nil {
		t.Fatalf("round-tripped pack refused: %v", err)
	}
}

func TestVerifyIsTotalOnJunk(t *testing.T) {
	pub, _ := key(t, 1)
	for _, raw := range [][]byte{nil, []byte("{"), []byte("null"), []byte(`{"manifest":1}`), []byte(`{"manifest":{},"key_id":"x"}`),
		[]byte(strings.Repeat("a", MaxPackBytes+1))} {
		if _, err := Verify(raw, NewTrustedKeys(pub)); err == nil {
			t.Errorf("junk %q accepted", string(raw[:min(len(raw), 40)]))
		}
	}
}

func TestInstallFreshThenCurrent(t *testing.T) {
	pub, priv := key(t, 1)
	root := t.TempDir()
	if _, err := Current(root); !errors.Is(err, ErrNoActivePack) {
		t.Fatalf("fresh host: want ErrNoActivePack, got %v", err)
	}
	p, _ := Verify(signed(t, 4, priv, sampleFiles()), NewTrustedKeys(pub))
	st, changed, err := Install(root, p, "acct-a", t0)
	if err != nil || !changed || st.Version != 4 {
		t.Fatalf("Install: st=%+v changed=%v err=%v", st, changed, err)
	}
	got, err := Current(root)
	if err != nil || got.Version != 4 || got.ManifestSHA256 != p.ManifestSHA256 || got.KeyID != KeyID(pub) {
		t.Fatalf("Current: %+v %v", got, err)
	}
	b, err := os.ReadFile(filepath.Join(got.SigmaDir(), "tmp_exec.yml"))
	if err != nil || string(b) != "title: tmp exec\n" {
		t.Fatalf("sigma file: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(got.WatchDir(), "database.json")); err != nil {
		t.Fatalf("watch file: %v", err)
	}
	assertNoStaging(t, root)
}

func TestInstallIdempotentSameVersion(t *testing.T) {
	pub, priv := key(t, 1)
	root := t.TempDir()
	p, _ := Verify(signed(t, 4, priv, sampleFiles()), NewTrustedKeys(pub))
	if _, _, err := Install(root, p, "acct-a", t0); err != nil {
		t.Fatal(err)
	}
	st, changed, err := Install(root, p, "acct-a", t0.Add(time.Hour))
	if err != nil || changed || st.Version != 4 || !st.Installed.Equal(t0) {
		t.Fatalf("re-install: st=%+v changed=%v err=%v", st, changed, err)
	}
}

func TestInstallRefusesDowngradeAndEquivocation(t *testing.T) {
	pub, priv := key(t, 1)
	trust := NewTrustedKeys(pub)
	root := t.TempDir()
	p5, _ := Verify(signed(t, 5, priv, sampleFiles()), trust)
	if _, _, err := Install(root, p5, "acct-a", t0); err != nil {
		t.Fatal(err)
	}
	p4, _ := Verify(signed(t, 4, priv, sampleFiles()), trust)
	if _, _, err := Install(root, p4, "acct-a", t0); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("want ErrDowngrade, got %v", err)
	}
	other := sampleFiles()
	other["sigma/new.yml"] = []byte("title: new\n")
	p5b, _ := Verify(signed(t, 5, priv, other), trust)
	if _, _, err := Install(root, p5b, "acct-a", t0); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("want ErrEquivocation, got %v", err)
	}
	if st, _ := Current(root); st.ManifestSHA256 != p5.ManifestSHA256 {
		t.Fatalf("a refused install changed the active pack")
	}
}

func TestInstallUpgradeKeepsPreviousAndGCsOlder(t *testing.T) {
	pub, priv := key(t, 1)
	trust := NewTrustedKeys(pub)
	root := t.TempDir()
	for _, v := range []uint64{1, 2, 3} {
		files := sampleFiles()
		files["sigma/v.yml"] = []byte("title: v" + string(rune('0'+v)) + "\n")
		p, _ := Verify(signed(t, v, priv, files), trust)
		if _, _, err := Install(root, p, "acct-a", t0); err != nil {
			t.Fatalf("v%d: %v", v, err)
		}
	}
	for v, want := range map[string]int{"e1-v1-*": 0, "e1-v2-*": 1, "e1-v3-*": 1} {
		if got, _ := filepath.Glob(filepath.Join(root, v)); len(got) != want {
			t.Errorf("%s: %v, want %d", v, got, want)
		}
	}
	st, _ := Current(root)
	b, _ := os.ReadFile(filepath.Join(st.SigmaDir(), "v.yml"))
	if string(b) != "title: v3\n" {
		t.Fatalf("active content %q", b)
	}
}

// A crash after the version dir landed but before ACTIVE flipped leaves the
// old pack active; a retry replaces the half-installed dir cleanly.
func TestInstallRecoversFromCrashBeforeFlip(t *testing.T) {
	pub, priv := key(t, 1)
	trust := NewTrustedKeys(pub)
	root := t.TempDir()
	p1, _ := Verify(signed(t, 1, priv, sampleFiles()), trust)
	if _, _, err := Install(root, p1, "acct-a", t0); err != nil {
		t.Fatal(err)
	}
	p2, _ := Verify(signed(t, 2, priv, sampleFiles()), trust)
	half := filepath.Join(root, packDir(1, 2, p2.ManifestSHA256), "sigma")
	if err := os.MkdirAll(half, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(half, "junk.yml"), []byte("half"), 0o644)
	// The floor is written before the flip, so a crash can leave it ahead.
	ahead := floor{Format: floorFormat, Account: "acct-a", Epoch: 1, Version: 2, ManifestSHA256: p2.ManifestSHA256}
	ahead.Sum = ahead.sum()
	if err := writeJSON(floorFile(root, "acct-a"), ahead); err != nil {
		t.Fatal(err)
	}
	if st, _ := Current(root); st.Version != 1 {
		t.Fatalf("crash left v%d active", st.Version)
	}
	st, changed, err := Install(root, p2, "acct-a", t0)
	if err != nil || !changed || st.Version != 2 {
		t.Fatalf("retry: %+v %v %v", st, changed, err)
	}
	if _, err := os.Stat(filepath.Join(st.SigmaDir(), "junk.yml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("half-installed junk survived: %v", err)
	}
}

func TestCurrentRefusesCorruptPointer(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "ACTIVE"), []byte("garbage"), 0o644)
	if _, err := Current(root); err == nil || errors.Is(err, ErrNoActivePack) {
		t.Fatalf("corrupt pointer must be an error distinct from no pack, got %v", err)
	}
}

func TestInstallNilPack(t *testing.T) {
	if _, _, err := Install(t.TempDir(), nil, "acct-a", t0); !errors.Is(err, ErrMalformed) {
		t.Fatalf("want ErrMalformed, got %v", err)
	}
}

func assertNoStaging(t *testing.T, root string) {
	t.Helper()
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("leftover %s", e.Name())
		}
	}
}

func FuzzVerify(f *testing.F) {
	s := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(s)
	pub := priv.Public().(ed25519.PublicKey)
	good, _ := Sign(Release{Account: "acct-a", Epoch: 1, Version: 1, Published: t0}, sampleFiles(), priv)
	f.Add(good)
	f.Add([]byte("{}"))
	trust := NewTrustedKeys(pub)
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := Verify(raw, trust)
		if err == nil && (p == nil || p.Manifest.Version == 0 || len(p.Files) == 0) {
			t.Fatalf("accepted an empty pack")
		}
	})
}
