// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package rulepack

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// installed_test.go: what is on disk is what was signed, and the manifest counts its
// own rules.

func installSample(t *testing.T) (root string, st Status, trust TrustedKeys, p *Pack) {
	t.Helper()
	pub, priv := key(t, 1)
	root, trust = t.TempDir(), NewTrustedKeys(pub)
	p, err := Verify(signed(t, 4, priv, sampleFiles()), trust)
	if err != nil {
		t.Fatal(err)
	}
	return root, mustInstall(t, root, "acct-a", p), trust, p
}

func TestVerifyInstalledFindsEveryChange(t *testing.T) {
	for name, c := range map[string]struct {
		change func(dir string) error
		want   error
	}{
		"untouched": {func(string) error { return nil }, nil},
		"a byte changed": {func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "sigma", "tmp_exec.yml"), []byte("title: tmp eXec\n"), 0o644)
		}, ErrDamaged},
		"cut short": {func(dir string) error {
			return os.Truncate(filepath.Join(dir, "watch", "database.json"), 3)
		}, ErrDamaged},
		"a rule removed": {func(dir string) error { return os.Remove(filepath.Join(dir, "sigma", "tmp_exec.yml")) }, ErrDamaged},
		"a rule added": {func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "sigma", "zz.yml"), []byte("title: zz\n"), 0o644)
		}, ErrDamaged},
		"a directory added": {func(dir string) error { return os.Mkdir(filepath.Join(dir, "watch", "sub"), 0o755) }, ErrDamaged},
		"no rule directory": {func(dir string) error { return os.RemoveAll(filepath.Join(dir, "sigma")) }, ErrDamaged},
		"no manifest":       {func(dir string) error { return os.Remove(filepath.Join(dir, signedFileName)) }, ErrDamaged},
		"another manifest": {func(dir string) error {
			return os.WriteFile(filepath.Join(dir, signedFileName), []byte(`{"manifest":"e30=","key_id":"x","sig":"x"}`), 0o644)
		}, ErrDamaged},
	} {
		t.Run(name, func(t *testing.T) {
			_, st, trust, p := installSample(t)
			if err := c.change(st.Dir); err != nil {
				t.Fatal(err)
			}
			for _, trusted := range []TrustedKeys{trust, nil} {
				m, err := VerifyInstalled(st, trusted)
				if !errors.Is(err, c.want) {
					t.Fatalf("trusted=%v: %v, want %v", trusted != nil, err, c.want)
				}
				if c.want == nil && (m.Version != 4 || m.Rules != 1 || len(m.Files) != len(p.Files)) {
					t.Fatalf("manifest: %+v", m)
				}
			}
		})
	}
}

// Whoever can write the pack directory can also rewrite ACTIVE, so the digest alone
// is not proof: the signature has to be by a key the host trusts today.
func TestVerifyInstalledChecksTheSignature(t *testing.T) {
	_, st, _, _ := installSample(t)
	other, _ := key(t, 2)
	if _, err := VerifyInstalled(st, NewTrustedKeys(other)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("a key this host does not trust: %v", err)
	}
	if _, err := VerifyInstalled(st, TrustedKeys{st.KeyID: other}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("another key under the same id: %v", err)
	}
	if _, err := VerifyInstalled(st, NewTrustedKeys()); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("no key at all: %v", err)
	}
}

// The same pack offered again repairs damaged files. An intact one is left alone.
func TestInstallRepairsADamagedPack(t *testing.T) {
	root, st, trust, p := installSample(t)
	if err := os.WriteFile(filepath.Join(st.SigmaDir(), "tmp_exec.yml"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	st, changed, err := Install(root, p, "acct-a", t0)
	if err != nil || !changed {
		t.Fatalf("repair: changed=%v err=%v", changed, err)
	}
	if _, err := VerifyInstalled(st, trust); err != nil {
		t.Fatalf("after the repair: %v", err)
	}
	if _, changed, err := Install(root, p, "acct-a", t0); err != nil || changed {
		t.Fatalf("an intact pack was installed again: changed=%v err=%v", changed, err)
	}
	files, err := InstalledFiles(st)
	if err != nil || len(files) != len(p.Files) || string(files["sigma/tmp_exec.yml"]) != "title: tmp exec\n" {
		t.Fatalf("InstalledFiles: %d files, %v", len(files), err)
	}
}

func TestVerifyRefusesAWrongRuleCountAndNamesOneFileTwice(t *testing.T) {
	pub, priv := key(t, 1)
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	entry := func(p string) string { return fmt.Sprintf(`{"path":%q,"size":0,"sha256":%q}`, p, empty) }
	offer := func(rules int, paths ...string) error {
		list, files := "", map[string]string{}
		for i, p := range paths {
			if i > 0 {
				list += ","
			}
			list += entry(p)
			files[p] = ""
		}
		_, err := Verify(signManifest(pub, priv, fmt.Sprintf(`{"schema":%d,"audience":"acct-a","epoch":1,"version":1,"rules":%d,`+
			`"overrides":[],"disables":[],"files":[%s]}`, SchemaVersion, rules, list), files), NewTrustedKeys(pub))
		return err
	}
	if err := offer(1, "sigma/a.yml", "watch/a.json"); err != nil {
		t.Fatalf("one rule and one profile: %v", err)
	}
	for _, n := range []int{-1, 0, 2} {
		if err := offer(n, "sigma/a.yml", "watch/a.json"); !errors.Is(err, ErrMalformed) {
			t.Errorf("rules=%d: %v, want ErrMalformed", n, err)
		}
	}
	// Windows and macOS would write one file for the two.
	if err := offer(2, "sigma/a.yml", "sigma/A.yml"); !errors.Is(err, ErrMalformed) {
		t.Errorf("two names for one file: %v, want ErrMalformed", err)
	}
}
