// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package rulepack

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// floor_test.go: the order packs are taken in, and what a host still knows when a
// file is lost.

// verified is a pack signed at t0 with whatever numbers a test asks for, the
// ones Sign refuses included.
func verified(t *testing.T, epoch, v uint64) *Pack {
	t.Helper()
	return verifiedFor(t, "acct-a", epoch, v)
}

func verifiedFor(t *testing.T, account string, epoch, v uint64) *Pack {
	t.Helper()
	pub, priv := key(t, 1)
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	raw := signManifest(pub, priv, fmt.Sprintf(`{"schema":3,"audience":"%s","epoch":%d,"version":%d,"published":"2026-12-17T09:00:00Z",`+
		`"rules":1,"overrides":[],"disables":[],"files":[{"path":"sigma/a.yml","size":0,"sha256":"%s"}]}`, account, epoch, v, empty), map[string]string{"sigma/a.yml": ""})
	p, err := Verify(raw, NewTrustedKeys(pub))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustInstall(t *testing.T, root, account string, p *Pack) Status {
	t.Helper()
	st, _, err := Install(root, p, account, t0)
	if err != nil {
		t.Fatalf("e%d v%d for %s: %v", p.Manifest.Epoch, p.Manifest.Version, account, err)
	}
	return st
}

func TestVersionAndEpochAreBoundedByTheClock(t *testing.T) {
	_, priv := key(t, 1)
	now := uint64(t0.Unix())
	const day = 24 * 60 * 60
	for _, c := range []struct {
		name           string
		epoch, version uint64
		want           error
	}{
		{"now", 1, now, nil},
		{"a day ahead", 1, now + day, nil},
		{"a day and a second ahead", 1, now + day + 1, ErrFuture},
		{"the largest version", 1, math.MaxUint64, ErrFuture},
		{"past the largest signed number", 1, math.MaxInt64 + 1, ErrFuture},
		{"an epoch a day ahead", now + day, now, nil},
		{"an epoch past a day ahead", now + day + 1, now, ErrFuture},
		{"the largest epoch", math.MaxUint64, now, ErrFuture},
	} {
		if _, err := Sign(Release{Account: "acct-a", Epoch: c.epoch, Version: c.version, Published: t0}, sampleFiles(), priv); !errors.Is(err, c.want) {
			t.Errorf("sign, %s: %v, want %v", c.name, err, c.want)
		}
		root := t.TempDir()
		_, changed, err := Install(root, verified(t, c.epoch, c.version), "acct-a", t0)
		if !errors.Is(err, c.want) || changed != (c.want == nil) {
			t.Errorf("install, %s: changed=%v %v, want %v", c.name, changed, err, c.want)
		}
		if ents, _ := os.ReadDir(root); c.want != nil && len(ents) != 0 {
			t.Errorf("install, %s: a refused pack left %v", c.name, ents)
		}
	}
	for _, r := range []Release{{Account: "acct-a", Version: now, Published: t0}, {Account: "acct-a", Epoch: 1, Version: 0, Published: t0}} {
		if _, err := Sign(r, sampleFiles(), priv); !errors.Is(err, ErrMalformed) {
			t.Errorf("sign %+v: %v, want ErrMalformed", r, err)
		}
	}
	// A clock from before 1970 refuses everything and wraps nothing.
	if _, _, err := Install(t.TempDir(), verified(t, 1, now), "acct-a", time.Unix(-10*day, 0)); !errors.Is(err, ErrFuture) {
		t.Errorf("a clock before 1970: %v, want ErrFuture", err)
	}
}

func TestPacksAreOrderedByEpochThenVersion(t *testing.T) {
	root := t.TempDir()
	mustInstall(t, root, "acct-a", verified(t, 2, 100))
	for _, c := range []struct {
		epoch, v uint64
		want     error
	}{
		{1, 100, ErrDowngrade}, {1, 9_999, ErrDowngrade}, {2, 99, ErrDowngrade},
		{2, 100, nil}, {2, 101, nil}, {3, 1, nil}, {2, 9_999, ErrDowngrade},
	} {
		if _, _, err := Install(root, verified(t, c.epoch, c.v), "acct-a", t0); !errors.Is(err, c.want) {
			t.Errorf("e%d v%d: %v, want %v", c.epoch, c.v, err, c.want)
		}
	}
	if st, _ := Current(root); st.Epoch != 3 || st.Version != 1 {
		t.Fatalf("e%d v%d active, want e3 v1", st.Epoch, st.Version)
	}
}

// A host frozen by a pack at the largest version, taken before versions had a
// bound, runs again after an epoch bump. So does one frozen inside the bound.
func TestEpochBumpRecoversAFrozenHost(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "v18446744073709551615", "sigma"), 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := `{"version":18446744073709551615,"manifest_sha256":"ab","key_id":"k","published":"2026-12-01T00:00:00Z","installed":"2026-12-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(root, "ACTIVE"), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := Current(root)
	if err != nil || st.Epoch != 0 || st.Version != math.MaxUint64 || filepath.Base(st.Dir) != "v18446744073709551615" {
		t.Fatalf("the pack from before epochs reads as %+v, %v", st, err)
	}
	now := uint64(t0.Unix())
	if st := mustInstall(t, root, "acct-a", verified(t, 1, now)); st.Version != now {
		t.Fatalf("still frozen: %+v", st)
	}

	mustInstall(t, root, "acct-a", verified(t, 1, now+3600)) // published by mistake
	if _, _, err := Install(root, verified(t, 1, now+60), "acct-a", t0); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("same epoch, lower version: %v", err)
	}
	if st := mustInstall(t, root, "acct-a", verified(t, 2, now+60)); st.Epoch != 2 || st.Version != now+60 {
		t.Fatalf("the epoch bump did not get through: %+v", st)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "v1*")); len(left) != 0 {
		t.Errorf("the old pack's directory was never collected: %v", left)
	}
}

func TestFloorOutlivesTheActivePointer(t *testing.T) {
	for name, lose := range map[string]func(string) error{
		"deleted": os.Remove,
		"corrupt": func(f string) error { return os.WriteFile(f, []byte("{garbage"), 0o644) },
		"empty":   func(f string) error { return os.WriteFile(f, nil, 0o644) },
		"points nowhere": func(f string) error {
			return os.WriteFile(f, []byte(`{"epoch":1,"version":5,"account":"acct-a","manifest_sha256":"../../x"}`), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			mustInstall(t, root, "acct-a", verified(t, 1, 5))
			if err := lose(filepath.Join(root, "ACTIVE")); err != nil {
				t.Fatal(err)
			}
			if _, err := Current(root); err == nil {
				t.Fatal("the pointer still reads")
			}
			if _, _, err := Install(root, verified(t, 1, 4), "acct-a", t0); !errors.Is(err, ErrDowngrade) {
				t.Fatalf("an older pack: %v, want ErrDowngrade", err)
			}
			// The same pack puts the pointer back, and a newer one installs.
			if st, changed, err := Install(root, verified(t, 1, 5), "acct-a", t0); err != nil || !changed || st.Version != 5 {
				t.Fatalf("the same pack: %+v %v %v", st, changed, err)
			}
			mustInstall(t, root, "acct-a", verified(t, 1, 6))
			assertNoStaging(t, root)
		})
	}
}

func TestActivePointerStandsInForALostFloor(t *testing.T) {
	for name, lose := range map[string]func(string) error{
		"deleted": os.Remove,
		"corrupt": func(f string) error { return os.WriteFile(f, []byte("{garbage"), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			p5 := verified(t, 1, 5)
			mustInstall(t, root, "acct-a", p5)
			file := floorFile(root, "acct-a")
			whole, _ := os.ReadFile(file)
			if err := lose(file); err != nil {
				t.Fatal(err)
			}
			if _, _, err := Install(root, verified(t, 1, 4), "acct-a", t0); !errors.Is(err, ErrDowngrade) {
				t.Fatalf("an older pack: %v, want ErrDowngrade", err)
			}
			if _, changed, err := Install(root, p5, "acct-a", t0); err != nil || changed {
				t.Fatalf("the running pack again: changed=%v %v", changed, err)
			}
			if again, _ := os.ReadFile(file); !bytes.Equal(again, whole) {
				t.Fatalf("the floor was not put back:\n%s\n%s", again, whole)
			}
		})
	}
}

// Both records gone wrong: nobody can say what is older, so nothing is
// installed, and the refusal names the file. Removing it is the way out.
func TestDamagedFloorAndPointerInstallNothing(t *testing.T) {
	root := t.TempDir()
	mustInstall(t, root, "acct-a", verified(t, 1, 5))
	file := floorFile(root, "acct-a")
	b, _ := os.ReadFile(file)
	for name, bad := range map[string][]byte{
		"a lower version":  bytes.Replace(b, []byte(`"version":5`), []byte(`"version":1`), 1),
		"a higher version": bytes.Replace(b, []byte(`"version":5`), []byte(`"version":9`), 1),
		"another account":  bytes.Replace(b, []byte("acct-a"), []byte("acct-b"), 1),
		"cut short":        b[:len(b)/2],
		"empty":            {},
	} {
		if bytes.Equal(bad, b) {
			t.Fatalf("%s: nothing was damaged", name)
		}
		if err := os.WriteFile(file, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "ACTIVE"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, changed, err := Install(root, verified(t, 1, 6), "acct-a", t0)
		if !errors.Is(err, ErrFloor) || changed || !strings.Contains(err.Error(), file) {
			t.Errorf("%s: changed=%v %v, want ErrFloor naming %s", name, changed, err, file)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	mustInstall(t, root, "acct-a", verified(t, 1, 6))
}

// A host moved from account A at v9 takes account B's v1, and A's floor still
// stands if it moves back.
func TestAHostMovedToAnotherAccountStartsFromThatAccountsFloor(t *testing.T) {
	root := t.TempDir()
	mustInstall(t, root, "acct-a", verified(t, 1, 9))
	st := mustInstall(t, root, "acct-b", verifiedFor(t, "acct-b", 1, 1))
	if st.Account != "acct-b" || st.Version != 1 {
		t.Fatalf("account B's v1: %+v", st)
	}
	if got, err := Current(root); err != nil || got != st {
		t.Fatalf("Current: %+v %v, want %+v", got, err, st)
	}
	if _, _, err := Install(root, verified(t, 1, 8), "acct-a", t0); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("back at A with an older pack: %v, want ErrDowngrade", err)
	}
	mustInstall(t, root, "acct-a", verified(t, 1, 9))
}

// A pack installs on its own account's hosts only, whoever trusts the key that
// signed it. A refused one changes nothing: the pack a host has keeps running.
func TestAPackInstallsOnlyOnItsOwnAccountsHosts(t *testing.T) {
	root := t.TempDir()
	mine := mustInstall(t, root, "acct-a", verifiedFor(t, "acct-a", 1, 5))
	before, _ := os.ReadDir(root)
	st, changed, err := Install(root, verifiedFor(t, "acct-b", 2, 9), "acct-a", t0)
	if !errors.Is(err, ErrAudience) || changed || st != mine {
		t.Fatalf("another account's pack: %+v changed=%v %v, want ErrAudience and the installed pack", st, changed, err)
	}
	if !strings.Contains(err.Error(), "signed for acct-b, this host belongs to acct-a") {
		t.Errorf("the refusal does not say whose pack it is: %v", err)
	}
	if after, _ := os.ReadDir(root); len(after) != len(before) {
		t.Errorf("a refused pack left something behind: %v, was %v", after, before)
	}
	if st, err := Current(root); err != nil || st != mine {
		t.Errorf("running %+v %v, want %+v", st, err, mine)
	}
	// Nor does it land on a fresh host.
	if _, _, err := Install(t.TempDir(), verifiedFor(t, "acct-b", 1, 1), "acct-a", t0); !errors.Is(err, ErrAudience) {
		t.Errorf("a fresh host: %v, want ErrAudience", err)
	}
	mustInstall(t, root, "acct-a", verifiedFor(t, "acct-a", 1, 6))
}

func TestSignNamesTheAudience(t *testing.T) {
	pub, priv := key(t, 1)
	raw, err := Sign(Release{Account: " Acct-A ", Epoch: 1, Version: 1, Published: t0}, sampleFiles(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := Verify(raw, NewTrustedKeys(pub)); err != nil || p.Manifest.Audience != "acct-a" {
		t.Fatalf("%+v %v", p, err)
	}
	for _, account := range []string{"", "a/b", "a b"} {
		if _, err := Sign(Release{Account: account, Epoch: 1, Version: 1, Published: t0}, sampleFiles(), priv); !errors.Is(err, ErrAccount) {
			t.Errorf("account %q: %v, want ErrAccount", account, err)
		}
	}
}

func TestAccountHandles(t *testing.T) {
	for in, want := range map[string]string{"acct-a": "acct-a", " T0abc_9 ": "t0abc_9"} {
		if got, err := Account(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", " ", ".", "..", "a/b", `a\b`, "a.b", "-a", "a b", "é", strings.Repeat("a", maxAccountLen+1)} {
		if got, err := Account(in); !errors.Is(err, ErrAccount) {
			t.Errorf("%q: %q %v, want ErrAccount", in, got, err)
		}
		if _, _, err := Install(t.TempDir(), verified(t, 1, 1), in, t0); !errors.Is(err, ErrAccount) {
			t.Errorf("install for %q: %v, want ErrAccount", in, err)
		}
	}
}
