// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package privilege

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The matrix in the package doc, as a table: every Reach against every question. A change to
// any answer has to change this table and the doc with it.
func TestTheMatrix(t *testing.T) {
	type row struct{ noLinks, files, tools, beyond bool }
	want := map[Reach]row{
		None:            {false, false, false, false},
		AnyCaps:         {false, false, true, true},
		FileCaps:        {true, true, true, true},
		Root:            {true, true, true, true},
		WindowsElevated: {false, true, false, false},
		LocalSystem:     {false, true, false, false},
	}
	for r, w := range want {
		got := row{r.FollowsNoLinks(), r.TrustedPathsForFiles(), r.TrustedPathForTools(), r.BeyondUserReach()}
		if got != w {
			t.Errorf("%s: got %+v, want %+v", r, got, w)
		}
		SetForTest(t, r)
		pkg := row{FollowsNoLinks(), TrustedPathsForFiles(), TrustedPathForTools(), BeyondUserReach()}
		if pkg != w || Current() != r {
			t.Errorf("%s through Current: got %+v (%s), want %+v", r, pkg, Current(), w)
		}
	}
	if len(want) != int(LocalSystem)+1 {
		t.Fatalf("the matrix covers %d reaches, the type has %d", len(want), int(LocalSystem)+1)
	}
}

func TestClassifyUnix(t *testing.T) {
	const dacReadSearch = uint64(1) << 2
	const netBind = uint64(1) << 10
	for _, c := range []struct {
		euid int
		caps uint64
		want Reach
	}{
		{0, 0, Root},
		{0, netBind, Root},
		{1000, 0, None},
		{1000, netBind, AnyCaps},
		{1000, dacReadSearch, FileCaps},
		{1000, dacReadSearch | netBind, FileCaps},
		{1000, uint64(1) << 1, FileCaps}, // CAP_DAC_OVERRIDE
		{1000, uint64(1) << 3, FileCaps}, // CAP_FOWNER
	} {
		if got := classifyUnix(c.euid, c.caps); got != c.want {
			t.Errorf("classifyUnix(%d, %#x) = %s, want %s", c.euid, c.caps, got, c.want)
		}
	}
}

func TestClassifyWindows(t *testing.T) {
	for _, c := range []struct {
		localSystem, elevated bool
		want                  Reach
	}{
		{false, false, None},
		{false, true, WindowsElevated},
		{true, false, LocalSystem},
		{true, true, LocalSystem},
	} {
		if got := classifyWindows(c.localSystem, c.elevated); got != c.want {
			t.Errorf("classifyWindows(%v, %v) = %s, want %s", c.localSystem, c.elevated, got, c.want)
		}
	}
}

// SetForTest nests and unwinds: the inner test's reach is gone when it ends.
func TestSetForTestUnwinds(t *testing.T) {
	real := Current()
	t.Run("outer", func(t *testing.T) {
		SetForTest(t, Root)
		t.Run("inner", func(t *testing.T) {
			SetForTest(t, None)
			if Current() != None {
				t.Fatal("inner reach not set")
			}
		})
		if Current() != Root {
			t.Fatalf("after inner: %s, want root", Current())
		}
	})
	if Current() != real {
		t.Fatalf("after outer: %s, want the real %s", Current(), real)
	}
}

// One model: the predicates this package replaced stay gone, by their qualified names anywhere and
// by their declarations in the packages that held them. Out of scope, and why: a uid-0 test that
// picks root's own state directory asks whose scope this is, not how far the process reaches; and
// enforce's Windows elevation check asks whether the filtering platform will take a rule, a
// question about one API, not about files or tools.
func TestNoSecondPrivilegeModel(t *testing.T) {
	gone := regexp.MustCompile(`\b(secfile\.ActingAsRoot|secfile\.Elevated|sysexec\.Privileged|BypassesFileDAC|bypassesFileDAC)\b`)
	declared := map[string]*regexp.Regexp{
		"secfile": regexp.MustCompile(`(?m)^(func|var) (\([^)]*\) )?(ActingAsRoot|Elevated)\b`),
		"sysexec": regexp.MustCompile(`(?m)^(func|var) (\([^)]*\) )?(Privileged|BypassesFileDAC)\b`),
	}
	root := filepath.Join("..", "..")
	scanned, sawSecfile := 0, false
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "testdata", "node_modules", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || filepath.Base(p) == "privilege_test.go" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		scanned++
		src := string(b)
		if filepath.ToSlash(p) == "../../internal/secfile/secfile.go" {
			sawSecfile = true
		}
		if m := gone.FindString(src); m != "" {
			t.Errorf("%s: %q is a second privilege model; ask package privilege", p, m)
		}
		if re := declared[filepath.Base(filepath.Dir(p))]; re != nil {
			if m := re.FindString(src); m != "" {
				t.Errorf("%s: %q declares a second privilege model; ask package privilege", p, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 100 || !sawSecfile {
		t.Fatalf("scanned %d Go files (secfile.go seen: %v): the walk is not over the module, so it proves nothing", scanned, sawSecfile)
	}
}
