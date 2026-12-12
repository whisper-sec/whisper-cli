// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package privilege

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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
		WindowsElevated: {false, true, false, true},
		LocalSystem:     {false, true, false, true},
	}
	for r, w := range want {
		got := row{r.FollowsNoLinks(), r.TrustedPathsForFiles(), r.TrustedPathForTools(), r.BeyondUserReach()}
		if got != w {
			t.Errorf("%s: got %+v, want %+v", r, got, w)
		}
		if !Possible(r) {
			continue // the seam refuses a reach this platform cannot have; its row is checked above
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

// highest is the widest reach a process on this platform can hold, for tests that need one.
func highest(t *testing.T) Reach {
	for _, r := range []Reach{Root, LocalSystem} {
		if Possible(r) {
			return r
		}
	}
	t.Skip("no reach past None exists on this platform")
	return None
}

// SetForTest nests and unwinds: the inner test's reach is gone when it ends.
func TestSetForTestUnwinds(t *testing.T) {
	real := Current()
	high := highest(t)
	t.Run("outer", func(t *testing.T) {
		SetForTest(t, high)
		t.Run("inner", func(t *testing.T) {
			SetForTest(t, None)
			if Current() != None {
				t.Fatal("inner reach not set")
			}
		})
		if Current() != high {
			t.Fatalf("after inner: %s, want %s", Current(), high)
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

// The seam refuses a reach no process on this platform can hold, and accepts every one it can.
func TestSetForTestRefusesAReachThisPlatformCannotHave(t *testing.T) {
	want := map[Reach]bool{None: true}
	switch runtime.GOOS {
	case "windows":
		want[WindowsElevated], want[LocalSystem] = true, true
	case "linux":
		want[Root], want[AnyCaps], want[FileCaps] = true, true, true
	case "js", "wasip1", "plan9":
	default: // the other unixes: uid 0, no capabilities
		want[Root] = true
	}
	for r := None; r <= LocalSystem; r++ {
		if Possible(r) != want[r] {
			t.Errorf("Possible(%s) = %v on %s, want %v", r, Possible(r), runtime.GOOS, want[r])
		}
		var c cleanups
		func() {
			defer func() {
				if p := recover(); (p != nil) == want[r] {
					t.Errorf("SetForTest(%s) on %s: panic %v, want a refusal only when the reach is impossible", r, runtime.GOOS, p)
				}
			}()
			SetForTest(&c, r)
			if Current() != r {
				t.Errorf("SetForTest(%s) accepted but Current is %s", r, Current())
			}
		}()
		c.run()
	}
}

// cleanups is a Cleanuper that runs what it was handed when told to, so a refusal can be caught here.
type cleanups []func()

func (c *cleanups) Cleanup(f func()) { *c = append(*c, f) }

func (c *cleanups) run() {
	for i := len(*c) - 1; i >= 0; i-- {
		(*c)[i]()
	}
}

// rawRead is a read of this process's privilege that does not go through this package: an
// effective uid compared to anything (uid 0, or a variable holding it), a Windows token's
// elevation, or the LocalSystem SID.
var rawRead = regexp.MustCompile(`Geteuid\(\)\s*[!=]=|\b0\s*[!=]=\s*[\w.]*Geteuid\(\)|IsElevated\(\)|WinLocalSystemSid`)

// privilegeOK marks a raw read as deliberate. It must give a reason, on the line or the one above.
var privilegeOK = regexp.MustCompile(`//\s*privilege:ok\s+\S+\s+\S+`)

// unmarkedRawReads lists the lines of src that read privilege raw with no privilege:ok reason.
func unmarkedRawReads(src string) []string {
	var out []string
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if !rawRead.MatchString(l) || strings.HasPrefix(strings.TrimSpace(l), "//") {
			continue // a comment that names a read is not one
		}
		if privilegeOK.MatchString(l) || (i > 0 && privilegeOK.MatchString(lines[i-1])) {
			continue
		}
		out = append(out, fmt.Sprintf("%d: %s", i+1, strings.TrimSpace(l)))
	}
	return out
}

// The guard bites: an unmarked read is reported, a marked one is not, and a mark with no reason
// is no mark.
func TestUnmarkedRawReadsControl(t *testing.T) {
	for _, c := range []struct {
		src  string
		hits int
	}{
		{"if os.Geteuid() == 0 {", 1},
		{"if os.Geteuid() != 0 {", 1},
		{"if 0 == os.Geteuid() {", 1},
		{"h := Host{Elevated: linuxGeteuid() == 0}", 1},
		{"var p = func() bool { return os.Geteuid() == lockOwner }", 1},
		{"return windows.GetCurrentProcessToken().IsElevated()", 1},
		{"sid.IsWellKnown(windows.WinLocalSystemSid)", 1},
		{"if os.Geteuid() == 0 { // privilege:ok root's own state dir", 0},
		{"// privilege:ok whose scope this is, not reach\nif os.Geteuid() == 0 {", 0},
		{"if os.Geteuid() == 0 { // privilege:ok", 1},
		{"// privilege:ok because\nif os.Geteuid() == 0 {", 1},
		{"// privilege:ok far above\n\nif os.Geteuid() == 0 {", 1},
		{"if st.Uid != uint32(os.Geteuid()) {", 0},
		{"owner := uint32(os.Geteuid())", 0},
		{"// the second statement was os.Geteuid() != 0, so an", 0},
	} {
		if got := unmarkedRawReads(c.src); len(got) != c.hits {
			t.Errorf("%q: %d unmarked reads %v, want %d", c.src, len(got), got, c.hits)
		}
	}
}

// Every read of this process's privilege outside this package either asks this package or
// says why it does not. A uid-0 test for root's own state directory asks whose scope this is, and
// a token read for the filtering platform asks about one API; both are fine, and both are marked.
// Test files are out of scope: they read the real uid to decide what a test can prove here.
func TestNoUnmarkedRawPrivilegeRead(t *testing.T) {
	root := filepath.Join("..", "..")
	scanned, marked := 0, 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "testdata", "node_modules", ".git":
				return filepath.SkipDir
			}
			if filepath.ToSlash(p) == "../../internal/privilege" {
				return filepath.SkipDir // the one place a raw read belongs
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		scanned++
		src := string(b)
		marked += len(privilegeOK.FindAllString(src, -1))
		for _, l := range unmarkedRawReads(src) {
			t.Errorf("%s:%s: a raw privilege read; ask package privilege, or mark it // privilege:ok <reason>", p, l)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 100 || marked == 0 {
		t.Fatalf("scanned %d Go files, %d marked reads: the walk is not over the module, so it proves nothing", scanned, marked)
	}
}
