// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package secfile

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// trustee_keepalive_guard_test.go: every function that calls windows.ACLFromEntries
// calls runtime.KeepAlive after it.
//
// A windows.TRUSTEE holds its SID as a TrusteeValue, which is a uintptr, and the
// collector does not count a uintptr as a reference. The SIDs these callers pass are Go
// memory (CreateWellKnownSid, StringToSid and SID.Copy all allocate them), so once the
// EXPLICIT_ACCESS entries are built nothing keeps them alive, and a collection before
// ACLFromEntries copies them frees one. SetEntriesInAcl then reads freed memory and
// answers "The parameter is incorrect": secfile's Harden failed that way twice on
// 2026-12-10 under a race test that allocates hard. The fix is a
// runtime.KeepAlive of the SIDs after the call, in the function that makes it.
//
// The callers are found, not listed, in every Go file of the module whatever its build
// tags, since they are almost all Windows-only and this runs on linux too. The scan must
// find the production callers named in wantCallers, and it is proven against a planted
// caller without the KeepAlive below, so a scan of the wrong tree or a matcher that can no
// longer match fails loudly instead of passing on nothing. The floor is those names, not a
// count: a count taken in one tree fails in any tree that carries a subset of the module,
// while the names hold wherever these three packages are.
//
// Not reached: a KeepAlive that names a different variable than the trustees' SIDs. It
// is the call's presence after ACLFromEntries that is checked, and review covers what it
// keeps.

// wantCallers are the production functions that build a DACL with ACLFromEntries, as
// package.function. Each must be found, or the scan is not reading the module.
var wantCallers = []string{"secfile.apply", "enforce.editWindowACL", "testenv.GrantUsers"}

func TestEveryACLFromEntriesCallerKeepsItsSIDsAlive(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("expected the module root at %s: %v", root, err)
	}
	callers, offenders, found := 0, []string{}, map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		n, bad, names := scanACLFromEntriesCallers(t, rel, src)
		callers += n
		offenders = append(offenders, bad...)
		for _, name := range names {
			found[name] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	missing := []string{}
	for _, want := range wantCallers {
		if !found[want] {
			missing = append(missing, want)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("found %d ACLFromEntries callers but not %s: the scan is not seeing the sources",
			callers, strings.Join(missing, ", "))
	}
	if len(offenders) > 0 {
		t.Fatalf("a trustee holds its SID as a uintptr, so the SIDs must be kept alive past ACLFromEntries "+
			"with runtime.KeepAlive in the same function, or a collection between the two frees one:\n  %s", strings.Join(offenders, "\n  "))
	}
}

// TestACLFromEntriesGuardCatchesTheBug proves the matcher on the shape that failed: the
// SIDs used only inside the entries, and no KeepAlive after the call. Its control, the
// same function with the KeepAlive, passes; one with the KeepAlive BEFORE the call does not.
func TestACLFromEntriesGuardCatchesTheBug(t *testing.T) {
	const head = "package p\n\nimport (\n\t\"runtime\"\n\n\t\"golang.org/x/sys/windows\"\n)\n\n"
	for _, tc := range []struct {
		name, body string
		bad        int
	}{
		{"the shape that failed", `func apply() error {
	sys, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	_, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{grant(sys)}, nil)
	return err
}`, 1},
		{"the fix", `func apply() error {
	sys, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	_, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{grant(sys)}, nil)
	runtime.KeepAlive(sys)
	return err
}`, 0},
		{"a KeepAlive before the call keeps nothing", `func apply() error {
	sys, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	runtime.KeepAlive(sys)
	_, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{grant(sys)}, nil)
	return err
}`, 1},
		{"a closure is its own function", `func outer() {
	f := func() { _, _ = windows.ACLFromEntries(nil, nil) }
	f()
	runtime.KeepAlive(f)
}`, 1},
	} {
		n, bad, _ := scanACLFromEntriesCallers(t, "planted.go", []byte(head+tc.body+"\n"))
		if n != 1 || len(bad) != tc.bad {
			t.Errorf("%s: %d caller(s), %d offender(s) %v; want 1 caller and %d offender(s)", tc.name, n, len(bad), bad, tc.bad)
		}
	}
}

// scanACLFromEntriesCallers returns how many functions in src call ACLFromEntries, those
// (file:line) with no runtime.KeepAlive positioned after the call in the same body, and the
// declared callers as package.function. A function literal is judged on its own body, as
// the innermost function holding the call, and is counted but not named.
func scanACLFromEntriesCallers(t *testing.T, name string, src []byte) (int, []string, []string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parsing %s: %v", name, err)
	}
	callers, bad, names := 0, []string{}, []string{}
	var judge func(body *ast.BlockStmt) bool
	judge = func(body *ast.BlockStmt) bool {
		if body == nil {
			return false
		}
		var calls, keeps []token.Pos
		ast.Inspect(body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				judge(lit.Body)
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok {
					switch {
					case pkg.Name == "windows" && sel.Sel.Name == "ACLFromEntries":
						calls = append(calls, call.Pos())
					case pkg.Name == "runtime" && sel.Sel.Name == "KeepAlive":
						keeps = append(keeps, call.Pos())
					}
				}
			}
			return true
		})
		if len(calls) == 0 {
			return false
		}
		callers++
		for _, c := range calls {
			kept := false
			for _, k := range keeps {
				if k > c {
					kept = true
				}
			}
			if !kept {
				bad = append(bad, fset.Position(c).String())
			}
		}
		return true
	}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && judge(fn.Body) {
			names = append(names, f.Name.Name+"."+fn.Name.Name)
		}
	}
	return callers, bad, names
}
