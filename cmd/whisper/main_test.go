// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The PATH reset is the first thing main does, ahead of the re-exec entries and the
// command tree, so nothing in the binary runs while the user's PATH is still the process's.
func TestMainHardensThePathFirst(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" {
			continue
		}
		if len(fn.Body.List) == 0 {
			t.Fatal("main is empty")
		}
		es, ok := fn.Body.List[0].(*ast.ExprStmt)
		if ok {
			if call, ok := es.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "sysexec" && sel.Sel.Name == "HardenProcessPath" {
						return
					}
				}
			}
		}
		t.Fatal("the first statement of main must be sysexec.HardenProcessPath()")
	}
	t.Fatal("no func main in main.go")
}
