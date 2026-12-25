// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package relay

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// guard_test.go proves, by construction, that the relay cannot decrypt because it links
// nothing that decrypts. Two checks, because the standard library itself reaches crypto/cipher from
// crypto/sha256 (its FIPS module) and a transitive ban on that package could never pass:
//
//  1. no file of the relay package imports, or names, any AEAD or cipher package directly;
//  2. nothing the relay package links, at any depth, is WireGuard code, a ChaCha20-Poly1305 implementation
//     or TLS (whose session machinery is the other AEAD path a program could pick up).

// forbiddenDirect may not appear in an import of any non-test file of the package.
var forbiddenDirect = []string{
	"crypto/cipher",
	"crypto/aes",
	"crypto/tls",
	"crypto/chacha20poly1305",
	"golang.org/x/crypto/chacha20poly1305",
	"golang.org/x/crypto/chacha20",
	"golang.org/x/crypto/nacl",
	"golang.zx2c4.com/wireguard",
}

// forbiddenDeep may not appear anywhere in the package's transitive imports.
var forbiddenDeep = []string{
	"golang.zx2c4.com/wireguard",
	"golang.org/x/crypto/chacha20poly1305",
	"golang.org/x/crypto/chacha20",
	"vendor/golang.org/x/crypto/chacha20poly1305",
	"crypto/tls",
	"crypto/internal/hpke",
}

// forbiddenNames are identifiers that would mean an AEAD is constructed or used.
var forbiddenNames = []string{"NewGCM", "cipher.AEAD", "chacha20poly1305", ".Open(nil", "Seal("}

func relaySources(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		t.Fatal("found no relay sources to check")
	}
	return out
}

func TestGuard_NoDirectAEADOrWireGuardImport(t *testing.T) {
	fset := token.NewFileSet()
	for _, f := range relaySources(t) {
		af, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			for _, bad := range forbiddenDirect {
				if p == bad || strings.HasPrefix(p, bad+"/") {
					t.Errorf("%s imports %s: the relay must hold nothing that decrypts", f, p)
				}
			}
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range forbiddenNames {
			if strings.Contains(stripComments(string(src)), name) {
				t.Errorf("%s names %q", f, name)
			}
		}
	}
}

// stripComments drops // comments so the prose above a rule can name what it forbids.
func stripComments(src string) string {
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestGuard_NothingLinkedDecrypts(t *testing.T) {
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		gobin = "go"
	}
	cmd := exec.Command(gobin, "list", "-deps", "-f", "{{.ImportPath}}", ".")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 10 {
		t.Fatalf("go list returned %d packages: the check would prove nothing", len(deps))
	}
	sawBlake := false
	for _, d := range deps {
		if d == "golang.org/x/crypto/blake2s" {
			sawBlake = true
		}
		for _, bad := range forbiddenDeep {
			if d == bad || strings.HasPrefix(d, bad+"/") {
				t.Errorf("the relay links %s", d)
			}
		}
	}
	// A control: the listing is the relay's, so it must show what the relay does link.
	if !sawBlake {
		t.Fatal("the dependency listing does not include blake2s: it is not the relay package's")
	}
}
