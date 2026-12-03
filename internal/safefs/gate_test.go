package safefs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestSourceNeverReferencesSensitiveFiles is a build gate: no string literal
// anywhere in the product code may name a sensitive browser file. The only
// place those names may appear is the ForbiddenNames deny-list in this
// package (used to prove they are rejected) and test files.
func TestSourceNeverReferencesSensitiveFiles(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// A name matches only as a whole path element / word, so "CurvePreferences"
	// does not trip "Preferences" but "Default/Preferences" or "Cookies" does.
	var forbidden []*regexp.Regexp
	for _, n := range ForbiddenNames {
		forbidden = append(forbidden, regexp.MustCompile(`(^|[/\\\s"'*])`+regexp.QuoteMeta(n)+`($|[/\\\s"'.*-])`))
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Base(path) == "safefs.go" {
			return nil // home of the deny-list itself
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			for i, re := range forbidden {
				if re.MatchString(s) {
					t.Errorf("%s: string literal %q references sensitive browser file %q", path, s, ForbiddenNames[i])
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Self-check: the matcher must catch realistic references.
	for _, probe := range []string{"Cookies", "Default/Login Data", "Login Data", "Local State"} {
		hit := false
		for _, re := range forbidden {
			hit = hit || re.MatchString(probe)
		}
		if !hit {
			t.Errorf("gate matcher misses %q", probe)
		}
	}
	if len(AllowedNames) != 1 || !AllowedNames["History"] {
		t.Fatalf("allowlist changed: %v - review least-privilege impact before editing this test", AllowedNames)
	}
}
