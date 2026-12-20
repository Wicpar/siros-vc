package mdoc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// Revocation belongs to the policy decision point, which holds the trust
// lists that say which CRL and OCSP responder speak for a certificate and
// answers for every credential format at once.
//
// This guards the removal rather than the absence. What stood here was an
// empty `if !v.skipRevocationCheck { }` next to a VerifierConfig field named
// SkipRevocationCheck: no revocation was ever checked, and the field told a
// deployment that leaving it false kept the check on. A switch that silently
// does nothing is worse than no switch, so if one comes back this fails and
// says where the check actually lives.
func TestRevocationIsNotThisPackagesToSkip(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", "pkg/mdoc", err)
	}

	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			ast.Inspect(file, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				lower := strings.ToLower(id.Name)
				if strings.Contains(lower, "skiprevocation") || strings.Contains(lower, "revocationcheck") {
					t.Errorf("%s declares or uses %q: revocation is the policy decision point's, "+
						"configured there per registry by revocation_mode. A skip switch here either "+
						"does nothing, as the last one did, or disagrees with the PDP.",
						fset.Position(id.Pos()), id.Name)
				}
				return true
			})
		}
	}
}
