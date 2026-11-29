package iam_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestCoreCryptoImports keeps the core module's own code to the primitives
// docs/crypto.md lists. Native tokens never use RSA or ECDSA (keys pin
// HS256 or EdDSA), so the core has no reason to import them; RSA reaches
// iam only through the optional oidc and webauthn modules. SHA-1 appears
// only inside HMAC for TOTP (RFC 6238).
//
// Only direct imports of non-test files are checked: net/http pulls in
// crypto/rsa through crypto/tls, which is the standard library's business.
func TestCoreCryptoImports(t *testing.T) {
	forbidden := map[string]string{
		"crypto/rsa":      "RSA: native tokens are HS256 or EdDSA only",
		"crypto/ecdsa":    "ECDSA: native tokens are HS256 or EdDSA only",
		"crypto/dsa":      "DSA is obsolete",
		"crypto/elliptic": "use crypto/ecdh or crypto/ed25519",
		"crypto/x509":     "certificates belong to the TLS layer, not iam's core",
		"crypto/md5":      "MD5 is broken",
		"crypto/des":      "DES is broken",
		"crypto/rc4":      "RC4 is broken",
	}
	allowedOnlyIn := map[string]string{
		"crypto/sha1": "mfa/mfa.go", // HMAC-SHA1 for TOTP
	}

	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			// Other modules (oidc, webauthn, pgstore, ...), examples and
			// test data are not the core module's code.
			if strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "examples" {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		checked++
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if why, bad := forbidden[p]; bad {
				t.Errorf("%s imports %s (%s)", rel, p, why)
			}
			if only, limited := allowedOnlyIn[p]; limited && rel != only {
				t.Errorf("%s imports %s, allowed only in %s", rel, p, only)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 30 {
		t.Fatalf("checked only %d files: is the walk rooted at the core module?", checked)
	}
}
