//go:build go1.27

package webauthn

import (
	"slices"
	"testing"
)

// On Go 1.27 or later ML-DSA must be compiled in (go-webauthn gates it
// behind go1.27); a toolchain or dependency change that drops it should fail
// here rather than silently fall back to classical algorithms.
func TestMLDSACompiledIn(t *testing.T) {
	for _, a := range []Algorithm{MLDSA44, MLDSA65, MLDSA87} {
		if !slices.Contains(SupportedAlgorithms(), a) {
			t.Errorf("%v not supported on go1.27+", a)
		}
	}
	f := newFixture(t, func(c *Config) { c.Algorithms = RecommendedAlgorithms() })
	opts, _, err := f.pk.BeginRegistration(ctx, User{SubjectID: "s-ana", Name: "ana@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Algorithm{MLDSA44, MLDSA65, MLDSA87, EdDSA, ES256}
	if got := pubKeyAlgs(t, opts); !slices.Equal(got, want) {
		t.Fatalf("recommended offer = %v, want %v", got, want)
	}
}
