//go:build go1.27

package webauthn

// mldsaAlgorithms are the post-quantum algorithms, which go-webauthn can
// verify only when built with Go 1.27 or later (crypto/mldsa).
var mldsaAlgorithms = []Algorithm{MLDSA44, MLDSA65, MLDSA87}
