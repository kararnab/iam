//go:build !go1.27

package webauthn

// mldsaAlgorithms is empty before Go 1.27: go-webauthn cannot verify
// ML-DSA without crypto/mldsa.
var mldsaAlgorithms []Algorithm
