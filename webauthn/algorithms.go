package webauthn

import (
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/kararnab/iam/v2/passkey"
)

// Algorithm is a COSE algorithm identifier (IANA "COSE Algorithms"
// registry), the algorithm of a credential's key pair.
type Algorithm int64

// Credential algorithms. The ML-DSA ones are usable only in builds with
// Go 1.27 or later (see SupportedAlgorithms).
const (
	ES256   Algorithm = -7   // ECDSA P-256 with SHA-256
	EdDSA   Algorithm = -8   // Ed25519
	ES384   Algorithm = -35  // ECDSA P-384 with SHA-384
	ES512   Algorithm = -36  // ECDSA P-521 with SHA-512
	PS256   Algorithm = -37  // RSASSA-PSS with SHA-256
	PS384   Algorithm = -38  // RSASSA-PSS with SHA-384
	PS512   Algorithm = -39  // RSASSA-PSS with SHA-512
	MLDSA44 Algorithm = -48  // ML-DSA-44 (FIPS 204), post-quantum
	MLDSA65 Algorithm = -49  // ML-DSA-65 (FIPS 204), post-quantum
	MLDSA87 Algorithm = -50  // ML-DSA-87 (FIPS 204), post-quantum
	RS256   Algorithm = -257 // RSASSA-PKCS1-v1_5 with SHA-256
	RS384   Algorithm = -258 // RSASSA-PKCS1-v1_5 with SHA-384
	RS512   Algorithm = -259 // RSASSA-PKCS1-v1_5 with SHA-512
)

// String returns the algorithm's name, for example "ES256".
func (a Algorithm) String() string {
	return webauthncose.COSEAlgorithmIdentifier(a).String()
}

// RSA reports whether a is an RSA algorithm (RS256-512, PS256-512).
func (a Algorithm) RSA() bool {
	switch a {
	case RS256, RS384, RS512, PS256, PS384, PS512:
		return true
	}
	return false
}

// RecommendedAlgorithms are EdDSA and ES256: what platform authenticators
// and security keys in general use produce, without RSA. Builds with Go
// 1.27 or later put ML-DSA-44, -65 and -87 first, so an authenticator that
// can make a post-quantum credential does; the rest still get EdDSA or
// ES256.
func RecommendedAlgorithms() []Algorithm {
	return append(slices.Clone(mldsaAlgorithms), EdDSA, ES256)
}

// classicalAlgorithms are the algorithms of go-webauthn's default list,
// which is also what a Provider offers when Config.Algorithms is empty.
var classicalAlgorithms = []Algorithm{ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512, EdDSA}

// SupportedAlgorithms returns every algorithm this build can verify, in
// go-webauthn's default order, ML-DSA (Go 1.27 or later) first.
func SupportedAlgorithms() []Algorithm {
	return append(slices.Clone(mldsaAlgorithms), classicalAlgorithms...)
}

// ErrAlgorithmNotAllowed is returned (wrapped, together with
// provider.ErrInvalidCredentials) by Authenticate for a credential whose
// algorithm Config.Algorithms does not list. Its signature is not checked.
// An application can use it to tell the user that this passkey is no
// longer accepted, and to sign in another way and register a new one.
var ErrAlgorithmNotAllowed = errors.New("webauthn: the credential's algorithm is not allowed")

// CredentialAlgorithm returns the algorithm of a stored credential's key,
// read from its COSE public key, for example to find the credentials that
// a narrower Config.Algorithms would refuse.
func CredentialAlgorithm(c *passkey.Credential) (Algorithm, error) {
	return algorithmOf(c.PublicKey)
}

func algorithmOf(coseKey []byte) (Algorithm, error) {
	var pk webauthncose.PublicKeyData
	if err := webauthncbor.Unmarshal(coseKey, &pk); err != nil {
		return 0, fmt.Errorf("webauthn: unreadable credential public key: %w", err)
	}
	if pk.Algorithm == 0 {
		return 0, errors.New("webauthn: credential public key names no algorithm")
	}
	return Algorithm(pk.Algorithm), nil
}

// AlgorithmAllowed reports whether p accepts credentials using a, at
// registration and at login.
func (p *Provider) AlgorithmAllowed(a Algorithm) bool {
	return slices.Contains(p.algorithms, a)
}

// resolveAlgorithms validates Config.Algorithms. Empty means every
// algorithm of go-webauthn's default list, as before Algorithms existed.
func resolveAlgorithms(want []Algorithm) ([]Algorithm, error) {
	if len(want) == 0 {
		return slices.Clone(classicalAlgorithms), nil
	}
	supported := SupportedAlgorithms()
	seen := make(map[Algorithm]bool, len(want))
	for _, a := range want {
		if !slices.Contains(supported, a) {
			return nil, fmt.Errorf("webauthn: algorithm %s (%d) is not supported by this build", a, int64(a))
		}
		if seen[a] {
			return nil, fmt.Errorf("webauthn: algorithm %s listed twice", a)
		}
		seen[a] = true
	}
	return slices.Clone(want), nil
}

// credentialParameters turns algorithms into registration parameters, in
// order (the order is the preference the authenticator sees).
func credentialParameters(algs []Algorithm) []protocol.CredentialParameter {
	out := make([]protocol.CredentialParameter, len(algs))
	for i, a := range algs {
		out[i] = protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.COSEAlgorithmIdentifier(a)}
	}
	return out
}

// registrationOptions are the options BeginRegistration passes for p's
// algorithms.
func (p *Provider) registrationOptions() gowebauthn.RegistrationOption {
	return gowebauthn.WithCredentialParameters(credentialParameters(p.algorithms))
}
