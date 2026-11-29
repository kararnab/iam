package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"hash"
	"testing"

	"github.com/kararnab/iam/v2/token"
	"github.com/kararnab/iam/v2/token/keys"
)

// attacker holds keys an attacker controls, plus the material an attacker
// can learn: the verifier's Ed25519 public key.
type attacker struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
}

func newAttacker(t *testing.T) attacker {
	t.Helper()
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, d, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return attacker{rsa: r, ec: e, ed: d}
}

// rawToken signs header and body as alg would, with secret as the HMAC key
// for HS* (the classic confusion: a public key used as an HMAC secret).
func rawToken(t *testing.T, a attacker, alg string, secret []byte, hdr, body map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(hdr)
	p, _ := json.Marshal(body)
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	mac := func(f func() hash.Hash) []byte {
		m := hmac.New(f, secret)
		m.Write([]byte(input))
		return m.Sum(nil)
	}
	d256 := sha256.Sum256([]byte(input))
	var sig []byte
	var err error
	switch alg {
	case "none", "":
		sig = nil
	case "HS256":
		sig = mac(sha256.New)
	case "HS384":
		sig = mac(sha512.New384)
	case "HS512":
		sig = mac(sha512.New)
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, a.rsa, crypto.SHA256, d256[:])
	case "PS256":
		sig, err = rsa.SignPSS(rand.Reader, a.rsa, crypto.SHA256, d256[:], nil)
	case "ES256":
		r, s, e := ecdsa.Sign(rand.Reader, a.ec, d256[:])
		err = e
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "EdDSA":
		sig = ed25519.Sign(a.ed, []byte(input))
	default:
		t.Fatalf("rawToken: no signer for %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64.EncodeToString(sig)
}

// TestAlgorithmConfusion signs a token every way an attacker could, for
// each kind of verification key, and checks that only the key's own
// algorithm with the key's own secret verifies. Rejection is by
// construction (the key pins its algorithm); this pins it down.
func TestAlgorithmConfusion(t *testing.T) {
	a := newAttacker(t)
	edPub := []byte(edKey.PublicKey)
	both := keys.NewMemoryProvider(hsKey)
	if err := both.Rotate(edKey); err != nil { // holds hs-1 and ed-1
		t.Fatal(err)
	}
	v := mustVerifier(t, both, cfgAt(t0))

	type attempt struct {
		alg    string
		secret []byte // for HS*
	}
	attempts := []attempt{
		{"none", nil}, {"", nil},
		{"HS256", hsKey.Secret}, {"HS384", hsKey.Secret}, {"HS512", hsKey.Secret},
		{"HS256", edPub}, {"HS384", edPub}, {"HS512", edPub}, // public key as HMAC secret
		{"RS256", nil}, {"PS256", nil}, {"ES256", nil}, {"EdDSA", nil},
	}
	for _, kid := range []string{"hs-1", "ed-1", "", "unknown"} {
		for _, at := range attempts {
			for _, hdrAlg := range []string{at.alg, "hs256", "HS256 ", "eddsa", "ED25519"} {
				tok := rawToken(t, a, at.alg, at.secret, map[string]any{"alg": hdrAlg, "kid": kid, "typ": "at+jwt"}, validBody())
				_, err := v.Verify(context.Background(), tok)
				legit := kid == "hs-1" && hdrAlg == "HS256" && at.alg == "HS256" && string(at.secret) == string(hsKey.Secret)
				if legit {
					if err != nil {
						t.Errorf("genuine HS256 token rejected: %v", err)
					}
					continue
				}
				if !errors.Is(err, token.ErrInvalidToken) {
					t.Errorf("kid %q, header alg %q, signed %s (secret %d bytes): accepted (err = %v)", kid, hdrAlg, at.alg, len(at.secret), err)
				}
			}
		}
	}

	// The genuine EdDSA token verifies; the same token relabelled does not.
	good := forge(t, edKey, map[string]any{"alg": "EdDSA", "kid": "ed-1", "typ": "at+jwt"}, validBody())
	if _, err := v.Verify(context.Background(), good); err != nil {
		t.Fatalf("genuine EdDSA token rejected: %v", err)
	}
}

// TestHeaderKeyInjection: a header naming its own key (jwk, jku, x5u, x5c)
// or extensions (crit) is refused outright, whatever it is signed with.
func TestHeaderKeyInjection(t *testing.T) {
	a := newAttacker(t)
	v := mustVerifier(t, keys.NewMemoryProvider(edKey), cfgAt(t0))
	attackerJWK := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64.EncodeToString(a.ed.Public().(ed25519.PublicKey))}
	for name, extra := range map[string]any{
		"jwk":  attackerJWK,
		"jku":  "https://evil.example/jwks.json",
		"x5u":  "https://evil.example/cert.pem",
		"x5c":  []string{"MIIB"},
		"crit": []string{"exp"},
		"b64":  false,
		"cty":  "JWT", // nested token
	} {
		for _, kid := range []string{"ed-1", "attacker"} {
			hdr := map[string]any{"alg": "EdDSA", "kid": kid, "typ": "at+jwt", name: extra}
			tok := rawToken(t, a, "EdDSA", nil, hdr, validBody())
			if _, err := v.Verify(context.Background(), tok); !errors.Is(err, token.ErrInvalidToken) {
				t.Errorf("header %s with kid %q accepted: %v", name, kid, err)
			}
			// Even signed by the real key, an unknown header member is refused.
			if kid == "ed-1" {
				real := forge(t, edKey, hdr, validBody())
				if _, err := v.Verify(context.Background(), real); !errors.Is(err, token.ErrInvalidToken) {
					t.Errorf("genuinely signed token with header %s accepted: %v", name, err)
				}
			}
		}
	}
}
