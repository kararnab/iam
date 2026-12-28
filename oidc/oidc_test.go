package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/kararnab/iam/v2/provider"
)

// fakeIssuer serves discovery and JWKS and signs ID tokens.
type fakeIssuer struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	mu   sync.Mutex
	keys []any
}

func (f *fakeIssuer) publish(keys ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = keys
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	return issuerWithAlgs(t, "RS256")
}

func issuerWithAlgs(t *testing.T, algs ...string) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIssuer{key: key}
	f.publish(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"})
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		meta := map[string]any{
			"issuer":                 f.srv.URL,
			"jwks_uri":               f.srv.URL + "/jwks",
			"authorization_endpoint": f.srv.URL + "/auth",
			"token_endpoint":         f.srv.URL + "/token",
		}
		if len(algs) > 0 {
			meta["id_token_signing_alg_values_supported"] = algs
		}
		_ = json.NewEncoder(w).Encode(meta)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.keys == nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": f.keys})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIssuer) sign(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	return signToken(t, jose.RS256, key, "k1", claims)
}

func signToken(t *testing.T, alg jose.SignatureAlgorithm, key any, kid string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", kid).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	s, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fakeIssuer) claims(mutate func(map[string]any)) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss": f.srv.URL, "aud": "client-1", "sub": "user-123",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"email": "u@example.com", "email_verified": true, "name": "U", "nonce": "n-1",
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func TestAuthenticate(t *testing.T) {
	ctx := context.Background()
	f := newFakeIssuer(t)
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	strict, err := New(ctx, Config{Insecure: true, Name: "corp", IssuerURL: f.srv.URL, ClientID: "client-1", RequireNonce: true})
	if err != nil {
		t.Fatal(err)
	}
	multi, err := New(ctx, Config{Insecure: true, IssuerURL: f.srv.URL, ClientID: "client-1", AdditionalIssuers: []string{"alt-issuer"}})
	if err != nil {
		t.Fatal(err)
	}

	set := func(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }
	tests := []struct {
		name   string
		prov   *Provider
		token  string
		nonce  string
		ok     bool
		verify func(*provider.Identity) bool
	}{
		{"valid", strict, f.sign(t, f.key, f.claims(nil)), "n-1", true, func(id *provider.Identity) bool {
			return id.Provider == "corp" && id.ProviderID == "user-123" && id.Email == "u@example.com" && id.EmailVerified
		}},
		{"email_verified as string", strict, f.sign(t, f.key, f.claims(set("email_verified", "true"))), "n-1", true, func(id *provider.Identity) bool { return id.EmailVerified }},
		{"unverified email", strict, f.sign(t, f.key, f.claims(set("email_verified", false))), "n-1", true, func(id *provider.Identity) bool { return !id.EmailVerified }},
		{"missing nonce param when required", strict, f.sign(t, f.key, f.claims(nil)), "", false, nil},
		{"nonce mismatch", strict, f.sign(t, f.key, f.claims(nil)), "n-2", false, nil},
		{"wrong audience", strict, f.sign(t, f.key, f.claims(set("aud", "someone-else"))), "n-1", false, nil},
		{"wrong issuer", strict, f.sign(t, f.key, f.claims(set("iss", "https://evil.example"))), "n-1", false, nil},
		{"expired", strict, f.sign(t, f.key, f.claims(set("exp", time.Now().Add(-time.Hour).Unix()))), "n-1", false, nil},
		{"signed by an unknown key", strict, f.sign(t, otherKey, f.claims(nil)), "n-1", false, nil},
		{"empty subject", strict, f.sign(t, f.key, f.claims(set("sub", ""))), "n-1", false, nil},
		{"empty token", strict, "", "n-1", false, nil},
		{"garbage", strict, "a.b.c", "n-1", false, nil},
		{"additional issuer accepted", multi, f.sign(t, f.key, f.claims(set("iss", "alt-issuer"))), "", true, nil},
		{"primary issuer accepted", multi, f.sign(t, f.key, f.claims(nil)), "", true, nil},
		{"other issuer still rejected", multi, f.sign(t, f.key, f.claims(set("iss", "https://evil.example"))), "", false, nil},
		{"nonce optional but checked if given", multi, f.sign(t, f.key, f.claims(nil)), "wrong", false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := map[string]string{"id_token": tt.token}
			if tt.nonce != "" {
				params["nonce"] = tt.nonce
			}
			id, err := tt.prov.Authenticate(ctx, params)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v, want ok=%v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, provider.ErrInvalidCredentials) {
				t.Fatalf("err %v does not wrap ErrInvalidCredentials", err)
			}
			if tt.verify != nil && !tt.verify(id) {
				t.Fatalf("identity = %+v", id)
			}
		})
	}
}

func TestNewValidates(t *testing.T) {
	ctx := context.Background()
	if _, err := New(ctx, Config{ClientID: "c"}); err == nil {
		t.Fatal("missing issuer accepted")
	}
	if _, err := New(ctx, Config{Insecure: true, IssuerURL: "http://127.0.0.1:1", ClientID: "c"}); err == nil {
		t.Fatal("unreachable issuer accepted")
	}
}

func (f *fakeIssuer) provider(t *testing.T, cfg Config) *Provider {
	t.Helper()
	cfg.IssuerURL, cfg.ClientID, cfg.Insecure = f.srv.URL, "client-1", true
	p, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func checkToken(t *testing.T, p *Provider, token string, ok bool) {
	t.Helper()
	_, err := p.Authenticate(t.Context(), map[string]string{"id_token": token})
	if (err == nil) != ok || (err != nil && !errors.Is(err, provider.ErrInvalidCredentials)) {
		t.Fatalf("Authenticate error = %v, want success %v", err, ok)
	}
}

func TestSigningAlgs(t *testing.T) {
	f := issuerWithAlgs(t, "RS256", "ES256")
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.publish(jose.JSONWebKey{Key: &f.key.PublicKey, KeyID: "k1"}, jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "ec"}, jose.JSONWebKey{Key: edPub, KeyID: "ed"},
		map[string]string{"alg": "unknown", "kty": "RSA"}, map[string]string{"kty": "unknown"})
	p := f.provider(t, Config{SigningAlgs: []string{"ES256", "EdDSA"}})
	claims := f.claims(nil)
	checkToken(t, p, f.sign(t, f.key, claims), false)
	checkToken(t, p, signToken(t, jose.EdDSA, ed, "ed", claims), false)
	checkToken(t, p, signToken(t, jose.ES256, ec, "ec", claims), true)
}

func TestSigningAlgsValidation(t *testing.T) {
	f := newFakeIssuer(t)
	for _, algs := range [][]string{{}, {"RS256", "HS256"}, {"RS256", "none"}, {"RS256", "unknown"}, {"RS256", "RS256"}, {"ES256", "EdDSA"}} {
		if _, err := New(t.Context(), Config{IssuerURL: f.srv.URL, ClientID: "client-1", Insecure: true, SigningAlgs: algs}); err == nil {
			t.Errorf("accepted %v", algs)
		}
	}
	for _, algs := range [][]string{nil, {"HS256"}} {
		issuer := issuerWithAlgs(t, algs...)
		checkToken(t, issuer.provider(t, Config{}), issuer.sign(t, issuer.key, issuer.claims(nil)), true)
	}
}

func TestMinRSABits(t *testing.T) {
	f := issuerWithAlgs(t, "RS256", "ES256", "EdDSA")
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.publish(jose.JSONWebKey{Key: &small.PublicKey, KeyID: "k1"}, jose.JSONWebKey{Key: &f.key.PublicKey, KeyID: "k1"}, jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "ec"}, jose.JSONWebKey{Key: pub, KeyID: "ed"})
	claims := f.claims(nil)
	weak, strong := f.sign(t, small, claims), f.sign(t, f.key, claims)
	for _, bits := range []int{0, 1024, 2048, 3072} {
		p := f.provider(t, Config{MinRSABits: bits})
		checkToken(t, p, weak, bits == 1024)
		checkToken(t, p, strong, bits <= 2048)
		checkToken(t, p, signToken(t, jose.ES256, ec, "ec", claims), true)
		checkToken(t, p, signToken(t, jose.EdDSA, ed, "ed", claims), true)
	}
}

func TestKeyCache(t *testing.T) {
	f := newFakeIssuer(t)
	now := time.Now()
	p := f.provider(t, Config{Now: func() time.Time { return now }, KeyCacheMaxAge: time.Minute})
	old := f.sign(t, f.key, f.claims(nil))
	checkToken(t, p, old, true)
	next, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.publish(jose.JSONWebKey{Key: &next.PublicKey, KeyID: "k2"})
	now = now.Add(time.Minute - time.Second)
	checkToken(t, p, old, true)
	now = now.Add(time.Second)
	checkToken(t, p, old, false)
	fresh := signToken(t, jose.RS256, next, "k2", f.claims(nil))
	checkToken(t, p, fresh, true)
	f.publish()
	now = now.Add(2 * time.Minute)
	checkToken(t, p, fresh, false)
}

func TestRefreshKeys(t *testing.T) {
	f := newFakeIssuer(t)
	now := time.Now()
	p := f.provider(t, Config{Now: func() time.Time { return now }})
	token := f.sign(t, f.key, f.claims(nil))
	checkToken(t, p, token, true)
	f.publish()
	now = now.Add(14 * time.Minute)
	if err := p.RefreshKeys(t.Context()); err == nil {
		t.Fatal("refresh succeeded during outage")
	}
	checkToken(t, p, token, true)
	now = now.Add(time.Minute)
	checkToken(t, p, token, false)
	f.publish(jose.JSONWebKey{Key: &f.key.PublicKey, KeyID: "k1"})
	checkToken(t, p, token, true)
	f.publish(jose.JSONWebKey{Key: &f.key.PublicKey, KeyID: "k2"})
	if err := p.RefreshKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkToken(t, p, token, false)
}

func TestConfigValidation(t *testing.T) {
	f := newFakeIssuer(t)
	for _, cfg := range []Config{{}, {Insecure: true, KeyCacheMaxAge: -1}, {Insecure: true, MinRSABits: -1}} {
		cfg.IssuerURL, cfg.ClientID = f.srv.URL, "client-1"
		if _, err := New(t.Context(), cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://" + r.Host, "jwks_uri": f.srv.URL + "/jwks"})
	}))
	defer srv.Close()
	ctx := gooidc.ClientContext(t.Context(), srv.Client())
	cfg := Config{IssuerURL: srv.URL, ClientID: "client-1"}
	if _, err := New(ctx, cfg); err == nil {
		t.Fatal("accepted HTTP jwks_uri")
	}
	cfg.Insecure = true
	if _, err := New(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "https:///path", "https://example.org#frag", "ftp://example.org", "//example.org"} {
		if validEndpoint(raw, true) {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestRefreshKeysDuringFetch(t *testing.T) {
	f := newFakeIssuer(t)
	p := f.provider(t, Config{})
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		kid := "k2"
		select {
		case <-started:
		default:
			close(started)
			<-release
			kid = "k1"
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: kid}}})
	}))
	defer srv.Close()
	p.keySet.url = srv.URL
	old := f.sign(t, f.key, f.claims(nil))
	done := make(chan error, 1)
	go func() {
		_, err := p.Authenticate(t.Context(), map[string]string{"id_token": old})
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		close(release)
		t.Fatalf("verification returned before fetch: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.keySet.sharedRefresh(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled waiter: %v", err)
	}
	err := p.RefreshKeys(t.Context())
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, provider.ErrInvalidCredentials) {
		t.Fatalf("old response verified withdrawn key: %v", err)
	}
	checkToken(t, p, old, false)
}
