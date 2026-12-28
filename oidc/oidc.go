// Package oidc authenticates users with OpenID Connect ID tokens (Google,
// Keycloak, Auth0, Entra ID, ...).
//
// The provider verifies an ID token the client obtained from the identity
// provider: signature (keys from the issuer's discovery document), issuer,
// audience (your client ID), expiry, and, when supplied, the nonce.
//
// To obtain the ID token in a browser, CodeFlow runs the authorization-code
// flow with PKCE, state and nonce, and returns the params for
// iam.Service.Login, SignUp or LinkIdentity.
package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/kararnab/iam/v2/provider"
)

// GoogleIssuer is Google's issuer URL.
const GoogleIssuer = "https://accounts.google.com"

// Config configures a provider.
type Config struct {
	// Name is the provider name used in iam.AuthRequest.Provider and in
	// linked identities. Default "oidc". It must stay stable once identities
	// are linked.
	Name string

	// IssuerURL is the issuer; its discovery document is fetched by New.
	IssuerURL string

	// ClientID is your OAuth client ID; tokens must be issued for it.
	ClientID string

	// AdditionalIssuers are other "iss" values accepted for this issuer's
	// keys, for providers that use more than one spelling (Google uses both
	// "https://accounts.google.com" and "accounts.google.com").
	AdditionalIssuers []string

	// RequireNonce rejects tokens unless params["nonce"] is set and matches.
	RequireNonce bool

	// SigningAlgs restricts ID token signing algorithms to a nonempty subset
	// of those advertised by the issuer. Nil accepts all supported algorithms
	// in discovery, falling back to RS256.
	SigningAlgs []string

	// KeyCacheMaxAge limits how long cached keys are trusted. Default 15 minutes.
	KeyCacheMaxAge time.Duration

	// MinRSABits is the minimum RSA modulus size in bits. Default 2048.
	MinRSABits int

	// Insecure allows HTTP for IssuerURL and jwks_uri. Only for local
	// development and tests.
	Insecure bool

	// Now returns the current time for token and key expiry. Nil means time.Now.
	Now func() time.Time
}

// Provider implements provider.AuthProvider.
//
// Params for Authenticate:
//   - "id_token": the ID token (required)
//   - "nonce": the nonce your server generated for this sign-in and kept in
//     its own state. Never take it from the client request: a client-chosen
//     expected nonce protects nothing.
type Provider struct {
	name     string
	clientID string
	endpoint oauth2.Endpoint
	keySet   *jwksKeySet
	verifier *gooidc.IDTokenVerifier
	issuers  []string
	nonce    bool
}

var _ provider.AuthProvider = (*Provider)(nil)

const (
	defaultKeyCacheMaxAge = 15 * time.Minute
	defaultMinRSABits     = 2048
)

func validEndpoint(raw string, insecure bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && u.Fragment == "" && (u.Scheme == "https" || (insecure && u.Scheme == "http"))
}

func supportedAlg(alg string) bool {
	switch alg {
	case gooidc.RS256, gooidc.RS384, gooidc.RS512,
		gooidc.PS256, gooidc.PS384, gooidc.PS512,
		gooidc.ES256, gooidc.ES384, gooidc.ES512, gooidc.EdDSA:
		return true
	}
	return false
}

func validateSigningAlgs(want []string) error {
	if want != nil && len(want) == 0 {
		return errors.New("oidc: SigningAlgs must not be empty")
	}
	for i, a := range want {
		if !supportedAlg(a) {
			return fmt.Errorf("oidc: unsupported signing algorithm %q", a)
		}
		if slices.Contains(want[:i], a) {
			return fmt.Errorf("oidc: signing algorithm %q listed twice", a)
		}
	}
	return nil
}

func signingAlgs(want, discovered []string) ([]string, error) {
	if err := validateSigningAlgs(want); err != nil {
		return nil, err
	}
	if len(discovered) == 0 {
		discovered = []string{gooidc.RS256}
	}
	var allowed []string
	for _, a := range discovered {
		if supportedAlg(a) && (want == nil || slices.Contains(want, a)) && !slices.Contains(allowed, a) {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) == 0 {
		if want != nil {
			return nil, errors.New("oidc: issuer advertises no allowed signing algorithm")
		}
		return []string{gooidc.RS256}, nil
	}
	return allowed, nil
}

// New discovers the issuer and returns a provider. An HTTP client in ctx
// is also used for key refreshes unless the caller supplies another.
func New(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.IssuerURL == "" || cfg.ClientID == "" {
		return nil, errors.New("oidc: IssuerURL and ClientID are required")
	}
	if !validEndpoint(cfg.IssuerURL, cfg.Insecure) {
		return nil, errors.New("oidc: IssuerURL must be an absolute HTTPS URL (HTTP allowed with Insecure)")
	}
	if cfg.KeyCacheMaxAge < 0 || cfg.MinRSABits < 0 {
		return nil, errors.New("oidc: KeyCacheMaxAge and MinRSABits must be nonnegative")
	}
	if err := validateSigningAlgs(cfg.SigningAlgs); err != nil {
		return nil, err
	}
	if cfg.KeyCacheMaxAge == 0 {
		cfg.KeyCacheMaxAge = defaultKeyCacheMaxAge
	}
	if cfg.MinRSABits == 0 {
		cfg.MinRSABits = defaultMinRSABits
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Name == "" {
		cfg.Name = "oidc"
	}
	op, err := gooidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}

	var meta struct {
		JWKSURL    string   `json:"jwks_uri"`
		Algorithms []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := op.Claims(&meta); err != nil {
		return nil, fmt.Errorf("oidc: discovery metadata: %w", err)
	}
	if !validEndpoint(meta.JWKSURL, cfg.Insecure) {
		return nil, errors.New("oidc: jwks_uri must be an absolute HTTPS URL (HTTP allowed with Insecure)")
	}
	allowed, err := signingAlgs(cfg.SigningAlgs, meta.Algorithms)
	if err != nil {
		return nil, err
	}
	ks := newKeySet(ctx, meta.JWKSURL, allowed, cfg)

	// go-oidc checks a single issuer. When several spellings are accepted,
	// its check is replaced by the explicit list below, never dropped.
	return &Provider{
		name:     cfg.Name,
		clientID: cfg.ClientID,
		endpoint: op.Endpoint(),
		keySet:   ks,
		verifier: gooidc.NewVerifier(cfg.IssuerURL, ks, &gooidc.Config{
			SupportedSigningAlgs: allowed,
			Now:                  cfg.Now,
			ClientID:             cfg.ClientID,
			SkipIssuerCheck:      len(cfg.AdditionalIssuers) > 0,
		}),
		issuers: append([]string{cfg.IssuerURL}, cfg.AdditionalIssuers...),
		nonce:   cfg.RequireNonce,
	}, nil
}

// RefreshKeys fetches the issuer's keys now. On failure the cached keys
// remain usable until KeyCacheMaxAge.
func (p *Provider) RefreshKeys(ctx context.Context) error { return p.keySet.refresh(ctx) }

// NewGoogle returns a provider named "google" for Google ID tokens.
func NewGoogle(ctx context.Context, clientID string) (*Provider, error) {
	return New(ctx, Config{
		Name:              "google",
		IssuerURL:         GoogleIssuer,
		ClientID:          clientID,
		AdditionalIssuers: []string{"accounts.google.com"},
	})
}

// Name implements provider.AuthProvider.
func (p *Provider) Name() string { return p.name }

func invalid() error { return fmt.Errorf("oidc: %w", provider.ErrInvalidCredentials) }

// Authenticate implements provider.AuthProvider.
func (p *Provider) Authenticate(ctx context.Context, params map[string]string) (*provider.Identity, error) {
	raw := params["id_token"]
	if raw == "" {
		return nil, invalid()
	}

	tok, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, invalid()
	}
	if !slices.Contains(p.issuers, tok.Issuer) {
		return nil, invalid()
	}

	want := params["nonce"]
	if p.nonce && want == "" {
		return nil, invalid()
	}
	if want != "" && subtle.ConstantTimeCompare([]byte(tok.Nonce), []byte(want)) != 1 {
		return nil, invalid()
	}

	var claims struct {
		Email             string `json:"email"`
		EmailVerified     any    `json:"email_verified"` // bool, or "true" from some providers
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := tok.Claims(&claims); err != nil {
		return nil, invalid()
	}
	if tok.Subject == "" {
		return nil, invalid()
	}

	return &provider.Identity{
		Provider:      p.name,
		ProviderID:    tok.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified == true || claims.EmailVerified == "true",
		DisplayName:   claims.Name,
		Attrs: map[string]string{
			"email":    claims.Email,
			"name":     claims.Name,
			"username": claims.PreferredUsername,
			"issuer":   tok.Issuer,
		},
	}, nil
}
