package oidc

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

const maxJWKSSize = 1 << 20

type jwksKeySet struct {
	url        string
	client     *http.Client
	algs       []jose.SignatureAlgorithm
	maxAge     time.Duration
	minRSABits int
	now        func() time.Time

	mu                 sync.RWMutex
	keys               []jose.JSONWebKey
	fetchedAt          time.Time
	started, installed uint64
	flight             *keyFetch
}

type keyFetch struct {
	done chan struct{}
	err  error
}

func newKeySet(ctx context.Context, endpoint string, allowed []string, cfg Config) *jwksKeySet {
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	ks := &jwksKeySet{url: endpoint, client: client, maxAge: cfg.KeyCacheMaxAge, minRSABits: cfg.MinRSABits, now: cfg.Now}
	for _, alg := range allowed {
		ks.algs = append(ks.algs, jose.SignatureAlgorithm(alg))
	}
	return ks
}

// cached returns an immutable snapshot. An expired set is never a fallback.
func (ks *jwksKeySet) cached() []jose.JSONWebKey {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if ks.installed == 0 || ks.now().Sub(ks.fetchedAt) >= ks.maxAge {
		return nil
	}
	return ks.keys
}

func (ks *jwksKeySet) VerifySignature(ctx context.Context, rawJWT string) ([]byte, error) {
	jws, err := jose.ParseSigned(rawJWT, ks.algs)
	if err != nil {
		return nil, fmt.Errorf("oidc: parse signature: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("oidc: expected one signature")
	}
	if payload, ok := ks.verify(jws); ok {
		return payload, nil
	}
	if err := ks.sharedRefresh(ctx); err != nil {
		return nil, err
	}
	if payload, ok := ks.verify(jws); ok {
		return payload, nil
	}
	return nil, errors.New("oidc: no key verified the signature")
}

func (ks *jwksKeySet) verify(jws *jose.JSONWebSignature) ([]byte, bool) {
	h := jws.Signatures[0].Header
	for _, key := range ks.cached() {
		if (h.KeyID != "" && key.KeyID != h.KeyID) || !key.IsPublic() || !key.Valid() ||
			(key.Use != "" && key.Use != "sig") || (key.Algorithm != "" && key.Algorithm != h.Algorithm) {
			continue
		}
		if pub, ok := key.Key.(*rsa.PublicKey); ok && (pub == nil || pub.N == nil || pub.N.BitLen() < ks.minRSABits) {
			continue
		}
		if payload, err := jws.Verify(&key); err == nil {
			return payload, true
		}
	}
	return nil, false
}

// Each waiter can leave without canceling the fetch for other callers.
func (ks *jwksKeySet) sharedRefresh(ctx context.Context) error {
	ks.mu.Lock()
	f := ks.flight
	if f == nil {
		f = &keyFetch{done: make(chan struct{})}
		ks.flight = f
		ks.started++
		seq := ks.started
		start := ks.now()
		go func() {
			shared, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			f.err = ks.fetch(shared, seq, start)
			ks.mu.Lock()
			if ks.flight == f {
				ks.flight = nil
			}
			close(f.done)
			ks.mu.Unlock()
		}()
	}
	ks.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-f.done:
		return f.err
	}
}

// An explicit refresh must start after the caller observed a key withdrawal.
func (ks *jwksKeySet) refresh(ctx context.Context) error {
	ks.mu.Lock()
	ks.started++
	seq, start := ks.started, ks.now()
	ks.mu.Unlock()
	return ks.fetch(ctx, seq, start)
}

func (ks *jwksKeySet) fetch(ctx context.Context, seq uint64, start time.Time) error {
	keys, err := ks.download(ctx)
	if err != nil {
		return fmt.Errorf("oidc: fetch JWKS: %w", err)
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	// A slower request cannot restore keys a newer fetch removed.
	if seq > ks.installed {
		ks.keys, ks.fetchedAt, ks.installed = keys, start, seq
	}
	return nil
}

func (ks *jwksKeySet) download(ctx context.Context) ([]jose.JSONWebKey, error) {
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = ks.client
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ks.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSSize {
		return nil, errors.New("JWKS too large")
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, err
	}
	var keys []jose.JSONWebKey
	for _, raw := range set.Keys {
		var meta struct {
			Alg string `json:"alg"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, err
		}
		if meta.Alg != "" && !supportedAlg(meta.Alg) {
			continue
		}
		var key jose.JSONWebKey
		if err := json.Unmarshal(raw, &key); err != nil {
			if errors.Is(err, jose.ErrUnsupportedKeyType) {
				continue
			}
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}
