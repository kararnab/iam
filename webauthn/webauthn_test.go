package webauthn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/kararnab/iam/v2"
	"github.com/kararnab/iam/v2/keyring"
	"github.com/kararnab/iam/v2/memstore"
	"github.com/kararnab/iam/v2/passkey"
	"github.com/kararnab/iam/v2/policy"
	"github.com/kararnab/iam/v2/provider"
	"github.com/kararnab/iam/v2/session"
)

const (
	rpID   = "app.example"
	origin = "https://app.example"
)

var (
	ctx = context.Background()
	b64 = base64.RawURLEncoding
)

// authenticator is a software passkey: a P-256 key, "none" attestation,
// user verification and backup flags set.
type authenticator struct {
	t         *testing.T
	key       *ecdsa.PrivateKey
	rsaKey    *rsa.PrivateKey // set: an RS256 credential instead of ES256
	id        []byte
	signCount uint32
	noUV      bool
}

func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &authenticator{t: t, key: key, id: id}
}

// newRSAAuthenticator is a software passkey with an RSA-2048 key (RS256),
// as TPM-backed platform authenticators make.
func newRSAAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	a := newAuthenticator(t)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a.key, a.rsaKey = nil, k
	return a
}

func (a *authenticator) coseKey() []byte {
	var key map[int]any
	if a.rsaKey != nil {
		e := big.NewInt(int64(a.rsaKey.E)).Bytes()
		key = map[int]any{1: 3, 3: -257, -1: a.rsaKey.N.Bytes(), -2: e}
	} else {
		x, y := make([]byte, 32), make([]byte, 32)
		a.key.X.FillBytes(x)
		a.key.Y.FillBytes(y)
		key = map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y}
	}
	cose, err := cbor.Marshal(key)
	if err != nil {
		a.t.Fatal(err)
	}
	return cose
}

func (a *authenticator) sign(digest []byte) []byte {
	var sig []byte
	var err error
	if a.rsaKey != nil {
		sig, err = rsa.SignPKCS1v15(rand.Reader, a.rsaKey, crypto.SHA256, digest)
	} else {
		sig, err = ecdsa.SignASN1(rand.Reader, a.key, digest)
	}
	if err != nil {
		a.t.Fatal(err)
	}
	return sig
}

func (a *authenticator) flags(attested bool) byte {
	f := byte(0x01 | 0x08 | 0x10) // UP, BE, BS
	if !a.noUV {
		f |= 0x04
	}
	if attested {
		f |= 0x40
	}
	return f
}

func (a *authenticator) authData(rp string, attested bool) []byte {
	h := sha256.Sum256([]byte(rp))
	out := append([]byte{}, h[:]...)
	out = append(out, a.flags(attested))
	out = binary.BigEndian.AppendUint32(out, a.signCount)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.id)))
		out = append(out, a.id...)
		out = append(out, a.coseKey()...)
	}
	return out
}

func challengeOf(t *testing.T, options []byte) string {
	t.Helper()
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("options = %s, %v", options, err)
	}
	return o.PublicKey.Challenge
}

func clientData(typ, challenge, org string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": org, "crossOrigin": false})
	return b
}

// register answers navigator.credentials.create().
func (a *authenticator) register(options []byte, org string) []byte {
	a.t.Helper()
	cd := clientData("webauthn.create", challengeOf(a.t, options), org)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(rpID, true)})
	if err != nil {
		a.t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att),
			"transports": []string{"internal", "hybrid"},
		},
	})
	return body
}

// assert answers navigator.credentials.get().
func (a *authenticator) assert(options []byte, org, userHandle string) []byte {
	a.t.Helper()
	a.signCount++
	cd := clientData("webauthn.get", challengeOf(a.t, options), org)
	ad := a.authData(rpID, false)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig := a.sign(digest[:])
	body, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString([]byte(userHandle)),
		},
	})
	return body
}

type fixture struct {
	pk    *Provider
	svc   iam.Service
	users *memstore.Users
	creds *memstore.Passkeys
	now   time.Time
}

func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	f := &fixture{users: memstore.NewUsers(), creds: memstore.NewPasskeys(), now: time.Now()}
	f.users.PutSubject(iam.Subject{ID: "s-ana", Roles: []string{"member"}})
	f.users.PutSubject(iam.Subject{ID: "s-bob", Roles: []string{"member"}})
	cfg := Config{
		RPID: rpID, RPDisplayName: "Example", RPOrigins: []string{origin},
		Credentials: f.creds, Identities: f.users, Key: []byte("a WebAuthn state key of 32 bytes"),
		Now: func() time.Time { return f.now },
	}
	for _, m := range mutate {
		m(&cfg)
	}
	pk, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rbac, _ := policy.NewRBAC(map[string][]policy.Permission{"member": {policy.P("read", "x")}})
	svc, err := iam.New(iam.Config{
		Providers: []provider.AuthProvider{pk},
		Users:     f.users,
		Sessions:  memstore.NewSessions(),
		Policy:    rbac,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.pk, f.svc = pk, svc
	return f
}

func (f *fixture) enroll(t *testing.T, a *authenticator, subject string) {
	t.Helper()
	opts, st, err := f.pk.BeginRegistration(ctx, User{SubjectID: subject, Name: subject + "@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.pk.FinishRegistration(ctx, subject, st, a.register(opts, origin), "laptop")
	if err != nil {
		t.Fatalf("FinishRegistration = %v", err)
	}
	if c.SubjectID != subject || !c.UserVerified || !c.BackupEligible || c.Name != "laptop" {
		t.Fatalf("credential = %+v", c)
	}
}

func (f *fixture) login(t *testing.T, a *authenticator, userHandle string) (*iam.LoginResult, error) {
	t.Helper()
	opts, st, err := f.pk.BeginLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return f.svc.Login(ctx, iam.AuthRequest{
		Provider: f.pk.Name(),
		Params:   map[string]string{"state": st, "response": string(a.assert(opts, origin, userHandle))},
		Mode:     session.ModeCookie,
	})
}

func TestRegisterAndLogin(t *testing.T) {
	f := newFixture(t)
	a := newAuthenticator(t)
	f.enroll(t, a, "s-ana")

	res, err := f.login(t, a, "s-ana")
	if err != nil || res.Subject.ID != "s-ana" || res.Session.Provider != "passkey" {
		t.Fatalf("Login = %+v, %v", res, err)
	}
	stored, _ := f.creds.Get(ctx, a.id)
	if stored.SignCount != a.signCount || stored.LastUsedAt.IsZero() {
		t.Fatalf("not touched: %+v", stored)
	}
	list, _ := f.pk.Credentials(ctx, "s-ana")
	if len(list) != 1 {
		t.Fatalf("credentials = %v", list)
	}

	// The same authenticator cannot be registered twice for the subject.
	opts, _, err := f.pk.BeginRegistration(ctx, User{SubjectID: "s-ana", Name: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			Exclude []struct {
				ID string `json:"id"`
			} `json:"excludeCredentials"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(opts, &o)
	if len(o.PublicKey.Exclude) != 1 || o.PublicKey.Exclude[0].ID != b64.EncodeToString(a.id) {
		t.Fatalf("excludeCredentials = %+v", o.PublicKey.Exclude)
	}

	// Removing it unlinks the identity and stops logins.
	if err := f.pk.RemoveCredential(ctx, "s-ana", a.id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.login(t, a, "s-ana"); !errors.Is(err, iam.ErrInvalidCredentials) {
		t.Fatalf("login after removal = %v", err)
	}
	if _, err := f.users.ResolveIdentity(ctx, "passkey", ProviderID(a.id)); !errors.Is(err, iam.ErrNotFound) {
		t.Fatalf("identity still linked: %v", err)
	}
}

func TestLoginRejects(t *testing.T) {
	f := newFixture(t)
	a := newAuthenticator(t)
	f.enroll(t, a, "s-ana")
	try := func(params map[string]string) error {
		_, err := f.svc.Login(ctx, iam.AuthRequest{Provider: "passkey", Params: params})
		return err
	}
	begin := func() ([]byte, string) {
		opts, st, err := f.pk.BeginLogin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return opts, st
	}

	t.Run("wrong origin", func(t *testing.T) {
		opts, st := begin()
		if err := try(map[string]string{"state": st, "response": string(a.assert(opts, "https://evil.example", "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("response for another challenge", func(t *testing.T) {
		opts, _ := begin()
		_, st := begin()
		if err := try(map[string]string{"state": st, "response": string(a.assert(opts, origin, "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("user handle of another subject", func(t *testing.T) {
		opts, st := begin()
		if err := try(map[string]string{"state": st, "response": string(a.assert(opts, origin, "s-bob"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("signed by another key", func(t *testing.T) {
		opts, st := begin()
		forger := newAuthenticator(t)
		forger.id = a.id
		if err := try(map[string]string{"state": st, "response": string(forger.assert(opts, origin, "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unknown credential", func(t *testing.T) {
		opts, st := begin()
		if err := try(map[string]string{"state": st, "response": string(newAuthenticator(t).assert(opts, origin, "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("without user verification", func(t *testing.T) {
		opts, st := begin()
		a.noUV = true
		defer func() { a.noUV = false }()
		if err := try(map[string]string{"state": st, "response": string(a.assert(opts, origin, "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("cloned authenticator", func(t *testing.T) {
		if _, err := f.login(t, a, "s-ana"); err != nil { // counter now > 0 and stored
			t.Fatal(err)
		}
		a.signCount -= 2 // the clone is behind
		opts, st := begin()
		if err := try(map[string]string{"state": st, "response": string(a.assert(opts, origin, "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
		a.signCount += 10
	})
	t.Run("registration state used for login", func(t *testing.T) {
		opts, st, _ := f.pk.BeginRegistration(ctx, User{SubjectID: "s-ana", Name: "ana"})
		if err := try(map[string]string{"state": st, "response": string(a.assert(opts, origin, "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("expired state", func(t *testing.T) {
		opts, st := begin()
		f.now = f.now.Add(6 * time.Minute)
		defer func() { f.now = f.now.Add(-6 * time.Minute) }()
		if err := try(map[string]string{"state": st, "response": string(a.assert(opts, origin, "s-ana"))}); !errors.Is(err, iam.ErrInvalidCredentials) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("garbage", func(t *testing.T) {
		_, st := begin()
		for _, p := range []map[string]string{{}, {"state": "x", "response": "{}"}, {"state": st, "response": "not json"}} {
			if err := try(p); !errors.Is(err, iam.ErrInvalidCredentials) {
				t.Fatalf("%v: %v", p, err)
			}
		}
	})
}

func TestRegistrationRejects(t *testing.T) {
	f := newFixture(t)
	a := newAuthenticator(t)
	opts, st, err := f.pk.BeginRegistration(ctx, User{SubjectID: "s-ana", Name: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pk.FinishRegistration(ctx, "s-bob", st, a.register(opts, origin), ""); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("state of another subject = %v", err)
	}
	if _, err := f.pk.FinishRegistration(ctx, "s-ana", st, a.register(opts, "https://evil.example"), ""); !errors.Is(err, ErrRegistration) {
		t.Fatalf("wrong origin = %v", err)
	}
	loginOpts, loginState, _ := f.pk.BeginLogin(ctx)
	if _, err := f.pk.FinishRegistration(ctx, "s-ana", loginState, a.register(loginOpts, origin), ""); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("login state used to register = %v", err)
	}
	if _, err := f.pk.FinishRegistration(ctx, "s-ana", st, []byte("{}"), ""); !errors.Is(err, ErrRegistration) {
		t.Fatalf("garbage = %v", err)
	}
	if list, _ := f.creds.ListBySubject(ctx, "s-ana"); len(list) != 0 {
		t.Fatalf("a failed registration stored %v", list)
	}

	// A credential ID that is already registered (to anyone) is refused,
	// and nothing is linked.
	f.enroll(t, a, "s-ana")
	opts, st, _ = f.pk.BeginRegistration(ctx, User{SubjectID: "s-bob", Name: "bob"})
	if _, err := f.pk.FinishRegistration(ctx, "s-bob", st, a.register(opts, origin), ""); err == nil {
		t.Fatal("the same credential was registered for a second subject")
	}
	if _, err := f.users.ResolveIdentity(ctx, "passkey", ProviderID(a.id)); err != nil {
		t.Fatal(err)
	}
}

func TestNewValidates(t *testing.T) {
	users := memstore.NewUsers()
	good := Config{
		RPID: rpID, RPDisplayName: "x", RPOrigins: []string{origin},
		Credentials: memstore.NewPasskeys(), Identities: users, Key: make([]byte, 32),
	}
	cases := map[string]func(*Config){
		"no store":     func(c *Config) { c.Credentials = nil },
		"no links":     func(c *Config) { c.Identities = nil },
		"no RPID":      func(c *Config) { c.RPID = "" },
		"no origins":   func(c *Config) { c.RPOrigins = nil },
		"short key":    func(c *Config) { c.Key = []byte("short") },
		"long timeout": func(c *Config) { c.Timeout = time.Hour },
	}
	for name, mutate := range cases {
		cfg := good
		mutate(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if p, err := New(good); err != nil || p.Name() != "passkey" {
		t.Fatalf("good = %v, %v", p, err)
	}
}

func TestStateKeyRotation(t *testing.T) {
	legacy := []byte("a WebAuthn state key of 32 bytes")
	newKey := keyring.Key{ID: "2026-12", Secret: []byte("a rotated WebAuthn state key 32b")}
	mk := func(t *testing.T, keys []keyring.Key, key []byte) *Provider {
		t.Helper()
		p, err := New(Config{
			RPID: rpID, RPDisplayName: "x", RPOrigins: []string{origin},
			Credentials: memstore.NewPasskeys(), Identities: memstore.NewUsers(), Keys: keys, Key: key,
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	before := mk(t, nil, legacy)
	during := mk(t, []keyring.Key{newKey}, legacy)
	after := mk(t, []keyring.Key{newKey}, nil)

	_, oldState, err := before.BeginLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := during.open(oldState, kindLogin); err != nil {
		t.Fatalf("state from before the rotation: %v", err)
	}
	if _, err := after.open(oldState, kindLogin); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("legacy state after removing the legacy key: %v", err)
	}
	_, newState, _ := during.BeginLogin(ctx)
	if _, err := after.open(newState, kindLogin); err != nil {
		t.Fatalf("state sealed under the new key: %v", err)
	}
	if _, err := before.open(newState, kindLogin); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("new state opened without the new key: %v", err)
	}
	if _, err := during.open(newState, kindRegister); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("login state opened as registration state: %v", err)
	}
}

// pubKeyAlgs returns the algorithms offered in registration options.
func pubKeyAlgs(t *testing.T, options []byte) []Algorithm {
	t.Helper()
	var o struct {
		PublicKey struct {
			Params []struct {
				Alg int64 `json:"alg"`
			} `json:"pubKeyCredParams"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatal(err)
	}
	var out []Algorithm
	for _, p := range o.PublicKey.Params {
		out = append(out, Algorithm(p.Alg))
	}
	return out
}

// withPolicy rebuilds f's provider and service over the same stores with
// different algorithms, as after a configuration change.
func withPolicy(t *testing.T, f *fixture, algs []Algorithm) {
	t.Helper()
	pk, err := New(Config{
		RPID: rpID, RPDisplayName: "Example", RPOrigins: []string{origin},
		Credentials: f.creds, Identities: f.users, Key: []byte("a WebAuthn state key of 32 bytes"),
		Algorithms: algs, Now: func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	rbac, _ := policy.NewRBAC(map[string][]policy.Permission{"member": {policy.P("read", "x")}})
	svc, err := iam.New(iam.Config{Providers: []provider.AuthProvider{pk}, Users: f.users, Sessions: memstore.NewSessions(), Policy: rbac})
	if err != nil {
		t.Fatal(err)
	}
	f.pk, f.svc = pk, svc
}

func TestAlgorithmsDefaultIsUnchanged(t *testing.T) {
	f := newFixture(t)
	opts, _, err := f.pk.BeginRegistration(ctx, User{SubjectID: "s-ana", Name: "ana@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got := pubKeyAlgs(t, opts); !slices.Equal(got, classicalAlgorithms) {
		t.Fatalf("default offer = %v, want go-webauthn's default list %v", got, classicalAlgorithms)
	}
	// An RS256 passkey registers and signs in, as before.
	a := newRSAAuthenticator(t)
	f.enroll(t, a, "s-ana")
	if _, err := f.login(t, a, "s-ana"); err != nil {
		t.Fatalf("RS256 login with the default policy = %v", err)
	}
}

func TestAlgorithmsPolicy(t *testing.T) {
	noRSA := func(c *Config) { c.Algorithms = []Algorithm{EdDSA, ES256} }

	t.Run("registration offers only the listed algorithms, in order", func(t *testing.T) {
		f := newFixture(t, noRSA)
		opts, _, err := f.pk.BeginRegistration(ctx, User{SubjectID: "s-ana", Name: "ana@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		if got := pubKeyAlgs(t, opts); !slices.Equal(got, []Algorithm{EdDSA, ES256}) {
			t.Fatalf("offer = %v", got)
		}
	})

	t.Run("an RSA credential cannot register", func(t *testing.T) {
		f := newFixture(t, noRSA)
		opts, st, err := f.pk.BeginRegistration(ctx, User{SubjectID: "s-ana", Name: "ana@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		a := newRSAAuthenticator(t)
		if _, err := f.pk.FinishRegistration(ctx, "s-ana", st, a.register(opts, origin), "tpm"); !errors.Is(err, ErrRegistration) {
			t.Fatalf("RS256 registration = %v", err)
		}
		if creds, _ := f.pk.Credentials(ctx, "s-ana"); len(creds) != 0 {
			t.Fatal("refused credential was stored")
		}
	})

	t.Run("a stored RSA credential is refused at login, before its signature", func(t *testing.T) {
		f := newFixture(t) // registered under the default policy
		a := newRSAAuthenticator(t)
		f.enroll(t, a, "s-ana")
		es := newAuthenticator(t)
		f.enroll(t, es, "s-bob")

		withPolicy(t, f, []Algorithm{EdDSA, ES256})

		// A garbage signature: refusal must not depend on verifying it.
		a.rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
		_, err := f.login(t, a, "s-ana")
		if !errors.Is(err, ErrAlgorithmNotAllowed) || !errors.Is(err, provider.ErrInvalidCredentials) {
			t.Fatalf("RS256 login = %v, want ErrAlgorithmNotAllowed and ErrInvalidCredentials", err)
		}
		if _, err := f.login(t, es, "s-bob"); err != nil {
			t.Fatalf("ES256 login = %v", err)
		}
		if c, _ := f.creds.Get(ctx, a.id); !c.LastUsedAt.IsZero() {
			t.Fatal("a refused credential was recorded as used")
		}
	})

	t.Run("CredentialAlgorithm and AlgorithmAllowed", func(t *testing.T) {
		f := newFixture(t)
		rs, es := newRSAAuthenticator(t), newAuthenticator(t)
		f.enroll(t, rs, "s-ana")
		f.enroll(t, es, "s-bob")
		g := newFixture(t, noRSA)
		for id, want := range map[string]Algorithm{string(rs.id): RS256, string(es.id): ES256} {
			c, err := f.creds.Get(ctx, []byte(id))
			if err != nil {
				t.Fatal(err)
			}
			got, err := CredentialAlgorithm(c)
			if err != nil || got != want {
				t.Fatalf("CredentialAlgorithm = %v, %v; want %v", got, err, want)
			}
			if g.pk.AlgorithmAllowed(got) == got.RSA() {
				t.Fatalf("AlgorithmAllowed(%v) under no-RSA policy", got)
			}
		}
		if _, err := CredentialAlgorithm(&passkey.Credential{PublicKey: []byte{0xff}}); err == nil {
			t.Fatal("garbage key parsed")
		}
	})

	t.Run("config validation", func(t *testing.T) {
		users := memstore.NewUsers()
		base := Config{RPID: rpID, RPDisplayName: "x", RPOrigins: []string{origin}, Credentials: memstore.NewPasskeys(), Identities: users, Key: make([]byte, 32)}
		for name, algs := range map[string][]Algorithm{
			"unknown":   {Algorithm(-999)},
			"duplicate": {ES256, ES256},
			"ES256K":    {Algorithm(-47)},
		} {
			cfg := base
			cfg.Algorithms = algs
			if _, err := New(cfg); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		cfg := base
		cfg.Algorithms = RecommendedAlgorithms()
		if _, err := New(cfg); err != nil {
			t.Errorf("RecommendedAlgorithms: %v", err)
		}
		for _, a := range RecommendedAlgorithms() {
			if a.RSA() {
				t.Errorf("RecommendedAlgorithms includes %v", a)
			}
		}
	})
}
