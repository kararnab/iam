package keyring_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/kararnab/iam/v2/keyring"
)

func secret(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func mustRing(t *testing.T, keys []keyring.Key, legacy []byte) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(keys, legacy)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// legacySeal is how iam sealed before keyrings (mfa_service.go, oidc
// codeflow.go, webauthn.go in v2.4.0): HMAC-SHA256(key, label) as an AES-256
// key, GCM, nonce || ciphertext.
func legacySeal(t *testing.T, key []byte, label string, plain, aad []byte) []byte {
	t.Helper()
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(label))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, a.NonceSize())
	_, _ = rand.Read(nonce)
	return a.Seal(nonce, nonce, plain, aad)
}

func TestNewValidates(t *testing.T) {
	for name, tc := range map[string]struct {
		keys   []keyring.Key
		legacy []byte
	}{
		"nothing":        {},
		"short legacy":   {legacy: make([]byte, 31)},
		"short key":      {keys: []keyring.Key{{ID: "a", Secret: make([]byte, 31)}}},
		"empty ID":       {keys: []keyring.Key{{ID: "", Secret: secret(1)}}},
		"long ID":        {keys: []keyring.Key{{ID: strings.Repeat("a", keyring.MaxIDLen+1), Secret: secret(1)}}},
		"bad ID char":    {keys: []keyring.Key{{ID: "a b", Secret: secret(1)}}},
		"duplicate ID":   {keys: []keyring.Key{{ID: "a", Secret: secret(1)}, {ID: "a", Secret: secret(2)}}},
		"non-ASCII ID":   {keys: []keyring.Key{{ID: "é", Secret: secret(1)}}},
		"slash in ID":    {keys: []keyring.Key{{ID: "2026/12", Secret: secret(1)}}},
		"newline in ID":  {keys: []keyring.Key{{ID: "a\n", Secret: secret(1)}}},
		"one bad of two": {keys: []keyring.Key{{ID: "a", Secret: secret(1)}, {ID: "b", Secret: nil}}},
	} {
		if _, err := keyring.New(tc.keys, tc.legacy); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := keyring.New([]keyring.Key{{ID: strings.Repeat("a", keyring.MaxIDLen), Secret: secret(1)}}, nil); err != nil {
		t.Errorf("longest ID: %v", err)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	r := mustRing(t, []keyring.Key{{ID: "2026-12", Secret: secret(1)}}, nil)
	sealed, err := r.Seal("label", []byte("hello"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if sealed[0] != 0x01 || int(sealed[1]) != len("2026-12") || string(sealed[2:9]) != "2026-12" {
		t.Fatalf("header = %x", sealed[:9])
	}
	plain, stale, err := r.Open("label", sealed, []byte("aad"))
	if err != nil || stale || string(plain) != "hello" {
		t.Fatalf("Open = %q, %v, %v", plain, stale, err)
	}
	again, _ := r.Seal("label", []byte("hello"), []byte("aad"))
	if bytes.Equal(sealed, again) {
		t.Fatal("two seals are identical: nonce reused")
	}
}

func TestOpenRejects(t *testing.T) {
	r := mustRing(t, []keyring.Key{{ID: "k1", Secret: secret(1)}}, nil)
	sealed, _ := r.Seal("label", []byte("hello"), []byte("aad"))

	if _, _, err := r.Open("other", sealed, []byte("aad")); !errors.Is(err, keyring.ErrOpen) {
		t.Errorf("other label: %v", err)
	}
	if _, _, err := r.Open("label", sealed, []byte("other")); !errors.Is(err, keyring.ErrOpen) {
		t.Errorf("other aad: %v", err)
	}
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 0x01
		if _, _, err := r.Open("label", bad, []byte("aad")); !errors.Is(err, keyring.ErrOpen) {
			t.Errorf("flipped byte %d: %v", i, err)
		}
	}
	for n := range len(sealed) {
		if _, _, err := r.Open("label", sealed[:n], []byte("aad")); !errors.Is(err, keyring.ErrOpen) {
			t.Errorf("truncated to %d: %v", n, err)
		}
	}
	other := mustRing(t, []keyring.Key{{ID: "k1", Secret: secret(2)}}, nil)
	if _, _, err := other.Open("label", sealed, []byte("aad")); !errors.Is(err, keyring.ErrOpen) {
		t.Errorf("same ID, other secret: %v", err)
	}
	removed := mustRing(t, []keyring.Key{{ID: "k2", Secret: secret(1)}}, nil)
	if _, _, err := removed.Open("label", sealed, []byte("aad")); !errors.Is(err, keyring.ErrOpen) {
		t.Errorf("key removed from the ring: %v", err)
	}
}

func TestRotation(t *testing.T) {
	old := mustRing(t, []keyring.Key{{ID: "old", Secret: secret(1)}}, nil)
	sealed, _ := old.Seal("label", []byte("hello"), nil)

	rotated := mustRing(t, []keyring.Key{{ID: "new", Secret: secret(2)}, {ID: "old", Secret: secret(1)}}, nil)
	plain, stale, err := rotated.Open("label", sealed, nil)
	if err != nil || !stale || string(plain) != "hello" {
		t.Fatalf("old value after rotation = %q, stale %v, %v", plain, stale, err)
	}
	resealed, _ := rotated.Seal("label", plain, nil)
	if _, stale, err := rotated.Open("label", resealed, nil); err != nil || stale {
		t.Fatalf("resealed: stale %v, %v", stale, err)
	}

	retired := mustRing(t, []keyring.Key{{ID: "new", Secret: secret(2)}}, nil)
	if _, _, err := retired.Open("label", resealed, nil); err != nil {
		t.Fatalf("resealed value after retiring old: %v", err)
	}
	if _, _, err := retired.Open("label", sealed, nil); !errors.Is(err, keyring.ErrOpen) {
		t.Fatalf("old value after retiring old: %v", err)
	}
}

func TestLegacy(t *testing.T) {
	key := secret(7)
	v240 := legacySeal(t, key, "iam-mfa-secret-v1", []byte("totp"), []byte("alice"))

	t.Run("legacy only seals and opens as before", func(t *testing.T) {
		r := mustRing(t, nil, key)
		if r.ActiveID() != "" {
			t.Fatalf("ActiveID = %q", r.ActiveID())
		}
		plain, stale, err := r.Open("iam-mfa-secret-v1", v240, []byte("alice"))
		if err != nil || stale || string(plain) != "totp" {
			t.Fatalf("v2.4.0 value = %q, stale %v, %v", plain, stale, err)
		}
		sealed, _ := r.Seal("iam-mfa-secret-v1", []byte("totp"), []byte("alice"))
		if len(sealed) != len(v240) {
			t.Fatalf("legacy seal is %d bytes, v2.4.0 was %d", len(sealed), len(v240))
		}
		// Readable by the v2.4.0 code path: nonce || ciphertext.
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("iam-mfa-secret-v1"))
		block, _ := aes.NewCipher(mac.Sum(nil))
		a, _ := cipher.NewGCM(block)
		if got, err := a.Open(nil, sealed[:12], sealed[12:], []byte("alice")); err != nil || string(got) != "totp" {
			t.Fatalf("v2.4.0 cannot read a legacy-only seal: %q, %v", got, err)
		}
	})

	t.Run("keyed ring still opens legacy values, as stale", func(t *testing.T) {
		r := mustRing(t, []keyring.Key{{ID: "2026-12", Secret: secret(8)}}, key)
		plain, stale, err := r.Open("iam-mfa-secret-v1", v240, []byte("alice"))
		if err != nil || !stale || string(plain) != "totp" {
			t.Fatalf("v2.4.0 value = %q, stale %v, %v", plain, stale, err)
		}
		sealed, _ := r.Seal("iam-mfa-secret-v1", plain, []byte("alice"))
		if sealed[0] != 0x01 {
			t.Fatal("a keyed ring sealed in the legacy format")
		}
		if _, stale, err := r.Open("iam-mfa-secret-v1", sealed, []byte("alice")); err != nil || stale {
			t.Fatalf("resealed: stale %v, %v", stale, err)
		}
	})

	t.Run("legacy value whose nonce looks like a keyed header", func(t *testing.T) {
		r := mustRing(t, []keyring.Key{{ID: "k", Secret: secret(8)}}, key)
		// A legacy value whose random nonce starts 0x01 0x01 'k' parses as
		// keyed under "k". That reading fails authentication, and the legacy
		// reading must still win. Seal one with that nonce on purpose.
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("label"))
		block, _ := aes.NewCipher(mac.Sum(nil))
		a, _ := cipher.NewGCM(block)
		nonce := append([]byte{0x01, 0x01, 'k'}, make([]byte, 9)...)
		v := a.Seal(bytes.Clone(nonce), nonce, []byte("x"), nil)
		plain, stale, err := r.Open("label", v, nil)
		if err != nil || !stale || string(plain) != "x" {
			t.Fatalf("Open = %q, stale %v, %v", plain, stale, err)
		}
	})

	t.Run("legacy key removed", func(t *testing.T) {
		r := mustRing(t, []keyring.Key{{ID: "2026-12", Secret: secret(8)}}, nil)
		if _, _, err := r.Open("iam-mfa-secret-v1", v240, []byte("alice")); !errors.Is(err, keyring.ErrOpen) {
			t.Fatalf("v2.4.0 value without the legacy key: %v", err)
		}
	})
}

func TestEmptyLegacyMeansNone(t *testing.T) {
	r := mustRing(t, []keyring.Key{{ID: "a", Secret: secret(1)}}, []byte{})
	if got := r.Secrets(); len(got) != 1 {
		t.Fatalf("an empty legacy key was kept: %d secrets", len(got))
	}
	if _, err := keyring.New(nil, []byte{}); err == nil {
		t.Fatal("no keys and an empty legacy key accepted")
	}
}

func TestSecrets(t *testing.T) {
	r := mustRing(t, []keyring.Key{{ID: "a", Secret: secret(1)}, {ID: "b", Secret: secret(2)}}, secret(3))
	got := r.Secrets()
	if len(got) != 3 || got[0][0] != 1 || got[1][0] != 2 || got[2][0] != 3 {
		t.Fatalf("Secrets = %x", got)
	}
	if r.ActiveID() != "a" {
		t.Fatalf("ActiveID = %q", r.ActiveID())
	}
}

func TestNewCopiesSecrets(t *testing.T) {
	s := secret(1)
	r := mustRing(t, []keyring.Key{{ID: "a", Secret: s}}, nil)
	sealed, _ := r.Seal("label", []byte("x"), nil)
	s[0] ^= 0xff
	if _, _, err := r.Open("label", sealed, nil); err != nil {
		t.Fatalf("the ring kept a reference to the caller's slice: %v", err)
	}
}

func TestTags(t *testing.T) {
	legacyOnly := mustRing(t, nil, secret(1))
	if _, ok := legacyOnly.Tag("label", []byte("x")); ok {
		t.Fatal("a legacy-only ring produced a tag")
	}
	if got := legacyOnly.Tags("label", []byte("x")); len(got) != 0 {
		t.Fatalf("legacy-only Tags = %d", len(got))
	}

	old := mustRing(t, []keyring.Key{{ID: "old", Secret: secret(1)}}, nil)
	rotated := mustRing(t, []keyring.Key{{ID: "new", Secret: secret(2)}, {ID: "old", Secret: secret(1)}}, nil)

	tag, ok := old.Tag("label", []byte("code"))
	if !ok || keyring.TagKeyID(tag) != "old" || len(tag) != 2+3+32 {
		t.Fatalf("tag = %x", tag)
	}
	again, _ := old.Tag("label", []byte("code"))
	if !bytes.Equal(tag, again) {
		t.Fatal("tags are not deterministic")
	}
	cands := rotated.Tags("label", []byte("code"))
	if len(cands) != 2 || keyring.TagKeyID(cands[0]) != "new" || !bytes.Equal(cands[1], tag) {
		t.Fatalf("rotated candidates = %x", cands)
	}
	for name, other := range map[string][]byte{
		"other msg":   mustTag(t, old, "label", "code2"),
		"other label": mustTag(t, old, "label2", "code"),
	} {
		if bytes.Equal(other, tag) {
			t.Errorf("%s gives the same tag", name)
		}
	}
	sameIDOtherSecret := mustRing(t, []keyring.Key{{ID: "old", Secret: secret(3)}}, nil)
	if bytes.Equal(mustTag(t, sameIDOtherSecret, "label", "code"), tag) {
		t.Fatal("tag does not depend on the secret")
	}
	// A tag must not be computable as a seal-key derivative: the label
	// domain-separates them, and a seal of the same input differs.
	sealed, _ := old.Seal("label", []byte("code"), nil)
	if bytes.Contains(sealed, tag[5:]) {
		t.Fatal("tag bytes appear in a seal")
	}

	for name, notTag := range map[string][]byte{
		"legacy sha256": bytes.Repeat([]byte{0x01}, 32),
		"empty":         nil,
		"short":         {0x01, 0x03, 'o', 'l', 'd'},
		"bad id":        append([]byte{0x01, 0x01, ' '}, make([]byte, 32)...),
		"wrong version": append([]byte{0x02, 0x03, 'o', 'l', 'd'}, make([]byte, 32)...),
	} {
		if id := keyring.TagKeyID(notTag); id != "" {
			t.Errorf("%s parsed as a tag for %q", name, id)
		}
	}
}

func mustTag(t *testing.T, r *keyring.Ring, label, msg string) []byte {
	t.Helper()
	tag, ok := r.Tag(label, []byte(msg))
	if !ok {
		t.Fatal("no tag")
	}
	return tag
}
