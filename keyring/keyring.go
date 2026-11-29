// Package keyring seals small values (TOTP secrets, sign-in state, ceremony
// state) under a set of rotatable keys.
//
// A Ring holds keys with IDs; the first one seals, and every one opens.
// Sealed values name the key that sealed them, so adding a new key at the
// front starts using it at once, values sealed under older keys keep
// opening, and an older key can be removed once nothing it sealed is still
// needed:
//
//	ring, _ := keyring.New([]keyring.Key{
//	    {ID: "2026-12", Secret: newKey}, // seals
//	    {ID: "2026-06", Secret: oldKey}, // still opens
//	}, nil)
//
// Each purpose gets its own key, derived as HMAC-SHA256(secret, label), and
// values are sealed with AES-256-GCM. A value sealed for one label never
// opens under another.
//
// # Legacy values
//
// Before keyrings, iam sealed with a single key and no key ID: the 12-byte
// nonce followed by the ciphertext, under the same derivation. Pass that key
// as legacy to New to keep opening those values. A ring with no keys seals
// in the legacy format too, so configuring only the legacy key behaves
// exactly as earlier releases did.
package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

// MinSecretSize is the minimum key length (256 bits).
const MinSecretSize = 32

// MaxIDLen is the longest key ID.
const MaxIDLen = 64

// version is the first byte of a value sealed under a keyed (non-legacy) key.
const version = 0x01

// ErrOpen is returned when a value cannot be opened: it is malformed, was
// sealed under a key the ring does not hold, for another label or
// associated data, or has been tampered with.
var ErrOpen = errors.New("keyring: cannot open sealed value")

// Key is one key of a Ring.
type Key struct {
	// ID names the key inside sealed values. It is not secret. 1 to
	// MaxIDLen characters from A-Z, a-z, 0-9, '.', '_' and '-', unique
	// within a ring. A date ("2026-12") works well.
	ID string

	// Secret is the key material: at least MinSecretSize random bytes.
	Secret []byte
}

// Ring seals and opens values. It is safe for concurrent use and immutable:
// to rotate, build a new Ring.
type Ring struct {
	keys   []Key
	legacy []byte
}

// New returns a ring. keys[0], if any, seals; with no keys, legacy seals in
// the legacy format. At least one of keys and legacy is required; an empty
// legacy key means none.
func New(keys []Key, legacy []byte) (*Ring, error) {
	if len(legacy) == 0 {
		legacy = nil
	}
	if len(keys) == 0 && legacy == nil {
		return nil, errors.New("keyring: at least one key is required")
	}
	if legacy != nil && len(legacy) < MinSecretSize {
		return nil, fmt.Errorf("keyring: the legacy key must be at least %d bytes", MinSecretSize)
	}
	seen := make(map[string]bool, len(keys))
	r := &Ring{legacy: slices.Clone(legacy)}
	for _, k := range keys {
		if !validID(k.ID) {
			return nil, fmt.Errorf("keyring: key ID %q must be 1 to %d characters from A-Z, a-z, 0-9, '.', '_', '-'", k.ID, MaxIDLen)
		}
		if seen[k.ID] {
			return nil, fmt.Errorf("keyring: duplicate key ID %q", k.ID)
		}
		seen[k.ID] = true
		if len(k.Secret) < MinSecretSize {
			return nil, fmt.Errorf("keyring: key %q must be at least %d bytes", k.ID, MinSecretSize)
		}
		r.keys = append(r.keys, Key{ID: k.ID, Secret: slices.Clone(k.Secret)})
	}
	return r, nil
}

func validID(id string) bool {
	if id == "" || len(id) > MaxIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !isIDChar(id[i]) {
			return false
		}
	}
	return true
}

func isIDChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-'
}

// ActiveID returns the ID of the key that seals, or "" when the ring seals
// with the legacy key.
func (r *Ring) ActiveID() string {
	if len(r.keys) == 0 {
		return ""
	}
	return r.keys[0].ID
}

// Secrets returns every key's secret, the sealing one first and the legacy
// key last, for uses that are not sealing (an HMAC checked against each).
// The slices must not be modified.
func (r *Ring) Secrets() [][]byte {
	out := make([][]byte, 0, len(r.keys)+1)
	for _, k := range r.keys {
		out = append(out, k.Secret)
	}
	if r.legacy != nil {
		out = append(out, r.legacy)
	}
	return out
}

func aead(secret []byte, label string) (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(label))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts and authenticates plain, bound to label and aad, under the
// active key.
func (r *Ring) Seal(label string, plain, aad []byte) ([]byte, error) {
	if len(r.keys) == 0 {
		a, err := aead(r.legacy, label)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, a.NonceSize())
		_, _ = rand.Read(nonce) // never fails (crypto/rand, Go 1.24+)
		return a.Seal(nonce, nonce, plain, aad), nil
	}
	k := r.keys[0]
	a, err := aead(k.Secret, label)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+len(k.ID)+a.NonceSize()+len(plain)+a.Overhead())
	out = append(out, version, byte(len(k.ID))) //nolint:gosec // G115: New caps IDs at MaxIDLen (64)
	out = append(out, k.ID...)
	nonce := make([]byte, a.NonceSize())
	_, _ = rand.Read(nonce)
	out = append(out, nonce...)
	return a.Seal(out, nonce, plain, aad), nil
}

// Open returns the plaintext of a value sealed by Seal for the same label
// and aad. stale reports that the value was not sealed under the active key
// (an older key, or the legacy key while keyed keys exist): seal it again to
// move it to the active key.
func (r *Ring) Open(label string, sealed, aad []byte) (plain []byte, stale bool, err error) {
	if k, rest, ok := r.keyed(sealed); ok {
		if a, err := aead(k.Secret, label); err == nil && len(rest) >= a.NonceSize() {
			n := a.NonceSize()
			if plain, err := a.Open(nil, rest[:n], rest[n:], aad); err == nil {
				return plain, k.ID != r.keys[0].ID, nil
			}
		}
	}
	// A legacy value starts with a random nonce, so it can look like a keyed
	// value by chance; it is tried whenever the keyed reading fails.
	if r.legacy != nil {
		a, err := aead(r.legacy, label)
		if err != nil {
			return nil, false, err
		}
		n := a.NonceSize()
		if len(sealed) >= n {
			if plain, err := a.Open(nil, sealed[:n], sealed[n:], aad); err == nil {
				return plain, len(r.keys) > 0, nil
			}
		}
	}
	return nil, false, ErrOpen
}

// keyed parses a keyed value's header and finds its key.
func (r *Ring) keyed(sealed []byte) (Key, []byte, bool) {
	if len(sealed) < 2 || sealed[0] != version {
		return Key{}, nil, false
	}
	n := int(sealed[1])
	if n == 0 || len(sealed) < 2+n {
		return Key{}, nil, false
	}
	id := string(sealed[2 : 2+n])
	for _, k := range r.keys {
		if k.ID == id {
			return k, sealed[2+n:], true
		}
	}
	return Key{}, nil, false
}

// Tag returns a keyed tag of msg under the active key, naming that key:
// 0x01 | len(id) | id | HMAC-SHA256(HMAC-SHA256(secret, label), msg). Use it
// to store a value that is checked but never read back (a recovery code), so
// that a copy of the store alone cannot be brute-forced. ok is false for a
// ring with no keyed keys (legacy only); the caller keeps its legacy scheme.
func (r *Ring) Tag(label string, msg []byte) (tag []byte, ok bool) {
	if len(r.keys) == 0 {
		return nil, false
	}
	return tagWith(r.keys[0], label, msg), true
}

// Tags returns msg's tag under every keyed key, the active one first: the
// candidates to look up when checking a value Tag stored under any of them.
func (r *Ring) Tags(label string, msg []byte) [][]byte {
	out := make([][]byte, 0, len(r.keys))
	for _, k := range r.keys {
		out = append(out, tagWith(k, label, msg))
	}
	return out
}

func tagWith(k Key, label string, msg []byte) []byte {
	sub := hmac.New(sha256.New, k.Secret)
	sub.Write([]byte(label))
	m := hmac.New(sha256.New, sub.Sum(nil))
	m.Write(msg)
	out := make([]byte, 0, 2+len(k.ID)+sha256.Size)
	out = append(out, version, byte(len(k.ID))) //nolint:gosec // G115: New caps IDs at MaxIDLen (64)
	out = append(out, k.ID...)
	return m.Sum(out)
}

// TagKeyID returns the ID of the key a Tag names, or "" when tag is not a
// Tag (for example a legacy 32-byte hash).
func TagKeyID(tag []byte) string {
	if len(tag) < 2 || tag[0] != version {
		return ""
	}
	n := int(tag[1])
	if n == 0 || len(tag) != 2+n+sha256.Size || !validID(string(tag[2:2+n])) {
		return ""
	}
	return string(tag[2 : 2+n])
}
