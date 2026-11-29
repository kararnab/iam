package keys

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMemoryProvider(t *testing.T) {
	k := func(id string) Key { return Key{ID: id, Alg: HS256} }

	tests := []struct {
		name      string
		rotate    []string
		prune     int // -1 = no prune
		wantErr   bool
		wantIDs   []string
		wantFound string
	}{
		{"initial", nil, -1, false, []string{"a"}, "a"},
		{"rotate keeps old", []string{"b"}, -1, false, []string{"b", "a"}, "a"},
		{"prune to one old", []string{"b", "c"}, 1, false, []string{"c", "b"}, "b"},
		{"prune all old", []string{"b"}, 0, false, []string{"b"}, "b"},
		{"duplicate of active", []string{"a"}, -1, true, []string{"a"}, "a"},
		{"duplicate of old", []string{"b", "a"}, -1, true, []string{"b", "a"}, "a"},
		{"empty id", []string{""}, -1, true, []string{"a"}, "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := NewMemoryProvider(k("a"))
			var err error
			for _, id := range tt.rotate {
				if e := p.Rotate(k(id)); e != nil {
					err = e
				}
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("Rotate err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.prune >= 0 {
				p.Prune(tt.prune)
			}
			got := p.VerificationKeys()
			if len(got) != len(tt.wantIDs) {
				t.Fatalf("keys = %v, want %v", got, tt.wantIDs)
			}
			for i, id := range tt.wantIDs {
				if got[i].ID != id {
					t.Fatalf("keys[%d] = %q, want %q", i, got[i].ID, id)
				}
			}
			if p.ActiveKey().ID != tt.wantIDs[0] {
				t.Fatalf("active = %q", p.ActiveKey().ID)
			}
			if _, ok := Find(p, tt.wantFound); !ok {
				t.Fatalf("Find(%q) failed", tt.wantFound)
			}
			if _, ok := Find(p, "missing"); ok {
				t.Fatal("Find found a missing key")
			}
		})
	}
}

func TestMemoryProviderRevoke(t *testing.T) {
	p := NewMemoryProvider(Key{ID: "a", Alg: HS256})
	_ = p.Rotate(Key{ID: "b", Alg: HS256})
	_ = p.Rotate(Key{ID: "c", Alg: HS256}) // active c; old b, a

	if err := p.Revoke("c"); err == nil {
		t.Fatal("revoked the active key")
	}
	if err := p.Revoke("nope"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown ID = %v", err)
	}
	if err := p.Revoke("b"); err != nil {
		t.Fatal(err)
	}
	if _, ok := Find(p, "b"); ok {
		t.Fatal("revoked key still found")
	}
	var ids []string
	for _, k := range p.VerificationKeys() {
		ids = append(ids, k.ID)
	}
	if strings.Join(ids, ",") != "c,a" {
		t.Fatalf("keys after revoke = %v", ids)
	}
	if err := p.Revoke("b"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("second revoke = %v", err)
	}
}

func TestRetiredAt(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	if (Key{}).RetiredAt(t0) {
		t.Fatal("zero NotAfter retired")
	}
	k := Key{NotAfter: t0}
	if k.RetiredAt(t0.Add(-time.Nanosecond)) || !k.RetiredAt(t0) || !k.RetiredAt(t0.Add(time.Hour)) {
		t.Fatal("RetiredAt boundary")
	}
}
