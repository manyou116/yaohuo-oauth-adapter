package token

import (
	"errors"
	"testing"
	"time"
)

func TestSealUnsealAndKeyRotation(t *testing.T) {
	keys := map[string][]byte{
		"old": []byte("0123456789abcdef0123456789abcdef"),
		"new": []byte("abcdef0123456789abcdef0123456789"),
	}
	sealer, err := NewSealer(keys, "new", "issuer", "audience", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	sealer.now = func() time.Time { return now }
	raw, err := sealer.Seal("123", "yaohuo_123", "昵称", 9)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := sealer.Unseal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "123" || claims.PreferredUsername != "yaohuo_123" || claims.Name != "昵称" || claims.Level != 9 {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	rotated, err := NewSealer(keys, "old", "issuer", "audience", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rotated.now = sealer.now
	if _, err := rotated.Unseal(raw); err != nil {
		t.Fatalf("rotated sealer must accept token created by retained key: %v", err)
	}
}

func TestUnsealRejectsTamperingAndExpiry(t *testing.T) {
	sealer, err := NewSealer(map[string][]byte{"v1": []byte("0123456789abcdef0123456789abcdef")}, "v1", "issuer", "audience", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	sealer.now = func() time.Time { return now }
	raw, err := sealer.Seal("123", "yaohuo_123", "Name", 1)
	if err != nil {
		t.Fatal(err)
	}
	tampered := raw[:len(raw)-1] + "A"
	if _, err := sealer.Unseal(tampered); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected tampered token to be invalid, got %v", err)
	}
	sealer.now = func() time.Time { return now.Add(time.Minute) }
	if _, err := sealer.Unseal(raw); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected expired token, got %v", err)
	}
}
