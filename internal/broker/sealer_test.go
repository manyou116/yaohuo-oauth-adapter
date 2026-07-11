package broker

import (
	"errors"
	"testing"
	"time"
)

func TestSealerKeepsStateAndCodePurposeSeparated(t *testing.T) {
	sealer, err := NewSealer(map[string][]byte{"v1": []byte("0123456789abcdef0123456789abcdef")}, "v1", 5*time.Minute, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	sealer.now = func() time.Time { return now }

	state, err := sealer.SealState("client", "https://example.com/oauth/yaohuo", "csrf")
	if err != nil {
		t.Fatal(err)
	}
	stateClaims, err := sealer.UnsealState(state)
	if err != nil || stateClaims.State != "csrf" || stateClaims.RedirectURI != "https://example.com/oauth/yaohuo" {
		t.Fatalf("unexpected state round trip: claims=%+v err=%v", stateClaims, err)
	}
	if _, err := sealer.UnsealCode(state); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("state was accepted as code: %v", err)
	}

	code, err := sealer.SealCode("client", stateClaims.RedirectURI, "upstream-code")
	if err != nil {
		t.Fatal(err)
	}
	codeClaims, err := sealer.UnsealCode(code)
	if err != nil || codeClaims.UpstreamCode != "upstream-code" {
		t.Fatalf("unexpected code round trip: claims=%+v err=%v", codeClaims, err)
	}

	sealer.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, err := sealer.UnsealCode(code); !errors.Is(err, ErrExpiredEnvelope) {
		t.Fatalf("expired code was accepted: %v", err)
	}
}
