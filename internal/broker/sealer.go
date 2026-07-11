package broker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const envelopeVersion = "b1"

var (
	ErrInvalidEnvelope = errors.New("invalid OAuth broker envelope")
	ErrExpiredEnvelope = errors.New("expired OAuth broker envelope")
)

type State struct {
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	State       string `json:"state"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
}

type Code struct {
	ClientID     string `json:"client_id"`
	RedirectURI  string `json:"redirect_uri"`
	UpstreamCode string `json:"upstream_code"`
	IssuedAt     int64  `json:"iat"`
	ExpiresAt    int64  `json:"exp"`
}

type Sealer struct {
	keys      map[string][]byte
	activeKey string
	stateTTL  time.Duration
	codeTTL   time.Duration
	now       func() time.Time
}

func NewSealer(keys map[string][]byte, activeKey string, stateTTL time.Duration, codeTTL time.Duration) (*Sealer, error) {
	if len(keys) == 0 || len(keys[activeKey]) != 32 {
		return nil, errors.New("active 32-byte encryption key is required")
	}
	if stateTTL <= 0 || codeTTL <= 0 {
		return nil, errors.New("broker state and code TTLs must be positive")
	}
	copied := make(map[string][]byte, len(keys))
	for keyID, key := range keys {
		if len(key) != 32 {
			return nil, fmt.Errorf("broker key %q must be 32 bytes", keyID)
		}
		copied[keyID] = append([]byte(nil), key...)
	}
	return &Sealer{keys: copied, activeKey: activeKey, stateTTL: stateTTL, codeTTL: codeTTL, now: time.Now}, nil
}

func (s *Sealer) SealState(clientID string, redirectURI string, state string) (string, error) {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(redirectURI) == "" || strings.TrimSpace(state) == "" {
		return "", errors.New("broker state requires client, redirect URI, and state")
	}
	now := s.now().UTC()
	return s.seal("state", State{
		ClientID:    clientID,
		RedirectURI: redirectURI,
		State:       state,
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(s.stateTTL).Unix(),
	})
}

func (s *Sealer) UnsealState(raw string) (State, error) {
	var value State
	if err := s.unseal("state", raw, &value); err != nil {
		return State{}, err
	}
	if strings.TrimSpace(value.ClientID) == "" || strings.TrimSpace(value.RedirectURI) == "" || strings.TrimSpace(value.State) == "" {
		return State{}, ErrInvalidEnvelope
	}
	return value, nil
}

func (s *Sealer) SealCode(clientID string, redirectURI string, upstreamCode string) (string, error) {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(redirectURI) == "" || strings.TrimSpace(upstreamCode) == "" {
		return "", errors.New("broker code requires client, redirect URI, and upstream code")
	}
	now := s.now().UTC()
	return s.seal("code", Code{
		ClientID:     clientID,
		RedirectURI:  redirectURI,
		UpstreamCode: upstreamCode,
		IssuedAt:     now.Unix(),
		ExpiresAt:    now.Add(s.codeTTL).Unix(),
	})
}

func (s *Sealer) UnsealCode(raw string) (Code, error) {
	var value Code
	if err := s.unseal("code", raw, &value); err != nil {
		return Code{}, err
	}
	if strings.TrimSpace(value.ClientID) == "" || strings.TrimSpace(value.RedirectURI) == "" || strings.TrimSpace(value.UpstreamCode) == "" {
		return Code{}, ErrInvalidEnvelope
	}
	return value, nil
}

func (s *Sealer) seal(purpose string, value any) (string, error) {
	plaintext, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	aead, err := newAEAD(s.keys[s.activeKey])
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, plaintext, associatedData(purpose, s.activeKey))
	payload := append(nonce, sealed...)
	return strings.Join([]string{envelopeVersion, purpose, s.activeKey, base64.RawURLEncoding.EncodeToString(payload)}, "."), nil
}

func (s *Sealer) unseal(purpose string, raw string, value any) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 4 || parts[0] != envelopeVersion || parts[1] != purpose {
		return ErrInvalidEnvelope
	}
	key := s.keys[parts[2]]
	if len(key) != 32 {
		return ErrInvalidEnvelope
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return ErrInvalidEnvelope
	}
	aead, err := newAEAD(key)
	if err != nil || len(payload) <= aead.NonceSize() {
		return ErrInvalidEnvelope
	}
	plaintext, err := aead.Open(nil, payload[:aead.NonceSize()], payload[aead.NonceSize():], associatedData(purpose, parts[2]))
	if err != nil {
		return ErrInvalidEnvelope
	}
	if err := json.Unmarshal(plaintext, value); err != nil {
		return ErrInvalidEnvelope
	}
	issuedAt, expiresAt := envelopeTimes(value)
	now := s.now().UTC().Unix()
	if issuedAt <= 0 || expiresAt <= issuedAt || issuedAt > now+30 {
		return ErrInvalidEnvelope
	}
	if now >= expiresAt {
		return ErrExpiredEnvelope
	}
	return nil
}

func envelopeTimes(value any) (int64, int64) {
	switch claims := value.(type) {
	case *State:
		return claims.IssuedAt, claims.ExpiresAt
	case *Code:
		return claims.IssuedAt, claims.ExpiresAt
	default:
		return 0, 0
	}
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func associatedData(purpose string, keyID string) []byte {
	return []byte(envelopeVersion + ":" + purpose + ":" + keyID + ":yaohuo-oauth-adapter")
}
