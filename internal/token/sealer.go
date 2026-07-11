package token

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

const tokenVersion = "v1"

var (
	ErrInvalidToken = errors.New("invalid access token")
	ErrExpiredToken = errors.New("access token expired")
)

type Claims struct {
	Issuer            string `json:"iss"`
	Audience          string `json:"aud"`
	Subject           string `json:"sub"`
	PreferredUsername string `json:"preferred_username"`
	Name              string `json:"name"`
	Level             int    `json:"level,omitempty"`
	IssuedAt          int64  `json:"iat"`
	ExpiresAt         int64  `json:"exp"`
}

type Sealer struct {
	keys      map[string][]byte
	activeKey string
	issuer    string
	audience  string
	ttl       time.Duration
	now       func() time.Time
}

func NewSealer(keys map[string][]byte, activeKey string, issuer string, audience string, ttl time.Duration) (*Sealer, error) {
	if len(keys) == 0 || len(keys[activeKey]) != 32 {
		return nil, errors.New("active 32-byte encryption key is required")
	}
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(audience) == "" {
		return nil, errors.New("token issuer and audience are required")
	}
	if ttl <= 0 {
		return nil, errors.New("token TTL must be positive")
	}
	copied := make(map[string][]byte, len(keys))
	for keyID, key := range keys {
		if len(key) != 32 {
			return nil, fmt.Errorf("token key %q must be 32 bytes", keyID)
		}
		copied[keyID] = append([]byte(nil), key...)
	}
	return &Sealer{
		keys:      copied,
		activeKey: activeKey,
		issuer:    issuer,
		audience:  audience,
		ttl:       ttl,
		now:       time.Now,
	}, nil
}

func (s *Sealer) Seal(subject string, username string, name string, level int) (string, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", errors.New("token subject is required")
	}
	now := s.now().UTC()
	claims := Claims{
		Issuer:            s.issuer,
		Audience:          s.audience,
		Subject:           subject,
		PreferredUsername: strings.TrimSpace(username),
		Name:              strings.TrimSpace(name),
		Level:             level,
		IssuedAt:          now.Unix(),
		ExpiresAt:         now.Add(s.ttl).Unix(),
	}
	plaintext, err := json.Marshal(claims)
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
	sealed := aead.Seal(nil, nonce, plaintext, associatedData(s.activeKey))
	payload := append(nonce, sealed...)
	return strings.Join([]string{tokenVersion, s.activeKey, base64.RawURLEncoding.EncodeToString(payload)}, "."), nil
}

func (s *Sealer) Unseal(raw string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] != tokenVersion {
		return Claims{}, ErrInvalidToken
	}
	key := s.keys[parts[1]]
	if len(key) != 32 {
		return Claims{}, ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	aead, err := newAEAD(key)
	if err != nil || len(payload) <= aead.NonceSize() {
		return Claims{}, ErrInvalidToken
	}
	plaintext, err := aead.Open(nil, payload[:aead.NonceSize()], payload[aead.NonceSize():], associatedData(parts[1]))
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(plaintext, &claims); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if claims.Issuer != s.issuer || claims.Audience != s.audience || strings.TrimSpace(claims.Subject) == "" || claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt {
		return Claims{}, ErrInvalidToken
	}
	now := s.now().UTC().Unix()
	if now >= claims.ExpiresAt {
		return Claims{}, ErrExpiredToken
	}
	if claims.IssuedAt > now+30 {
		return Claims{}, ErrInvalidToken
	}
	return claims, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func associatedData(keyID string) []byte {
	return []byte(tokenVersion + ":" + keyID + ":yaohuo-oauth-adapter")
}
