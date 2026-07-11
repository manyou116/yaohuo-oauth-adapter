package config

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAuthorizeURL = "https://yaohuo.me/OAuth/Authorize.aspx"
	defaultTokenURL     = "https://yaohuo.me/OAuth/Token.aspx"
)

type Config struct {
	HTTPAddr            string
	AdapterClientID     string
	AdapterClientSecret string
	YaohuoClientID      string
	YaohuoClientSecret  string
	YaohuoAuthorizeURL  string
	YaohuoTokenURL      string
	AllowedRedirectURIs map[string]struct{}
	SOCKS5ProxyURL      string
	ForceTLS12          bool
	UpstreamTimeout     time.Duration
	UpstreamMaxAttempts int
	TokenTTL            time.Duration
	BrokerStateTTL      time.Duration
	BrokerCodeTTL       time.Duration
	TokenIssuer         string
	TokenAudience       string
	TokenKeys           map[string][]byte
	ActiveTokenKey      string
	ShutdownTimeout     time.Duration
	LogLevel            string
}

func Load() (Config, error) {
	cfg := Config{
		HTTPAddr:            envOrDefault("HTTP_ADDR", ":8080"),
		AdapterClientID:     strings.TrimSpace(os.Getenv("ADAPTER_CLIENT_ID")),
		AdapterClientSecret: os.Getenv("ADAPTER_CLIENT_SECRET"),
		YaohuoClientID:      strings.TrimSpace(os.Getenv("YAOHUO_CLIENT_ID")),
		YaohuoClientSecret:  os.Getenv("YAOHUO_CLIENT_SECRET"),
		YaohuoAuthorizeURL:  envOrDefault("YAOHUO_AUTHORIZE_URL", defaultAuthorizeURL),
		YaohuoTokenURL:      envOrDefault("YAOHUO_TOKEN_URL", defaultTokenURL),
		SOCKS5ProxyURL:      strings.TrimSpace(os.Getenv("SOCKS5_PROXY_URL")),
		TokenIssuer:         envOrDefault("TOKEN_ISSUER", "yaohuo-oauth-adapter"),
		TokenAudience:       envOrDefault("TOKEN_AUDIENCE", "new-api"),
		ActiveTokenKey:      strings.TrimSpace(os.Getenv("ACTIVE_TOKEN_KEY")),
		LogLevel:            strings.ToLower(envOrDefault("LOG_LEVEL", "info")),
	}

	var err error
	if cfg.AllowedRedirectURIs, err = parseRedirectURIs(os.Getenv("ALLOWED_REDIRECT_URIS")); err != nil {
		return Config{}, err
	}
	if cfg.TokenKeys, err = parseTokenKeys(os.Getenv("TOKEN_ENCRYPTION_KEYS")); err != nil {
		return Config{}, err
	}
	if cfg.UpstreamTimeout, err = parseDuration("UPSTREAM_TIMEOUT", 12*time.Second); err != nil {
		return Config{}, err
	}
	if cfg.TokenTTL, err = parseDuration("TOKEN_TTL", 5*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.BrokerStateTTL, err = parseDuration("BROKER_STATE_TTL", 5*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.BrokerCodeTTL, err = parseDuration("BROKER_CODE_TTL", 2*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.ShutdownTimeout, err = parseDuration("SHUTDOWN_TIMEOUT", 10*time.Second); err != nil {
		return Config{}, err
	}
	if cfg.UpstreamMaxAttempts, err = parseInt("UPSTREAM_MAX_ATTEMPTS", 3); err != nil {
		return Config{}, err
	}
	if cfg.ForceTLS12, err = parseBool("YAOHUO_FORCE_TLS12", true); err != nil {
		return Config{}, err
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	required := map[string]string{
		"ADAPTER_CLIENT_ID":     c.AdapterClientID,
		"ADAPTER_CLIENT_SECRET": c.AdapterClientSecret,
		"YAOHUO_CLIENT_ID":      c.YaohuoClientID,
		"YAOHUO_CLIENT_SECRET":  c.YaohuoClientSecret,
		"ACTIVE_TOKEN_KEY":      c.ActiveTokenKey,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	if len(c.AllowedRedirectURIs) == 0 {
		return errors.New("ALLOWED_REDIRECT_URIS requires at least one exact callback URL")
	}
	if _, ok := c.TokenKeys[c.ActiveTokenKey]; !ok {
		return errors.New("ACTIVE_TOKEN_KEY is not present in TOKEN_ENCRYPTION_KEYS")
	}
	for name, raw := range map[string]string{
		"YAOHUO_AUTHORIZE_URL": c.YaohuoAuthorizeURL,
		"YAOHUO_TOKEN_URL":     c.YaohuoTokenURL,
	} {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return fmt.Errorf("%s must be an absolute HTTPS URL", name)
		}
	}
	if c.SOCKS5ProxyURL != "" {
		parsed, err := url.Parse(c.SOCKS5ProxyURL)
		if err != nil || (parsed.Scheme != "socks5" && parsed.Scheme != "socks5h") || parsed.Host == "" {
			return errors.New("SOCKS5_PROXY_URL must use socks5:// or socks5h://")
		}
	}
	if c.UpstreamTimeout < time.Second || c.UpstreamTimeout > time.Minute {
		return errors.New("UPSTREAM_TIMEOUT must be between 1s and 1m")
	}
	if c.UpstreamMaxAttempts < 1 || c.UpstreamMaxAttempts > 5 {
		return errors.New("UPSTREAM_MAX_ATTEMPTS must be between 1 and 5")
	}
	if c.TokenTTL < time.Minute || c.TokenTTL > 15*time.Minute {
		return errors.New("TOKEN_TTL must be between 1m and 15m")
	}
	if c.BrokerStateTTL < time.Minute || c.BrokerStateTTL > 15*time.Minute {
		return errors.New("BROKER_STATE_TTL must be between 1m and 15m")
	}
	if c.BrokerCodeTTL < 30*time.Second || c.BrokerCodeTTL > 5*time.Minute {
		return errors.New("BROKER_CODE_TTL must be between 30s and 5m")
	}
	if c.ShutdownTimeout < time.Second || c.ShutdownTimeout > time.Minute {
		return errors.New("SHUTDOWN_TIMEOUT must be between 1s and 1m")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("LOG_LEVEL must be debug, info, warn, or error")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (c Config) AllowsRedirectURI(raw string) bool {
	_, ok := c.AllowedRedirectURIs[strings.TrimSpace(raw)]
	return ok
}

func (c Config) ConfigFingerprint() string {
	sum := sha256.Sum256([]byte(c.AdapterClientID + "\x00" + c.YaohuoClientID + "\x00" + c.ActiveTokenKey))
	return fmt.Sprintf("%x", sum[:6])
}

func envOrDefault(name string, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func parseRedirectURIs(raw string) (map[string]struct{}, error) {
	result := make(map[string]struct{})
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parsed, err := url.Parse(item)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || strings.Contains(parsed.Host, "*") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("invalid callback URL in ALLOWED_REDIRECT_URIS: %q", item)
		}
		if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
			return nil, fmt.Errorf("HTTP callback URL is only allowed for loopback hosts: %q", item)
		}
		result[item] = struct{}{}
	}
	return result, nil
}

func parseTokenKeys(raw string) (map[string][]byte, error) {
	keys := make(map[string][]byte)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
			return nil, errors.New("TOKEN_ENCRYPTION_KEYS entries must use key-id:base64-key")
		}
		keyID := strings.TrimSpace(parts[0])
		if strings.ContainsAny(keyID, ". /") {
			return nil, fmt.Errorf("invalid token key ID: %q", keyID)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
		if err != nil {
			key, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(parts[1]))
		}
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("token key %q must be 32 bytes encoded as base64", keyID)
		}
		if _, exists := keys[keyID]; exists {
			return nil, fmt.Errorf("duplicate token key ID: %q", keyID)
		}
		keys[keyID] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("TOKEN_ENCRYPTION_KEYS requires at least one key")
	}
	return keys, nil
}

func parseDuration(name string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s is invalid: %w", name, err)
	}
	return value, nil
}

func parseInt(name string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s is invalid: %w", name, err)
	}
	return value, nil
}

func parseBool(name string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s is invalid: %w", name, err)
	}
	return value, nil
}
