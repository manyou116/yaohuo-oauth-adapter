package config

import (
	"encoding/base64"
	"testing"
)

func TestLoadAcceptsAuthenticatedSOCKS5Proxy(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	t.Setenv("ADAPTER_CLIENT_ID", "adapter")
	t.Setenv("ADAPTER_CLIENT_SECRET", "adapter-secret")
	t.Setenv("YAOHUO_CLIENT_ID", "upstream")
	t.Setenv("YAOHUO_CLIENT_SECRET", "upstream-secret")
	t.Setenv("ALLOWED_REDIRECT_URIS", "https://example.com/oauth/yaohuo")
	t.Setenv("TOKEN_ENCRYPTION_KEYS", "v1:"+key)
	t.Setenv("ACTIVE_TOKEN_KEY", "v1")
	t.Setenv("SOCKS5_PROXY_URL", "socks5h://user:password@127.0.0.1:7890")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SOCKS5ProxyURL == "" || !cfg.AllowsRedirectURI("https://example.com/oauth/yaohuo") {
		t.Fatalf("unexpected configuration: %+v", cfg)
	}
}

func TestLoadRejectsHTTPProxyAndWildcardCallback(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	t.Setenv("ADAPTER_CLIENT_ID", "adapter")
	t.Setenv("ADAPTER_CLIENT_SECRET", "adapter-secret")
	t.Setenv("YAOHUO_CLIENT_ID", "upstream")
	t.Setenv("YAOHUO_CLIENT_SECRET", "upstream-secret")
	t.Setenv("TOKEN_ENCRYPTION_KEYS", "v1:"+key)
	t.Setenv("ACTIVE_TOKEN_KEY", "v1")
	t.Setenv("ALLOWED_REDIRECT_URIS", "https://*.example.com/oauth/yaohuo")
	t.Setenv("SOCKS5_PROXY_URL", "http://127.0.0.1:7890")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid proxy or callback to be rejected")
	}
}
