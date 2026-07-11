package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"yaohuo-oauth-adapter/internal/broker"
	"yaohuo-oauth-adapter/internal/config"
	adaptertoken "yaohuo-oauth-adapter/internal/token"
	"yaohuo-oauth-adapter/internal/yaohuo"
)

type fakeExchanger struct {
	profile  yaohuo.Profile
	err      error
	code     string
	redirect string
}

func (f *fakeExchanger) Exchange(_ context.Context, code string, redirectURI string) (yaohuo.Profile, error) {
	f.code = code
	f.redirect = redirectURI
	return f.profile, f.err
}

func newTestHandler(t *testing.T, exchanger *fakeExchanger) *Handler {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	sealer, err := adaptertoken.NewSealer(map[string][]byte{"v1": key}, "v1", "issuer", "audience", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	brokerSealer, err := broker.NewSealer(map[string][]byte{"v1": key}, "v1", 5*time.Minute, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		AdapterClientID:     "adapter-client",
		AdapterClientSecret: "adapter-secret",
		YaohuoClientID:      "upstream-client",
		YaohuoAuthorizeURL:  "https://yaohuo.me/OAuth/Authorize.aspx",
		AllowedRedirectURIs: map[string]struct{}{"https://example.com/oauth/yaohuo": {}, "https://canonical.example.com/oauth/yaohuo": {}},
		TokenTTL:            5 * time.Minute,
		ActiveTokenKey:      "v1",
		TokenKeys:           map[string][]byte{"v1": key},
	}
	handler, err := NewHandler(cfg, exchanger, sealer, brokerSealer, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func TestOAuthFacadeEndToEnd(t *testing.T) {
	exchanger := &fakeExchanger{profile: yaohuo.Profile{UserID: "123", Nickname: "妖火用户", Level: 8}}
	handler := newTestHandler(t, exchanger)

	authorizeURL := "/oauth/authorize?response_type=code&client_id=adapter-client&redirect_uri=" + url.QueryEscape("https://example.com/oauth/yaohuo") + "&scope=profile&state=csrf-state"
	authorizeResponse := httptest.NewRecorder()
	handler.ServeHTTP(authorizeResponse, httptest.NewRequest(http.MethodGet, authorizeURL, nil))
	if authorizeResponse.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, body=%s", authorizeResponse.Code, authorizeResponse.Body.String())
	}
	location, err := url.Parse(authorizeResponse.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Query().Get("client_id") != "upstream-client" || location.Query().Get("redirect_uri") != "https://example.com/oauth/yaohuo" || location.Query().Get("state") == "csrf-state" {
		t.Fatalf("unexpected upstream authorization URL: %s", location.String())
	}
	callbackURL := relayCallbackPath + "?code=" + url.QueryEscape("upstream-code") + "&state=" + url.QueryEscape(location.Query().Get("state"))
	callbackResponse := httptest.NewRecorder()
	handler.ServeHTTP(callbackResponse, httptest.NewRequest(http.MethodGet, callbackURL, nil))
	if callbackResponse.Code != http.StatusFound {
		t.Fatalf("callback status = %d, body=%s", callbackResponse.Code, callbackResponse.Body.String())
	}
	callbackLocation, err := url.Parse(callbackResponse.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if callbackLocation.Scheme+"://"+callbackLocation.Host+callbackLocation.Path != "https://example.com/oauth/yaohuo" || callbackLocation.Query().Get("state") != "csrf-state" || callbackLocation.Query().Get("code") == "" || callbackLocation.Query().Get("adapter_relay") != "1" {
		t.Fatalf("unexpected client callback URL: %s", callbackLocation.String())
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {callbackLocation.Query().Get("code")},
		"redirect_uri":  {"https://canonical.example.com/oauth/yaohuo"},
		"client_id":     {"adapter-client"},
		"client_secret": {"adapter-secret"},
	}
	tokenResponse := httptest.NewRecorder()
	tokenRequest := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	tokenRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(tokenResponse, tokenRequest)
	if tokenResponse.Code != http.StatusOK {
		t.Fatalf("token status = %d, body=%s", tokenResponse.Code, tokenResponse.Body.String())
	}
	var tokenBody struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokenResponse.Body.Bytes(), &tokenBody); err != nil {
		t.Fatal(err)
	}
	if tokenBody.AccessToken == "" || exchanger.code != "upstream-code" || exchanger.redirect != "https://example.com/oauth/yaohuo" {
		t.Fatalf("token exchange was not forwarded correctly: %+v", tokenBody)
	}

	userInfoResponse := httptest.NewRecorder()
	userInfoRequest := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	userInfoRequest.Header.Set("Authorization", "Bearer "+tokenBody.AccessToken)
	handler.ServeHTTP(userInfoResponse, userInfoRequest)
	if userInfoResponse.Code != http.StatusOK {
		t.Fatalf("userinfo status = %d, body=%s", userInfoResponse.Code, userInfoResponse.Body.String())
	}
	var userInfo map[string]any
	if err := json.Unmarshal(userInfoResponse.Body.Bytes(), &userInfo); err != nil {
		t.Fatal(err)
	}
	if userInfo["sub"] != "123" || userInfo["preferred_username"] != "yaohuo_123" || userInfo["name"] != "妖火用户" {
		t.Fatalf("unexpected userinfo: %+v", userInfo)
	}
}

func TestTokenEndpointRejectsForeignRedirectBeforeExchange(t *testing.T) {
	exchanger := &fakeExchanger{profile: yaohuo.Profile{UserID: "123"}}
	handler := newTestHandler(t, exchanger)
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"auth-code"},
		"redirect_uri":  {"https://attacker.example/callback"},
		"client_id":     {"adapter-client"},
		"client_secret": {"adapter-secret"},
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || exchanger.code != "" {
		t.Fatalf("foreign redirect was not rejected safely: status=%d", response.Code)
	}
}
