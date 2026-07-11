package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"yaohuo-oauth-adapter/internal/broker"
	"yaohuo-oauth-adapter/internal/config"
	adaptertoken "yaohuo-oauth-adapter/internal/token"
	"yaohuo-oauth-adapter/internal/yaohuo"
)

const maxFormBytes = 64 << 10

const relayCallbackPath = "/oauth/relay/callback"

type tokenExchanger interface {
	Exchange(ctx context.Context, code string, redirectURI string) (yaohuo.Profile, error)
}

type tokenSealer interface {
	Seal(subject string, username string, name string, level int) (string, error)
	Unseal(raw string) (adaptertoken.Claims, error)
}

type brokerSealer interface {
	SealState(clientID string, redirectURI string, state string) (string, error)
	UnsealState(raw string) (broker.State, error)
	SealCode(clientID string, redirectURI string, upstreamCode string) (string, error)
	UnsealCode(raw string) (broker.Code, error)
}

type Handler struct {
	config    config.Config
	exchanger tokenExchanger
	sealer    tokenSealer
	broker    brokerSealer
	logger    *slog.Logger
	mux       *http.ServeMux
}

func NewHandler(cfg config.Config, exchanger tokenExchanger, sealer tokenSealer, brokerSealer brokerSealer, logger *slog.Logger) (*Handler, error) {
	if exchanger == nil || sealer == nil || brokerSealer == nil {
		return nil, errors.New("token exchanger, access token sealer, and broker sealer are required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{config: cfg, exchanger: exchanger, sealer: sealer, broker: brokerSealer, logger: logger, mux: http.NewServeMux()}
	h.mux.HandleFunc("GET /oauth/authorize", h.authorize)
	h.mux.HandleFunc("GET "+relayCallbackPath, h.callback)
	h.mux.HandleFunc("POST /oauth/token", h.token)
	h.mux.HandleFunc("GET /oauth/userinfo", h.userInfo)
	h.mux.HandleFunc("GET /health/live", h.live)
	h.mux.HandleFunc("GET /health/ready", h.ready)
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	recorder.Header().Set("X-Content-Type-Options", "nosniff")
	recorder.Header().Set("Referrer-Policy", "no-referrer")
	h.mux.ServeHTTP(recorder, r)
	h.logger.InfoContext(r.Context(), "http request", "method", r.Method, "path", r.URL.Path, "status", recorder.status, "duration_ms", time.Since(started).Milliseconds())
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if query.Get("response_type") != "code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_response_type", "response_type must be code")
		return
	}
	if !constantTimeEqual(query.Get("client_id"), h.config.AdapterClientID) {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown OAuth client")
		return
	}
	redirectURI := strings.TrimSpace(query.Get("redirect_uri"))
	if !h.config.AllowsRedirectURI(redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is not allowed")
		return
	}
	state := strings.TrimSpace(query.Get("state"))
	if state == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "state is required")
		return
	}
	scope := strings.TrimSpace(query.Get("scope"))
	if scope == "" {
		scope = "profile"
	}
	upstream, err := url.Parse(h.config.YaohuoAuthorizeURL)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "authorization service is unavailable")
		return
	}
	values := upstream.Query()
	values.Set("response_type", "code")
	values.Set("client_id", h.config.YaohuoClientID)
	relayState, err := h.broker.SealState(h.config.AdapterClientID, redirectURI, state)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not initialize authorization")
		return
	}
	values.Set("redirect_uri", redirectURI)
	values.Set("scope", scope)
	values.Set("state", relayState)
	upstream.RawQuery = values.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, upstream.String(), http.StatusFound)
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	relayState, err := h.broker.UnsealState(strings.TrimSpace(r.URL.Query().Get("state")))
	if err != nil || !constantTimeEqual(relayState.ClientID, h.config.AdapterClientID) || !h.config.AllowsRedirectURI(relayState.RedirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "authorization state is invalid or expired")
		return
	}
	target, err := url.Parse(relayState.RedirectURI)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "callback service is unavailable")
		return
	}
	values := target.Query()
	values.Set("state", relayState.State)
	values.Set("adapter_relay", "1")
	if upstreamError := strings.TrimSpace(r.URL.Query().Get("error")); upstreamError != "" {
		values.Set("error", upstreamError)
		if description := strings.TrimSpace(r.URL.Query().Get("error_description")); description != "" {
			values.Set("error_description", description)
		}
	} else {
		upstreamCode := strings.TrimSpace(r.URL.Query().Get("code"))
		if upstreamCode == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "authorization code is required")
			return
		}
		code, err := h.broker.SealCode(relayState.ClientID, relayState.RedirectURI, upstreamCode)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not complete authorization")
			return
		}
		values.Set("code", code)
	}
	target.RawQuery = values.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid token request")
		return
	}
	clientID, clientSecret := tokenClientCredentials(r)
	if !constantTimeEqual(clientID, h.config.AdapterClientID) || !constantTimeEqual(clientSecret, h.config.AdapterClientSecret) {
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth-token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid OAuth client credentials")
		return
	}
	if r.Form.Get("grant_type") != "authorization_code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code")
		return
	}
	redirectURI := strings.TrimSpace(r.Form.Get("redirect_uri"))
	if !h.config.AllowsRedirectURI(redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match")
		return
	}
	sealedCode := strings.TrimSpace(r.Form.Get("code"))
	if sealedCode == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is required")
		return
	}
	code, err := h.broker.UnsealCode(sealedCode)
	if err != nil || !constantTimeEqual(code.ClientID, h.config.AdapterClientID) || !h.config.AllowsRedirectURI(code.RedirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or expired")
		return
	}
	profile, err := h.exchanger.Exchange(r.Context(), code.UpstreamCode, code.RedirectURI)
	if err != nil {
		var upstreamErr *yaohuo.UpstreamError
		if errors.As(err, &upstreamErr) && upstreamErr.StatusCode >= 400 && upstreamErr.StatusCode < 500 && upstreamErr.StatusCode != http.StatusTooManyRequests {
			h.logger.WarnContext(r.Context(), "yaohuo rejected authorization code", "status", upstreamErr.StatusCode, "oauth_error", upstreamErr.OAuthCode)
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code was rejected")
			return
		}
		h.logger.ErrorContext(r.Context(), "yaohuo token exchange failed", "error_type", fmt.Sprintf("%T", err))
		writeOAuthError(w, http.StatusBadGateway, "temporarily_unavailable", "upstream OAuth service is unavailable")
		return
	}
	username := "yaohuo_" + profile.UserID
	accessToken, err := h.sealer.Seal(profile.UserID, username, profile.Nickname, profile.Level)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "seal adapter access token failed", "error_type", fmt.Sprintf("%T", err))
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not create access token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(h.config.TokenTTL.Seconds()),
	})
}

func (h *Handler) userInfo(w http.ResponseWriter, r *http.Request) {
	rawToken, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "Bearer access token is required")
		return
	}
	claims, err := h.sealer.Unseal(rawToken)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "access token is invalid or expired")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sub":                claims.Subject,
		"preferred_username": claims.PreferredUsername,
		"name":               claims.Name,
		"level":              claims.Level,
	})
}

func (h *Handler) live(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) ready(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "config": h.config.ConfigFingerprint()})
}

func tokenClientCredentials(r *http.Request) (string, string) {
	if username, password, ok := r.BasicAuth(); ok {
		return username, password
	}
	return r.Form.Get("client_id"), r.Form.Get("client_secret")
}

func bearerToken(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", false
	}
	return parts[1], true
}

func constantTimeEqual(left string, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func writeOAuthError(w http.ResponseWriter, status int, code string, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}
