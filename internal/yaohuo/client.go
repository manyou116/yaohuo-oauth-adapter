package yaohuo

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	xproxy "golang.org/x/net/proxy"
)

const maxResponseBytes = 1 << 20

type Config struct {
	TokenURL       string
	ClientID       string
	ClientSecret   string
	SOCKS5ProxyURL string
	ForceTLS12     bool
	Timeout        time.Duration
	MaxAttempts    int
	Logger         *slog.Logger
}

type Profile struct {
	UserID   string
	Nickname string
	Level    int
}

type UpstreamError struct {
	StatusCode  int
	OAuthCode   string
	Description string
}

func (e *UpstreamError) Error() string {
	if e.OAuthCode != "" {
		return "yaohuo OAuth error: " + e.OAuthCode
	}
	return fmt.Sprintf("yaohuo token endpoint returned HTTP %d", e.StatusCode)
}

type Client struct {
	config Config
	http   *http.Client
	logger *slog.Logger
}

func NewClient(config Config) (*Client, error) {
	if config.Timeout <= 0 || config.MaxAttempts < 1 {
		return nil, errors.New("invalid yaohuo client timeout or retry count")
	}
	dialContext, err := buildDialContext(config.SOCKS5ProxyURL)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if config.ForceTLS12 {
		tlsConfig.MaxVersion = tls.VersionTLS12
		tlsConfig.NextProtos = []string{"http/1.1"}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dialContext
	transport.ForceAttemptHTTP2 = false
	transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	transport.TLSClientConfig = tlsConfig
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Client{
		config: config,
		http: &http.Client{
			Timeout:   config.Timeout,
			Transport: transport,
		},
		logger: logger,
	}, nil
}

func (c *Client) Exchange(ctx context.Context, code string, redirectURI string) (Profile, error) {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(redirectURI) == "" {
		return Profile{}, errors.New("authorization code and redirect URI are required")
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {c.config.ClientID},
		"client_secret": {c.config.ClientSecret},
		"redirect_uri":  {redirectURI},
	}
	encoded := form.Encode()

	for attempt := 1; attempt <= c.config.MaxAttempts; attempt++ {
		profile, retry, err := c.exchangeOnce(ctx, encoded)
		if err == nil {
			return profile, nil
		}
		if !retry || attempt == c.config.MaxAttempts {
			return Profile{}, err
		}
		c.logger.WarnContext(ctx, "temporary yaohuo token exchange failure", "attempt", attempt, "max_attempts", c.config.MaxAttempts, "error_type", fmt.Sprintf("%T", err))
		timer := time.NewTimer(time.Duration(attempt) * 200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Profile{}, ctx.Err()
		case <-timer.C:
		}
	}
	return Profile{}, errors.New("yaohuo token exchange exhausted retries")
}

func (c *Client) exchangeOnce(ctx context.Context, encoded string) (Profile, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.TokenURL, strings.NewReader(encoded))
	if err != nil {
		return Profile{}, false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Connection", "close")

	res, err := c.http.Do(req)
	if err != nil {
		return Profile{}, shouldRetryNetworkError(ctx, err), err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return Profile{}, shouldRetryNetworkError(ctx, err), err
	}
	if len(body) > maxResponseBytes {
		return Profile{}, false, errors.New("yaohuo token response exceeds size limit")
	}
	if isTransientStatus(res.StatusCode) {
		return Profile{}, true, &UpstreamError{StatusCode: res.StatusCode}
	}

	var tokenResponse struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
		UserInfo    struct {
			UserID   json.RawMessage `json:"userid"`
			Nickname string          `json:"nickname"`
			Level    int             `json:"level"`
		} `json:"user_info"`
	}
	if err := json.Unmarshal(body, &tokenResponse); err != nil {
		retry := res.StatusCode >= 500 || !looksLikeJSON(res.Header.Get("Content-Type"), body)
		return Profile{}, retry, errors.New("yaohuo token response is not valid JSON")
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 || tokenResponse.Error != "" {
		return Profile{}, false, &UpstreamError{StatusCode: res.StatusCode, OAuthCode: tokenResponse.Error, Description: tokenResponse.ErrorDesc}
	}
	if tokenResponse.AccessToken == "" {
		return Profile{}, false, errors.New("yaohuo token response has no access token")
	}
	userID, err := parseUserID(tokenResponse.UserInfo.UserID)
	if err != nil {
		return Profile{}, false, err
	}
	return Profile{UserID: userID, Nickname: tokenResponse.UserInfo.Nickname, Level: tokenResponse.UserInfo.Level}, false, nil
}

func buildDialContext(rawProxyURL string) (func(context.Context, string, string) (net.Conn, error), error) {
	direct := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if strings.TrimSpace(rawProxyURL) == "" {
		return direct.DialContext, nil
	}
	parsed, err := url.Parse(rawProxyURL)
	if err != nil || (parsed.Scheme != "socks5" && parsed.Scheme != "socks5h") || parsed.Host == "" {
		return nil, errors.New("invalid SOCKS5 proxy URL")
	}
	var auth *xproxy.Auth
	if parsed.User != nil {
		password, _ := parsed.User.Password()
		auth = &xproxy.Auth{User: parsed.User.Username(), Password: password}
	}
	dialer, err := xproxy.SOCKS5("tcp", parsed.Host, auth, direct)
	if err != nil {
		return nil, fmt.Errorf("initialize SOCKS5 proxy: %w", err)
	}
	if contextDialer, ok := dialer.(xproxy.ContextDialer); ok {
		return contextDialer.DialContext, nil
	}
	return func(ctx context.Context, network string, address string) (net.Conn, error) {
		type result struct {
			conn net.Conn
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			conn, err := dialer.Dial(network, address)
			ch <- result{conn: conn, err: err}
		}()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-ch:
			return result.conn, result.err
		}
	}, nil
}

func parseUserID(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", errors.New("yaohuo token response has no user ID")
	}
	if strings.HasPrefix(trimmed, "\"") {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", errors.New("yaohuo user ID is invalid")
		}
		trimmed = strings.TrimSpace(value)
	} else if _, err := strconv.ParseInt(trimmed, 10, 64); err != nil {
		return "", errors.New("yaohuo user ID is invalid")
	}
	if trimmed == "" || trimmed == "0" {
		return "", errors.New("yaohuo token response has no user ID")
	}
	return trimmed, nil
}

func shouldRetryNetworkError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary())
}

func isTransientStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout || status >= 500
}

func looksLikeJSON(contentType string, body []byte) bool {
	if strings.Contains(strings.ToLower(contentType), "json") {
		return true
	}
	trimmed := strings.TrimSpace(string(body))
	return strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
}
