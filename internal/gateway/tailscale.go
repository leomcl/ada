package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	tailscaleAuthKeyExpirySeconds = 1800
	tailscaleTokenRefreshMargin   = time.Minute
	tailscaleResponseLimitBytes   = 64 << 10
)

type TailscaleKeyMinter interface {
	MintAuthKey(ctx context.Context, sandboxName string) (string, error)
}

type TailscaleOAuthConfig struct {
	APIBaseURL   string
	ClientID     string
	ClientSecret string
	Tags         []string
	HTTPClient   *http.Client
	Now          func() time.Time
}

type TailscaleOAuthMinter struct {
	apiBaseURL   string
	clientID     string
	clientSecret string
	tags         []string
	httpClient   *http.Client
	now          func() time.Time

	tokenMu     sync.Mutex
	accessToken string
	tokenExpiry time.Time
}

func NewTailscaleOAuthMinter(cfg TailscaleOAuthConfig) (*TailscaleOAuthMinter, error) {
	clientID := strings.TrimSpace(cfg.ClientID)
	clientSecret := strings.TrimSpace(cfg.ClientSecret)
	if clientID == "" || clientSecret == "" {
		return nil, errors.New("tailscale OAuth client ID and client secret are required")
	}

	apiBaseURL := strings.TrimRight(stringOrDefault(cfg.APIBaseURL, DefaultTailscaleAPIBaseURL), "/")
	if _, err := url.ParseRequestURI(apiBaseURL); err != nil {
		return nil, fmt.Errorf("invalid tailscale API base URL %q: %w", apiBaseURL, err)
	}

	tags := normalizeTailscaleTags(cfg.Tags)
	if len(tags) == 0 {
		tags = []string{DefaultTailscaleTag}
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &TailscaleOAuthMinter{
		apiBaseURL:   apiBaseURL,
		clientID:     clientID,
		clientSecret: clientSecret,
		tags:         tags,
		httpClient:   httpClient,
		now:          nowFn,
	}, nil
}

func (m *TailscaleOAuthMinter) MintAuthKey(ctx context.Context, sandboxName string) (string, error) {
	key, status, err := m.mintAuthKeyAttempt(ctx, sandboxName, false)
	if err != nil && status == http.StatusUnauthorized {
		return m.mintAuthKeyOnce(ctx, sandboxName, true)
	}
	return key, err
}

func (m *TailscaleOAuthMinter) mintAuthKeyOnce(ctx context.Context, sandboxName string, forceRefresh bool) (string, error) {
	key, _, err := m.mintAuthKeyAttempt(ctx, sandboxName, forceRefresh)
	return key, err
}

func (m *TailscaleOAuthMinter) mintAuthKeyAttempt(ctx context.Context, sandboxName string, forceRefresh bool) (string, int, error) {
	accessToken, err := m.getAccessToken(ctx, forceRefresh)
	if err != nil {
		return "", 0, err
	}

	payload := struct {
		Capabilities struct {
			Devices struct {
				Create struct {
					Reusable      bool     `json:"reusable"`
					Ephemeral     bool     `json:"ephemeral"`
					Preauthorized bool     `json:"preauthorized"`
					Tags          []string `json:"tags"`
				} `json:"create"`
			} `json:"devices"`
		} `json:"capabilities"`
		ExpirySeconds int    `json:"expirySeconds"`
		Description   string `json:"description"`
	}{
		ExpirySeconds: tailscaleAuthKeyExpirySeconds,
		Description:   "ada sandbox " + sandboxName,
	}
	payload.Capabilities.Devices.Create.Reusable = false
	payload.Capabilities.Devices.Create.Ephemeral = true
	payload.Capabilities.Devices.Create.Preauthorized = true
	payload.Capabilities.Devices.Create.Tags = slices.Clone(m.tags)

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", 0, fmt.Errorf("marshal tailscale key request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.apiBaseURL+"/api/v2/tailnet/-/keys", bytes.NewReader(bodyBytes))
	if err != nil {
		return "", 0, fmt.Errorf("build tailscale key request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("request tailscale auth key: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, tailscaleResponseLimitBytes))
	if err != nil {
		return "", resp.StatusCode, fmt.Errorf("read tailscale key response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", resp.StatusCode, fmt.Errorf("tailscale create key returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", resp.StatusCode, fmt.Errorf("decode tailscale key response: %w", err)
	}
	if strings.TrimSpace(parsed.Key) == "" {
		return "", resp.StatusCode, errors.New("tailscale key response missing key")
	}
	return parsed.Key, resp.StatusCode, nil
}

func (m *TailscaleOAuthMinter) getAccessToken(ctx context.Context, forceRefresh bool) (string, error) {
	now := m.now().UTC()
	m.tokenMu.Lock()
	if !forceRefresh && m.accessToken != "" && now.Add(tailscaleTokenRefreshMargin).Before(m.tokenExpiry) {
		tok := m.accessToken
		m.tokenMu.Unlock()
		return tok, nil
	}
	m.tokenMu.Unlock()

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", m.clientID)
	form.Set("client_secret", m.clientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.apiBaseURL+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build tailscale oauth token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("request tailscale oauth token: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, tailscaleResponseLimitBytes))
	if err != nil {
		return "", fmt.Errorf("read tailscale oauth token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("tailscale oauth token returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("decode tailscale oauth token response: %w", err)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return "", errors.New("tailscale oauth token response missing access_token")
	}

	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}

	m.tokenMu.Lock()
	m.accessToken = parsed.AccessToken
	m.tokenExpiry = m.now().UTC().Add(ttl)
	m.tokenMu.Unlock()
	return parsed.AccessToken, nil
}

func normalizeTailscaleTags(raw []string) []string {
	var out []string
	for _, tag := range raw {
		trimmed := strings.TrimSpace(tag)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
