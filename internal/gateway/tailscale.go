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
	tailscaleAuthKeyExpirySeconds = 300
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

type tailscaleCreateKeyRequest struct {
	Capabilities  tailscaleKeyCapabilities `json:"capabilities"`
	ExpirySeconds int                      `json:"expirySeconds"`
	Description   string                   `json:"description"`
}

type tailscaleKeyCapabilities struct {
	Devices tailscaleDeviceCapabilities `json:"devices"`
}

type tailscaleDeviceCapabilities struct {
	Create tailscaleDeviceCreateCapabilities `json:"create"`
}

type tailscaleDeviceCreateCapabilities struct {
	Reusable      bool     `json:"reusable"`
	Ephemeral     bool     `json:"ephemeral"`
	Preauthorized bool     `json:"preauthorized"`
	Tags          []string `json:"tags"`
}

func NewTailscaleOAuthMinter(cfg TailscaleOAuthConfig) (*TailscaleOAuthMinter, error) {
	clientID := strings.TrimSpace(cfg.ClientID)
	clientSecret := strings.TrimSpace(cfg.ClientSecret)
	if clientID == "" || clientSecret == "" {
		return nil, errors.New("tailscale OAuth client ID and client secret are required")
	}

	apiBaseURL := strings.TrimRight(stringOrDefault(cfg.APIBaseURL, DefaultTailscaleAPIBaseURL), "/")
	parsedURL, err := url.Parse(apiBaseURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, fmt.Errorf("invalid tailscale API base URL %q: must be an http or https URL with a host", apiBaseURL)
	}

	tags := normalizeTailscaleTags(cfg.Tags)
	if len(tags) == 0 {
		tags = []string{DefaultTailscaleTag}
	}
	for _, tag := range tags {
		if !strings.HasPrefix(tag, "tag:") || len(tag) == len("tag:") {
			return nil, fmt.Errorf("invalid tailscale tag %q: must start with \"tag:\"", tag)
		}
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
	key, usedToken, status, err := m.mintAuthKeyAttempt(ctx, sandboxName, "")
	if err != nil && status == http.StatusUnauthorized {
		key, _, _, err = m.mintAuthKeyAttempt(ctx, sandboxName, usedToken)
	}
	return key, err
}

func (m *TailscaleOAuthMinter) mintAuthKeyAttempt(ctx context.Context, sandboxName, rejectedToken string) (string, string, int, error) {
	accessToken, err := m.getAccessToken(ctx, rejectedToken)
	if err != nil {
		return "", "", 0, err
	}

	payload := tailscaleCreateKeyRequest{
		Capabilities: tailscaleKeyCapabilities{
			Devices: tailscaleDeviceCapabilities{
				Create: tailscaleDeviceCreateCapabilities{
					Reusable:      false,
					Ephemeral:     true,
					Preauthorized: true,
					Tags:          slices.Clone(m.tags),
				},
			},
		},
		ExpirySeconds: tailscaleAuthKeyExpirySeconds,
		Description:   "ada sandbox " + sandboxName,
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", accessToken, 0, fmt.Errorf("marshal tailscale key request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.apiBaseURL+"/api/v2/tailnet/-/keys", bytes.NewReader(bodyBytes))
	if err != nil {
		return "", accessToken, 0, fmt.Errorf("build tailscale key request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", accessToken, 0, fmt.Errorf("request tailscale auth key: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, tailscaleResponseLimitBytes))
	if err != nil {
		return "", accessToken, resp.StatusCode, fmt.Errorf("read tailscale key response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", accessToken, resp.StatusCode, fmt.Errorf("tailscale create key returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", accessToken, resp.StatusCode, fmt.Errorf("decode tailscale key response: %w", err)
	}
	if strings.TrimSpace(parsed.Key) == "" {
		return "", accessToken, resp.StatusCode, errors.New("tailscale key response missing key")
	}
	return parsed.Key, accessToken, resp.StatusCode, nil
}

func (m *TailscaleOAuthMinter) getAccessToken(ctx context.Context, rejectedToken string) (string, error) {
	now := m.now().UTC()
	m.tokenMu.Lock()
	if m.accessToken != "" && m.accessToken != rejectedToken && now.Add(tailscaleTokenRefreshMargin).Before(m.tokenExpiry) {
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
	m.tokenExpiry = now.Add(ttl)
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
