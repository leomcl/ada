package gateway

import (
	"fmt"
	"os"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/leomcl/ada/internal/sandbox"
)

const (
	DefaultConfigPath           = "/etc/ada/gateway.yaml"
	DefaultListenAddr           = "127.0.0.1:8080"
	DefaultWorkloadsNamespace   = sandbox.DefaultWorkloadsNamespace
	DefaultSystemNamespace      = sandbox.DefaultSystemNamespace
	DefaultGatewayDeployment    = sandbox.DefaultGatewayDeployment
	DefaultIdleTimeout          = 10 * time.Minute
	DefaultGitHubBaseURL        = "https://github.com"
	DefaultGitHubAPIBaseURL     = "https://api.github.com"
	DefaultCLIProxyBaseURL      = "http://127.0.0.1:8317"
	DefaultOpenAIUpstreamURL    = "https://api.openai.com"
	DefaultAnthropicUpstreamURL = "https://api.anthropic.com"
	DefaultGoogleUpstreamURL    = "https://generativelanguage.googleapis.com"
	DefaultTailscaleAPIBaseURL  = "https://api.tailscale.com"
	DefaultTailscaleTag         = "tag:ada"
)

type Settings struct {
	ListenAddr         string              `json:"listenAddr"`
	WorkloadsNamespace string              `json:"workloadsNamespace"`
	GitHub             GitHubSettings      `json:"github"`
	CLIProxy           CLIProxySettings    `json:"cliproxy"`
	Providers          ProviderSettings    `json:"providers"`
	Tailscale          TailscaleSettings   `json:"tailscale,omitempty"`
	ScaleToZero        ScaleToZeroSettings `json:"scaleToZero"`
}

type TailscaleSettings struct {
	APIBaseURL string   `json:"apiBaseURL,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

type ScaleToZeroSettings struct {
	Enabled             bool            `json:"enabled"`
	IdleTimeout         metav1.Duration `json:"idleTimeout"`
	WakeCooldown        metav1.Duration `json:"wakeCooldown"`
	DeploymentNamespace string          `json:"deploymentNamespace"`
	DeploymentName      string          `json:"deploymentName"`
}

type GitHubSettings struct {
	BaseURL    string `json:"baseURL"`
	APIBaseURL string `json:"apiBaseURL"`
}

type CLIProxySettings struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"baseURL"`
}

type ProviderSettings struct {
	OpenAI    ProviderEndpoint `json:"openai"`
	Anthropic ProviderEndpoint `json:"anthropic"`
	Google    ProviderEndpoint `json:"google"`
}

type ProviderEndpoint struct {
	UpstreamURL string `json:"upstreamURL"`
}

type Secrets struct {
	SigningKey                []byte
	GitHubPAT                 string
	CLIProxyAPIKey            string
	OpenAIAPIKey              string
	AnthropicAPIKey           string
	GoogleAPIKey              string
	TailscaleOAuthClientID    string
	TailscaleOAuthClientSecret string
}

func DefaultSettings() Settings {
	return (Settings{}).withDefaults()
}

func LoadSettings(path string) (Settings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Settings{}, err
	}

	var settings Settings
	if err := yaml.UnmarshalStrict(data, &settings); err != nil {
		return Settings{}, fmt.Errorf("parse gateway config %s: %w", path, err)
	}
	if settings.ScaleToZero.IdleTimeout.Duration < 0 {
		return Settings{}, fmt.Errorf("parse gateway config %s: scaleToZero.idleTimeout must be non-negative", path)
	}
	if settings.ScaleToZero.WakeCooldown.Duration < 0 {
		return Settings{}, fmt.Errorf("parse gateway config %s: scaleToZero.wakeCooldown must be non-negative", path)
	}
	return settings.withDefaults(), nil
}

func (s Settings) withDefaults() Settings {
	s.ListenAddr = stringOrDefault(s.ListenAddr, DefaultListenAddr)
	s.WorkloadsNamespace = stringOrDefault(s.WorkloadsNamespace, DefaultWorkloadsNamespace)
	s.GitHub.BaseURL = stringOrDefault(s.GitHub.BaseURL, DefaultGitHubBaseURL)
	s.GitHub.APIBaseURL = stringOrDefault(s.GitHub.APIBaseURL, DefaultGitHubAPIBaseURL)
	s.CLIProxy.BaseURL = stringOrDefault(s.CLIProxy.BaseURL, DefaultCLIProxyBaseURL)
	s.Providers.OpenAI.UpstreamURL = stringOrDefault(s.Providers.OpenAI.UpstreamURL, DefaultOpenAIUpstreamURL)
	s.Providers.Anthropic.UpstreamURL = stringOrDefault(s.Providers.Anthropic.UpstreamURL, DefaultAnthropicUpstreamURL)
	s.Providers.Google.UpstreamURL = stringOrDefault(s.Providers.Google.UpstreamURL, DefaultGoogleUpstreamURL)
	s.Tailscale.APIBaseURL = stringOrDefault(s.Tailscale.APIBaseURL, DefaultTailscaleAPIBaseURL)
	s.Tailscale.Tags = normalizeTailscaleTags(s.Tailscale.Tags)
	if len(s.Tailscale.Tags) == 0 {
		s.Tailscale.Tags = []string{DefaultTailscaleTag}
	}
	if s.ScaleToZero.IdleTimeout.Duration == 0 {
		s.ScaleToZero.IdleTimeout.Duration = DefaultIdleTimeout
	}
	if s.ScaleToZero.WakeCooldown.Duration == 0 {
		s.ScaleToZero.WakeCooldown.Duration = s.ScaleToZero.IdleTimeout.Duration
	}
	s.ScaleToZero.DeploymentNamespace = stringOrDefault(s.ScaleToZero.DeploymentNamespace, DefaultSystemNamespace)
	s.ScaleToZero.DeploymentName = stringOrDefault(s.ScaleToZero.DeploymentName, DefaultGatewayDeployment)
	return s
}

func (s Secrets) trimmed() Secrets {
	s.GitHubPAT = strings.TrimSpace(s.GitHubPAT)
	s.CLIProxyAPIKey = strings.TrimSpace(s.CLIProxyAPIKey)
	s.OpenAIAPIKey = strings.TrimSpace(s.OpenAIAPIKey)
	s.AnthropicAPIKey = strings.TrimSpace(s.AnthropicAPIKey)
	s.GoogleAPIKey = strings.TrimSpace(s.GoogleAPIKey)
	s.TailscaleOAuthClientID = strings.TrimSpace(s.TailscaleOAuthClientID)
	s.TailscaleOAuthClientSecret = strings.TrimSpace(s.TailscaleOAuthClientSecret)
	return s
}

func stringOrDefault(raw, fallback string) string {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed
	}
	return fallback
}
