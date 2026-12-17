package install

import (
	"fmt"
	"net/netip"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/leomcl/ada/internal/gateway"
	"github.com/leomcl/ada/internal/sandbox"
)

const (
	DefaultWorkloadsNamespace = sandbox.DefaultWorkloadsNamespace
	DefaultSystemNamespace    = sandbox.DefaultSystemNamespace
	DefaultGatewayImageRepo   = "ghcr.io/leomcl/ada-gateway"
	DefaultMaxSandboxes       = 10
	DefaultNodeLocalDNSIP     = "169.254.20.10/32"
	DefaultGatewayListenAddr  = ":8080"

	AgentSandboxSystemNamespace         = "agent-sandbox-system"
	AgentSandboxControllerName          = "agent-sandbox-controller"
	AgentSandboxCRDName                 = "sandboxes.agents.x-k8s.io"
	SandboxIsolationPolicyName          = "ada-sandbox-isolation"
	SandboxQuotaName                    = "ada-sandbox-quota"
	TailscaleServeConfigMapName         = sandbox.TailscaleServeConfigMapName
	GatewayConfigMapName                = "ada-gateway-config"
	GatewayServiceAccountName           = "ada-gateway"
	GatewayServiceName                  = "ada-gateway"
	GatewayWorkloadsRBACName            = "ada-gateway-workloads"
	GatewayScalerRBACName               = "ada-gateway-scaler"
	SigningKeySecretName                = "ada-signing-key"
	SigningKeySecretKey                 = "signing-key"
	GatewaySecretsName                  = sandbox.GatewaySecretsName
	GitHubPATSecretKey                  = "github-pat"
	CLIProxyAPIKeySecretKey             = "cliproxy-api-key"
	CLIProxyConfigSecretKey             = "cliproxy-config.yaml"
	TailscaleOAuthClientIDSecretKey     = sandbox.TailscaleOAuthClientIDKey
	TailscaleOAuthClientSecretSecretKey = sandbox.TailscaleOAuthClientSecretKey
	CLIProxyPVCName                     = "cliproxy-state"
	CLIProxyContainerName               = "cliproxy"
	CLIProxyImage                       = "eceasy/cli-proxy-api:v7.3.6@sha256:94a1616cb6731cb19f5873e096a1e8611d78d4644486809546905bc0e1fc23cd"

	FieldManager        = "ada-install"
	VersionAnnotation   = "ada.io/version"
	ConfigSHAAnnotation = "ada.io/config-sha"
	GatewayAppLabel     = "app.kubernetes.io/name"
)

type Config struct {
	GatewayImage         string           `json:"gatewayImage,omitempty"`
	MaxSandboxes         int              `json:"maxSandboxes,omitempty"`
	ControllerSpot       bool             `json:"controllerSpot"`
	SkipController       bool             `json:"skipController,omitempty"`
	AgentSandboxManifest string           `json:"agentSandboxManifest,omitempty"`
	NodeLocalDNSIP       string           `json:"nodeLocalDNSIP,omitempty"`
	WorkloadsNamespace   string           `json:"workloadsNamespace,omitempty"`
	SystemNamespace      string           `json:"systemNamespace,omitempty"`
	Gateway              gateway.Settings `json:"-"`
	CLIVersion           string           `json:"-"`
}

func DefaultGatewaySettings() gateway.Settings {
	return gateway.Settings{
		ListenAddr:         DefaultGatewayListenAddr,
		WorkloadsNamespace: DefaultWorkloadsNamespace,
		GitHub: gateway.GitHubSettings{
			BaseURL:    gateway.DefaultGitHubBaseURL,
			APIBaseURL: gateway.DefaultGitHubAPIBaseURL,
		},
		CLIProxy: gateway.CLIProxySettings{
			Enabled: false,
			BaseURL: gateway.DefaultCLIProxyBaseURL,
		},
		Providers: gateway.ProviderSettings{
			OpenAI:    gateway.ProviderEndpoint{UpstreamURL: gateway.DefaultOpenAIUpstreamURL},
			Anthropic: gateway.ProviderEndpoint{UpstreamURL: gateway.DefaultAnthropicUpstreamURL},
			Google:    gateway.ProviderEndpoint{UpstreamURL: gateway.DefaultGoogleUpstreamURL},
		},
		Tailscale: gateway.TailscaleSettings{
			APIBaseURL: gateway.DefaultTailscaleAPIBaseURL,
			Tags:       []string{gateway.DefaultTailscaleTag},
		},
		ScaleToZero: gateway.ScaleToZeroSettings{
			Enabled:             true,
			IdleTimeout:         metav1.Duration{Duration: gateway.DefaultIdleTimeout},
			WakeCooldown:        metav1.Duration{Duration: gateway.DefaultIdleTimeout},
			DeploymentNamespace: DefaultSystemNamespace,
			DeploymentName:      sandbox.DefaultGatewayDeployment,
		},
	}
}

func DefaultConfig() Config {
	return Config{
		MaxSandboxes:       DefaultMaxSandboxes,
		ControllerSpot:     true,
		NodeLocalDNSIP:     DefaultNodeLocalDNSIP,
		WorkloadsNamespace: DefaultWorkloadsNamespace,
		SystemNamespace:    DefaultSystemNamespace,
		Gateway:            DefaultGatewaySettings(),
		CLIVersion:         "dev",
	}
}

func (c Config) Normalized() Config {
	c.GatewayImage = strings.TrimSpace(c.GatewayImage)
	c.AgentSandboxManifest = strings.TrimSpace(c.AgentSandboxManifest)
	c.NodeLocalDNSIP = strings.TrimSpace(c.NodeLocalDNSIP)
	c.WorkloadsNamespace = stringOrDefault(c.WorkloadsNamespace, DefaultWorkloadsNamespace)
	c.SystemNamespace = stringOrDefault(c.SystemNamespace, DefaultSystemNamespace)
	c.CLIVersion = stringOrDefault(c.CLIVersion, "dev")

	g := c.Gateway
	g.ListenAddr = stringOrDefault(g.ListenAddr, DefaultGatewayListenAddr)
	g.WorkloadsNamespace = stringOrDefault(g.WorkloadsNamespace, c.WorkloadsNamespace)
	g.GitHub.BaseURL = stringOrDefault(g.GitHub.BaseURL, gateway.DefaultGitHubBaseURL)
	g.GitHub.APIBaseURL = stringOrDefault(g.GitHub.APIBaseURL, gateway.DefaultGitHubAPIBaseURL)
	g.CLIProxy.BaseURL = stringOrDefault(g.CLIProxy.BaseURL, gateway.DefaultCLIProxyBaseURL)
	g.Providers.OpenAI.UpstreamURL = stringOrDefault(g.Providers.OpenAI.UpstreamURL, gateway.DefaultOpenAIUpstreamURL)
	g.Providers.Anthropic.UpstreamURL = stringOrDefault(g.Providers.Anthropic.UpstreamURL, gateway.DefaultAnthropicUpstreamURL)
	g.Providers.Google.UpstreamURL = stringOrDefault(g.Providers.Google.UpstreamURL, gateway.DefaultGoogleUpstreamURL)
	g.Tailscale.APIBaseURL = stringOrDefault(g.Tailscale.APIBaseURL, gateway.DefaultTailscaleAPIBaseURL)
	if len(g.Tailscale.Tags) == 0 {
		g.Tailscale.Tags = []string{gateway.DefaultTailscaleTag}
	}
	if g.ScaleToZero.IdleTimeout.Duration == 0 {
		g.ScaleToZero.IdleTimeout.Duration = gateway.DefaultIdleTimeout
	}
	if g.ScaleToZero.WakeCooldown.Duration == 0 {
		g.ScaleToZero.WakeCooldown.Duration = g.ScaleToZero.IdleTimeout.Duration
	}
	g.ScaleToZero.DeploymentNamespace = stringOrDefault(g.ScaleToZero.DeploymentNamespace, c.SystemNamespace)
	g.ScaleToZero.DeploymentName = stringOrDefault(g.ScaleToZero.DeploymentName, sandbox.DefaultGatewayDeployment)
	c.Gateway = g
	return c
}

func (c Config) Validate() error {
	c = c.Normalized()
	if errs := validation.IsDNS1123Label(c.WorkloadsNamespace); len(errs) > 0 {
		return fmt.Errorf("install.workloadsNamespace %q is not a valid DNS-1123 label: %s", c.WorkloadsNamespace, strings.Join(errs, "; "))
	}
	if errs := validation.IsDNS1123Label(c.SystemNamespace); len(errs) > 0 {
		return fmt.Errorf("install.systemNamespace %q is not a valid DNS-1123 label: %s", c.SystemNamespace, strings.Join(errs, "; "))
	}
	if c.WorkloadsNamespace == c.SystemNamespace {
		return fmt.Errorf("install.workloadsNamespace and install.systemNamespace must be different (both are %q)", c.WorkloadsNamespace)
	}
	if c.MaxSandboxes < 1 {
		return fmt.Errorf("install.maxSandboxes must be positive, got %d", c.MaxSandboxes)
	}
	if c.NodeLocalDNSIP != "" {
		if _, err := netip.ParsePrefix(c.NodeLocalDNSIP); err != nil {
			return fmt.Errorf("install.nodeLocalDNSIP %q: must be a valid CIDR (e.g. %s): %w", c.NodeLocalDNSIP, DefaultNodeLocalDNSIP, err)
		}
	}
	if c.Gateway.ScaleToZero.IdleTimeout.Duration < 0 {
		return fmt.Errorf("gateway.scaleToZero.idleTimeout must be non-negative")
	}
	if c.Gateway.ScaleToZero.WakeCooldown.Duration < 0 {
		return fmt.Errorf("gateway.scaleToZero.wakeCooldown must be non-negative")
	}
	for _, tag := range c.Gateway.Tailscale.Tags {
		trimmed := strings.TrimSpace(tag)
		if !strings.HasPrefix(trimmed, "tag:") || len(trimmed) == len("tag:") {
			return fmt.Errorf("gateway.tailscale.tags entry %q must start with \"tag:\"", tag)
		}
	}
	return nil
}

func (c Config) ResolvedGatewayImage() string {
	if img := strings.TrimSpace(c.GatewayImage); img != "" {
		return img
	}
	tag := strings.TrimSpace(c.CLIVersion)
	if tag == "" || tag == "dev" {
		tag = "latest"
	}
	return DefaultGatewayImageRepo + ":" + tag
}

func stringOrDefault(raw, fallback string) string {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed
	}
	return fallback
}
