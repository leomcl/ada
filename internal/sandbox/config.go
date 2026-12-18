package sandbox

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	DefaultWorkloadsNamespace     = "agent-sandbox-workloads"
	DefaultSystemNamespace        = "ada-system"
	DefaultGatewayDeployment      = "ada-gateway"
	GatewaySecretsName            = "ada-gateway-secrets"
	TailscaleOAuthClientIDKey     = "tailscale-oauth-client-id"
	TailscaleOAuthClientSecretKey = "tailscale-oauth-client-secret"
	GatewayLastWakeAnnotation     = "ada.io/last-wake"
	DefaultTokenTTL               = 12 * time.Hour

	defaultBaseImage        = "ghcr.io/leomcl/ada-base:latest"
	defaultTailscaleImage   = "ghcr.io/tailscale/tailscale:v1.106.6@sha256:b6f00ab1c0a8423591e587847c58ac21f64c043fc644a161a7f85791dbd94f45"
	defaultGatewayURL       = "http://ada-gateway.ada-system.svc:8080"
	defaultRuntimeClassName = "gvisor"
	defaultAccessMode       = "tty"
	defaultCPU              = "2"
	defaultMemory           = "4Gi"
	defaultEphemeralStorage = "9Gi"
	maxSandboxNameLength    = 53
)

type Config struct {
	Repo             string          `json:"repo"`
	Branch           string          `json:"branch,omitempty"`
	WIPRef           string          `json:"-"`
	GitAuthorName    string          `json:"-"`
	GitAuthorEmail   string          `json:"-"`
	SandboxName      string          `json:"sandboxName,omitempty"`
	Access           string          `json:"access"`
	Harness          string          `json:"harness"`
	Image            string          `json:"image"`
	TailscaleImage   string          `json:"tailscaleImage,omitempty"`
	Namespace        string          `json:"namespace"`
	SystemNamespace  string          `json:"systemNamespace"`
	GatewayURL       string          `json:"gatewayURL"`
	RuntimeClass     string          `json:"runtimeClass"`
	CPU              string          `json:"cpu"`
	Memory           string          `json:"memory"`
	EphemeralStorage string          `json:"ephemeralStorage"`
	Spot             bool            `json:"spot,omitempty"`
	TTL              metav1.Duration `json:"ttl"`
	TailscaleAuthKey string          `json:"-"`
}

func Defaults() Config {
	return Config{
		Access:           defaultAccessMode,
		Image:            defaultBaseImage,
		TailscaleImage:   defaultTailscaleImage,
		Namespace:        DefaultWorkloadsNamespace,
		SystemNamespace:  DefaultSystemNamespace,
		GatewayURL:       defaultGatewayURL,
		RuntimeClass:     defaultRuntimeClassName,
		CPU:              defaultCPU,
		Memory:           defaultMemory,
		EphemeralStorage: defaultEphemeralStorage,
		TTL:              metav1.Duration{Duration: DefaultTokenTTL},
	}
}

func (c *Config) normalize() {
	c.Repo = strings.TrimSuffix(strings.TrimSpace(c.Repo), ".git")
	c.Branch = strings.TrimSpace(c.Branch)
	c.WIPRef = strings.TrimSpace(c.WIPRef)
	c.GitAuthorName = strings.TrimSpace(c.GitAuthorName)
	c.GitAuthorEmail = strings.TrimSpace(c.GitAuthorEmail)
	c.SandboxName = strings.TrimSpace(c.SandboxName)
	c.TailscaleAuthKey = strings.TrimSpace(c.TailscaleAuthKey)
	c.TailscaleImage = strings.TrimSpace(c.TailscaleImage)
	c.GatewayURL = strings.TrimRight(c.GatewayURL, "/")
	c.CPU = strings.TrimSpace(c.CPU)
	c.Memory = strings.TrimSpace(c.Memory)
	c.EphemeralStorage = strings.TrimSpace(c.EphemeralStorage)
}

func (c Config) Validate() error {
	c.normalize()
	return c.validate()
}

func (c Config) validate() error {
	if !ValidRepo(c.Repo) {
		return fmt.Errorf("invalid repo %q (expected owner/repo)", c.Repo)
	}
	if c.Branch != "" && strings.IndexFunc(c.Branch, unicode.IsSpace) >= 0 {
		return fmt.Errorf("invalid branch %q (must not contain whitespace)", c.Branch)
	}
	if c.SandboxName != "" && !ValidSandboxName(c.SandboxName) {
		return fmt.Errorf("invalid sandbox name %q (expected 1-53 lowercase alphanumeric or '-', starting with a letter and ending with alphanumeric)", c.SandboxName)
	}
	if !validAccessMode(c.Access) {
		return fmt.Errorf("invalid access mode %q (expected rex, tty, or headless)", c.Access)
	}
	if !validHarness(c.Harness) {
		return fmt.Errorf("invalid harness %q (expected opencode, claude, agy, or empty)", c.Harness)
	}
	if err := validateQuantity("cpu", c.CPU); err != nil {
		return err
	}
	if err := validateQuantity("memory", c.Memory); err != nil {
		return err
	}
	if err := validateQuantity("ephemeral-storage", c.EphemeralStorage); err != nil {
		return err
	}
	if c.TTL.Duration <= 0 {
		return fmt.Errorf("invalid ttl %s (must be positive)", c.TTL.Duration)
	}
	return nil
}

func validateQuantity(name, raw string) error {
	if raw == "" {
		return nil
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", name, raw, err)
	}
	if q.Sign() <= 0 {
		return fmt.Errorf("invalid %s %q (must be positive)", name, raw)
	}
	return nil
}

func ValidSandboxName(name string) bool {
	if len(name) == 0 || len(name) > maxSandboxNameLength {
		return false
	}
	if name[0] < 'a' || name[0] > 'z' {
		return false
	}
	last := name[len(name)-1]
	if !((last >= 'a' && last <= 'z') || (last >= '0' && last <= '9')) {
		return false
	}
	for i := 1; i < len(name)-1; i++ {
		ch := name[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
			return false
		}
	}
	return true
}

func ValidRepo(repo string) bool {
	if strings.ContainsAny(repo, " \t\n\r") {
		return false
	}
	owner, name, ok := strings.Cut(repo, "/")
	return ok && owner != "" && name != "" && !strings.Contains(name, "/")
}

func validAccessMode(access string) bool {
	switch access {
	case "rex", "tty", "headless":
		return true
	default:
		return false
	}
}

func validHarness(harness string) bool {
	switch harness {
	case "", "opencode", "claude", "agy":
		return true
	default:
		return false
	}
}
