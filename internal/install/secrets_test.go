package install

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"
)

func TestEnsureSecretsInitialCreateAndCLIProxy(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset()

	res, err := EnsureSecrets(ctx, kube, SecretOptions{
		SystemNamespace: DefaultSystemNamespace,
		CLIProxyEnabled: true,
		GitHubPAT:       "ghp_initial_token",
	})
	if err != nil {
		t.Fatalf("EnsureSecrets: %v", err)
	}
	if res.SigningKeyAction != "created" || res.GatewaySecretsAction != "created" {
		t.Fatalf("unexpected actions: %+v", res)
	}

	signingSec, err := kube.CoreV1().Secrets(DefaultSystemNamespace).Get(ctx, SigningKeySecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get signing secret: %v", err)
	}
	if len(signingSec.Data[SigningKeySecretKey]) != 64 {
		t.Fatalf("expected 64-char hex signing key, got len=%d", len(signingSec.Data[SigningKeySecretKey]))
	}

	gwSec, err := kube.CoreV1().Secrets(DefaultSystemNamespace).Get(ctx, GatewaySecretsName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get gateway secrets: %v", err)
	}
	if got := string(gwSec.Data[GitHubPATSecretKey]); got != "ghp_initial_token" {
		t.Fatalf("github-pat: got %q, want ghp_initial_token", got)
	}
	apiKey := string(gwSec.Data[CLIProxyAPIKeySecretKey])
	if len(apiKey) != 32 {
		t.Fatalf("expected 32-char hex cliproxy-api-key, got len=%d", len(apiKey))
	}

	var parsedCfg cliProxyConfig
	if err := yaml.Unmarshal(gwSec.Data[CLIProxyConfigSecretKey], &parsedCfg); err != nil {
		t.Fatalf("unmarshal cliproxy-config.yaml: %v", err)
	}
	if parsedCfg.Host != "127.0.0.1" || parsedCfg.Port != 8317 || parsedCfg.AuthDir != "/root/.cli-proxy-api" {
		t.Fatalf("unexpected cliproxy config: %+v", parsedCfg)
	}
	if parsedCfg.RemoteManagement.AllowRemote || parsedCfg.RemoteManagement.SecretKey != "" {
		t.Fatalf("unexpected remote-management: %+v", parsedCfg.RemoteManagement)
	}
	if len(parsedCfg.APIKeys) != 1 || parsedCfg.APIKeys[0] != apiKey {
		t.Fatalf("cliproxy api-keys mismatch: got %v, want [%s]", parsedCfg.APIKeys, apiKey)
	}
	aliases := parsedCfg.OAuthModelAlias["agy"]
	if len(aliases) != 2 ||
		aliases[0].Name != "gemini-4-hydrogen" || aliases[0].Alias != "gemini-4-hydrogen-xhigh" ||
		aliases[1].Name != "gemini-3.8-flash" || aliases[1].Alias != "gemini-3.8-flash-high" {
		t.Fatalf("unexpected oauth-model-alias: %+v", aliases)
	}
}

func TestEnsureSecretsPreservesExistingKeysOnUpgrade(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset(
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      SigningKeySecretName,
				Namespace: DefaultSystemNamespace,
			},
			Data: map[string][]byte{
				SigningKeySecretKey: []byte("existing-signing-key"),
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      GatewaySecretsName,
				Namespace: DefaultSystemNamespace,
			},
			Data: map[string][]byte{
				GitHubPATSecretKey:  []byte("existing-pat"),
				"openai-api-key":    []byte("sk-openai"),
				"anthropic-api-key": []byte("sk-anthropic"),
				"gemini-api-key":    []byte("sk-gemini"),
			},
		},
	)

	// Re-install without cliproxy should leave everything untouched even if a different PAT flag is supplied.
	res1, err := EnsureSecrets(ctx, kube, SecretOptions{
		SystemNamespace: DefaultSystemNamespace,
		CLIProxyEnabled: false,
		GitHubPAT:       "new-pat-must-not-overwrite",
	})
	if err != nil {
		t.Fatalf("EnsureSecrets 1: %v", err)
	}
	if res1.SigningKeyAction != "unchanged" || res1.GatewaySecretsAction != "unchanged" {
		t.Fatalf("expected unchanged on upgrade, got %+v", res1)
	}

	// Enabling cliproxy on upgrade adds ONLY cliproxy keys and preserves all existing keys.
	res2, err := EnsureSecrets(ctx, kube, SecretOptions{
		SystemNamespace: DefaultSystemNamespace,
		CLIProxyEnabled: true,
	})
	if err != nil {
		t.Fatalf("EnsureSecrets 2: %v", err)
	}
	if res2.SigningKeyAction != "unchanged" || res2.GatewaySecretsAction != "updated" {
		t.Fatalf("unexpected actions on cliproxy enable: %+v", res2)
	}

	signingSec, _ := kube.CoreV1().Secrets(DefaultSystemNamespace).Get(ctx, SigningKeySecretName, metav1.GetOptions{})
	if string(signingSec.Data[SigningKeySecretKey]) != "existing-signing-key" {
		t.Fatalf("signing-key overwritten: %q", string(signingSec.Data[SigningKeySecretKey]))
	}
	gwSec, _ := kube.CoreV1().Secrets(DefaultSystemNamespace).Get(ctx, GatewaySecretsName, metav1.GetOptions{})
	for k, want := range map[string]string{
		GitHubPATSecretKey:  "existing-pat",
		"openai-api-key":    "sk-openai",
		"anthropic-api-key": "sk-anthropic",
		"gemini-api-key":    "sk-gemini",
	} {
		if got := string(gwSec.Data[k]); got != want {
			t.Fatalf("key %s modified: got %q, want %q", k, got, want)
		}
	}
	origCLIProxyKey := string(gwSec.Data[CLIProxyAPIKeySecretKey])
	origCLIProxyCfg := string(gwSec.Data[CLIProxyConfigSecretKey])
	if origCLIProxyKey == "" || origCLIProxyCfg == "" {
		t.Fatal("expected cliproxy keys to be generated")
	}

	// Re-running again preserves generated cliproxy keys too.
	res3, err := EnsureSecrets(ctx, kube, SecretOptions{
		SystemNamespace: DefaultSystemNamespace,
		CLIProxyEnabled: true,
	})
	if err != nil {
		t.Fatalf("EnsureSecrets 3: %v", err)
	}
	if res3.GatewaySecretsAction != "unchanged" {
		t.Fatalf("expected unchanged on second cliproxy install, got %+v", res3)
	}
	gwSec2, _ := kube.CoreV1().Secrets(DefaultSystemNamespace).Get(ctx, GatewaySecretsName, metav1.GetOptions{})
	if string(gwSec2.Data[CLIProxyAPIKeySecretKey]) != origCLIProxyKey || string(gwSec2.Data[CLIProxyConfigSecretKey]) != origCLIProxyCfg {
		t.Fatal("cliproxy keys overwritten on subsequent upgrade")
	}
}

func TestEnsureSecretsMissingPATReturnsError(t *testing.T) {
	t.Setenv("GITHUB_PAT", "")
	kube := fake.NewClientset()

	_, err := EnsureSecrets(context.Background(), kube, SecretOptions{
		SystemNamespace: DefaultSystemNamespace,
		ResolvePAT: func(context.Context) (string, error) {
			return "", errors.New("gh not logged in")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "github-pat") {
		t.Fatalf("expected github-pat error, got %v", err)
	}
}

func TestPatchProviderAPIKey(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewaySecretsName,
			Namespace: DefaultSystemNamespace,
		},
		Data: map[string][]byte{
			GitHubPATSecretKey:  []byte("ghp_keep"),
			"anthropic-api-key": []byte("ant_keep"),
		},
	})

	if err := PatchProviderAPIKey(ctx, kube, DefaultSystemNamespace, "openai-api-key", "sk-new-openai"); err != nil {
		t.Fatalf("PatchProviderAPIKey: %v", err)
	}

	sec, err := kube.CoreV1().Secrets(DefaultSystemNamespace).Get(ctx, GatewaySecretsName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(sec.Data["openai-api-key"]) != "sk-new-openai" {
		t.Fatalf("openai-api-key: got %q, want sk-new-openai", string(sec.Data["openai-api-key"]))
	}
	if string(sec.Data[GitHubPATSecretKey]) != "ghp_keep" || string(sec.Data["anthropic-api-key"]) != "ant_keep" {
		t.Fatalf("existing keys were clobbered: %+v", sec.Data)
	}
}
