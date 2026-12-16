package install

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

type SecretOptions struct {
	SystemNamespace string
	CLIProxyEnabled bool
	GitHubPAT       string
	DryRun          bool
	ResolvePAT      func(ctx context.Context) (string, error)
}

type SecretResult struct {
	SigningKeyAction     string
	GatewaySecretsAction string
	AddedGatewayKeys     []string
}

func EnsureSecrets(ctx context.Context, kube kubernetes.Interface, opts SecretOptions) (SecretResult, error) {
	ns := stringOrDefault(opts.SystemNamespace, DefaultSystemNamespace)
	var result SecretResult

	signingAction, err := ensureSigningKeySecret(ctx, kube, ns, opts.DryRun)
	if err != nil {
		return result, err
	}
	result.SigningKeyAction = signingAction

	gatewayAction, addedKeys, err := ensureGatewaySecrets(ctx, kube, ns, opts)
	if err != nil {
		return result, err
	}
	result.GatewaySecretsAction = gatewayAction
	result.AddedGatewayKeys = addedKeys
	return result, nil
}

func ensureSigningKeySecret(ctx context.Context, kube kubernetes.Interface, namespace string, dryRun bool) (string, error) {
	secretsClient := kube.CoreV1().Secrets(namespace)
	existing, err := secretsClient.Get(ctx, SigningKeySecretName, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return "", fmt.Errorf("get secret %s/%s: %w", namespace, SigningKeySecretName, err)
	}

	if err == nil {
		if HasSecretKey(existing.Data, SigningKeySecretKey) {
			return "unchanged", nil
		}
		key, genErr := randomHex(32)
		if genErr != nil {
			return "", fmt.Errorf("generate signing key: %w", genErr)
		}
		updated := existing.DeepCopy()
		if updated.Data == nil {
			updated.Data = map[string][]byte{}
		}
		updated.Data[SigningKeySecretKey] = []byte(key)
		if _, err := secretsClient.Update(ctx, updated, updateOptions(dryRun)); err != nil {
			return "", fmt.Errorf("update secret %s/%s: %w", namespace, SigningKeySecretName, err)
		}
		return "updated", nil
	}

	key, err := randomHex(32)
	if err != nil {
		return "", fmt.Errorf("generate signing key: %w", err)
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SigningKeySecretName,
			Namespace: namespace,
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			SigningKeySecretKey: []byte(key),
		},
	}
	if _, err := secretsClient.Create(ctx, sec, createOptions(dryRun)); err != nil {
		return "", fmt.Errorf("create secret %s/%s: %w", namespace, SigningKeySecretName, err)
	}
	return "created", nil
}

func ensureGatewaySecrets(ctx context.Context, kube kubernetes.Interface, namespace string, opts SecretOptions) (string, []string, error) {
	secretsClient := kube.CoreV1().Secrets(namespace)
	existing, err := secretsClient.Get(ctx, GatewaySecretsName, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return "", nil, fmt.Errorf("get secret %s/%s: %w", namespace, GatewaySecretsName, err)
	}

	creating := apierrors.IsNotFound(err)
	var target *corev1.Secret
	if creating {
		target = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      GatewaySecretsName,
				Namespace: namespace,
			},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{},
		}
	} else {
		target = existing.DeepCopy()
		if target.Data == nil {
			target.Data = map[string][]byte{}
		}
	}

	var addedKeys []string

	if !HasSecretKey(target.Data, GitHubPATSecretKey) {
		pat, err := resolveGitHubPAT(ctx, opts.GitHubPAT, opts.ResolvePAT)
		if err != nil {
			return "", nil, err
		}
		target.Data[GitHubPATSecretKey] = []byte(pat)
		addedKeys = append(addedKeys, GitHubPATSecretKey)
	}

	if opts.CLIProxyEnabled {
		if !HasSecretKey(target.Data, CLIProxyAPIKeySecretKey) {
			apiKey, err := randomHex(16)
			if err != nil {
				return "", nil, fmt.Errorf("generate cliproxy api key: %w", err)
			}
			target.Data[CLIProxyAPIKeySecretKey] = []byte(apiKey)
			addedKeys = append(addedKeys, CLIProxyAPIKeySecretKey)
		}
		if !HasSecretKey(target.Data, CLIProxyConfigSecretKey) {
			cfgYAML, err := RenderCLIProxyConfigYAML(string(bytes.TrimSpace(target.Data[CLIProxyAPIKeySecretKey])))
			if err != nil {
				return "", nil, err
			}
			target.Data[CLIProxyConfigSecretKey] = cfgYAML
			addedKeys = append(addedKeys, CLIProxyConfigSecretKey)
		}
	}

	if creating {
		if _, err := secretsClient.Create(ctx, target, createOptions(opts.DryRun)); err != nil {
			return "", nil, fmt.Errorf("create secret %s/%s: %w", namespace, GatewaySecretsName, err)
		}
		return "created", addedKeys, nil
	}

	if len(addedKeys) == 0 {
		return "unchanged", nil, nil
	}

	if _, err := secretsClient.Update(ctx, target, updateOptions(opts.DryRun)); err != nil {
		return "", nil, fmt.Errorf("update secret %s/%s: %w", namespace, GatewaySecretsName, err)
	}
	return "updated", addedKeys, nil
}

func PatchProviderAPIKey(ctx context.Context, kube kubernetes.Interface, systemNamespace, secretKey, apiKey string) error {
	trimmed := strings.TrimSpace(apiKey)
	if trimmed == "" {
		return fmt.Errorf("api key for %s must not be empty", secretKey)
	}
	return PatchGatewaySecretKeys(ctx, kube, systemNamespace, map[string]string{
		secretKey: trimmed,
	})
}

func PatchGatewaySecretKeys(ctx context.Context, kube kubernetes.Interface, systemNamespace string, values map[string]string) error {
	ns := stringOrDefault(systemNamespace, DefaultSystemNamespace)
	if len(values) == 0 {
		return fmt.Errorf("at least one secret key is required")
	}

	encoded := make(map[string]string, len(values))
	for k, v := range values {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return fmt.Errorf("value for %s must not be empty", k)
		}
		encoded[k] = base64.StdEncoding.EncodeToString([]byte(trimmed))
	}

	patch, err := json.Marshal(map[string]any{
		"data": encoded,
	})
	if err != nil {
		return fmt.Errorf("marshal secret patch: %w", err)
	}

	if _, err := kube.CoreV1().Secrets(ns).Patch(
		ctx,
		GatewaySecretsName,
		types.MergePatchType,
		patch,
		metav1.PatchOptions{},
	); err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("secret %s/%s not found (run `ada install` first)", ns, GatewaySecretsName)
		}
		return fmt.Errorf("patch secret %s/%s: %w", ns, GatewaySecretsName, err)
	}
	return nil
}

type cliProxyConfig struct {
	Host             string                    `json:"host"`
	Port             int                       `json:"port"`
	AuthDir          string                    `json:"auth-dir"`
	APIKeys          []string                  `json:"api-keys,omitempty"`
	RemoteManagement cliProxyRemoteManagement  `json:"remote-management"`
	OAuthModelAlias  map[string][]modelAlias   `json:"oauth-model-alias"`
}

type cliProxyRemoteManagement struct {
	AllowRemote bool   `json:"allow-remote"`
	SecretKey   string `json:"secret-key"`
}

type modelAlias struct {
	Name  string `json:"name"`
	Alias string `json:"alias"`
}

func RenderCLIProxyConfigYAML(apiKey string) ([]byte, error) {
	cfg := cliProxyConfig{
		Host:    "127.0.0.1",
		Port:    8317,
		AuthDir: "/root/.cli-proxy-api",
		RemoteManagement: cliProxyRemoteManagement{
			AllowRemote: false,
			SecretKey:   "",
		},
		OAuthModelAlias: map[string][]modelAlias{
			"agy": {
				{Name: "gemini-4-hydrogen", Alias: "gemini-4-hydrogen-xhigh"},
				{Name: "gemini-3.8-flash", Alias: "gemini-3.8-flash-high"},
			},
		},
	}
	if trimmed := strings.TrimSpace(apiKey); trimmed != "" {
		cfg.APIKeys = []string{trimmed}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal cliproxy-config.yaml: %w", err)
	}
	return data, nil
}

func resolveGitHubPAT(ctx context.Context, flagValue string, customResolver func(context.Context) (string, error)) (string, error) {
	if pat := strings.TrimSpace(flagValue); pat != "" {
		return pat, nil
	}
	if pat := strings.TrimSpace(os.Getenv("GITHUB_PAT")); pat != "" {
		return pat, nil
	}
	if customResolver != nil {
		pat, err := customResolver(ctx)
		if err == nil && strings.TrimSpace(pat) != "" {
			return strings.TrimSpace(pat), nil
		}
	} else if pat, err := resolveGHAuthToken(ctx); err == nil && pat != "" {
		return pat, nil
	}
	return "", fmt.Errorf("github-pat is required for initial install: pass --github-pat, set GITHUB_PAT, or authenticate with `gh auth login`")
}

func resolveGHAuthToken(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "gh", "auth", "token")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func HasSecretKey(data map[string][]byte, key string) bool {
	if data == nil {
		return false
	}
	return len(bytes.TrimSpace(data[key])) > 0
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func createOptions(dryRun bool) metav1.CreateOptions {
	if dryRun {
		return metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
	}
	return metav1.CreateOptions{}
}

func updateOptions(dryRun bool) metav1.UpdateOptions {
	if dryRun {
		return metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}}
	}
	return metav1.UpdateOptions{}
}
