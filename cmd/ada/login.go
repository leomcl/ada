package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/term"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"

	"github.com/leomcl/ada/internal/install"
	"github.com/leomcl/ada/internal/sandbox"
)

const (
	loginUsage = "usage: ada login --api-key <openai|anthropic|gemini> [--value <key>] [--system-namespace <ns>]\n" +
		"       ada login <antigravity|claude|codex> [--system-namespace <ns>] [--port-forward=true]"
	antigravityCallbackPort = 51121
	gatewayPodReadyTimeout  = 2 * time.Minute
)

type apiKeyProvider struct {
	name      string
	secretKey string
	envVar    string
}

var directAPIKeyProviders = map[string]apiKeyProvider{
	"openai": {
		name:      "openai",
		secretKey: "openai-api-key",
		envVar:    "OPENAI_API_KEY",
	},
	"anthropic": {
		name:      "anthropic",
		secretKey: "anthropic-api-key",
		envVar:    "ANTHROPIC_API_KEY",
	},
	"gemini": {
		name:      "gemini",
		secretKey: "gemini-api-key",
		envVar:    "GEMINI_API_KEY",
	},
}

var oauthProviders = map[string]struct {
	loginFlag    string
	callbackPort int
}{
	"antigravity": {loginFlag: "-antigravity-login", callbackPort: antigravityCallbackPort},
	"claude":      {loginFlag: "-claude-login"},
	"codex":       {loginFlag: "-codex-login"},
}

func runLogin(ctx context.Context, args []string) error {
	fullCfg, err := loadFullConfig()
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	apiKeyName := fs.String("api-key", "", "store a direct provider API key: openai, anthropic, or gemini")
	apiKeyValue := fs.String("value", "", "API key value (defaults to provider env var or interactive prompt)")
	systemNs := fs.String("system-namespace", fullCfg.Install.SystemNamespace, "ada-gateway deployment namespace")
	portForward := fs.Bool("port-forward", true, "forward OAuth callback port locally when required (antigravity)")

	pos, err := parseFlags(fs, args, loginUsage)
	if err != nil {
		return err
	}

	if strings.TrimSpace(*apiKeyName) != "" {
		if len(pos) != 0 {
			return usageError{loginUsage}
		}
		return runAPIKeyLogin(ctx, *systemNs, strings.ToLower(strings.TrimSpace(*apiKeyName)), *apiKeyValue)
	}

	if len(pos) != 1 {
		return usageError{loginUsage}
	}
	return runOAuthLogin(ctx, *systemNs, strings.ToLower(strings.TrimSpace(pos[0])), *portForward)
}

func runAPIKeyLogin(ctx context.Context, systemNamespace, providerName, flagValue string) error {
	spec, ok := directAPIKeyProviders[providerName]
	if !ok {
		return usageError{fmt.Sprintf("unsupported --api-key provider %q (expected openai, anthropic, or gemini)\n%s", providerName, loginUsage)}
	}

	value, err := resolveAPIKeyValue(spec, flagValue, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}

	restCfg, err := install.LoadKubeConfig()
	if err != nil {
		return err
	}
	kubeClient, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create kubernetes client: %w", err)
	}

	return applyAPIKeyLogin(ctx, kubeClient, os.Stdout, systemNamespace, spec, value)
}

func applyAPIKeyLogin(ctx context.Context, kube kubernetes.Interface, w io.Writer, systemNamespace string, spec apiKeyProvider, value string) error {
	if err := install.PatchProviderAPIKey(ctx, kube, systemNamespace, spec.secretKey, value); err != nil {
		return err
	}
	ns := systemNamespace
	if strings.TrimSpace(ns) == "" {
		ns = install.DefaultSystemNamespace
	}
	fmt.Fprintf(w, "updated %s in %s/%s\n", spec.secretKey, ns, install.GatewaySecretsName)
	return nil
}

func resolveAPIKeyValue(spec apiKeyProvider, flagValue string, stdin *os.File, stderr io.Writer) (string, error) {
	if val := strings.TrimSpace(flagValue); val != "" {
		return val, nil
	}
	if val := strings.TrimSpace(os.Getenv(spec.envVar)); val != "" {
		return val, nil
	}

	if stdin != nil && term.IsTerminal(int(stdin.Fd())) {
		fmt.Fprintf(stderr, "Enter %s API key: ", spec.name)
		raw, err := term.ReadPassword(int(stdin.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return "", fmt.Errorf("read %s API key: %w", spec.name, err)
		}
		if val := strings.TrimSpace(string(raw)); val != "" {
			return val, nil
		}
		return "", fmt.Errorf("%s API key must not be empty", spec.name)
	}

	if stdin != nil {
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("read %s API key from stdin: %w", spec.name, err)
		}
		if val := strings.TrimSpace(line); val != "" {
			return val, nil
		}
	}

	return "", fmt.Errorf("%s API key required: pass --value, set %s, or provide on stdin", spec.name, spec.envVar)
}

func runOAuthLogin(ctx context.Context, systemNamespace, providerName string, portForward bool) error {
	oauthSpec, ok := oauthProviders[providerName]
	if !ok {
		return usageError{fmt.Sprintf("unsupported OAuth provider %q (expected antigravity, claude, or codex)\n%s", providerName, loginUsage)}
	}

	restCfg, err := install.LoadKubeConfig()
	if err != nil {
		return err
	}
	kubeClient, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create kubernetes client: %w", err)
	}

	deploy, err := kubeClient.AppsV1().Deployments(systemNamespace).Get(ctx, sandbox.DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("deployment %s/%s not found (run `ada install` first)", systemNamespace, sandbox.DefaultGatewayDeployment)
		}
		return fmt.Errorf("get deployment %s/%s: %w", systemNamespace, sandbox.DefaultGatewayDeployment, err)
	}
	if !deploymentHasCLIProxy(deploy) {
		return fmt.Errorf("cliproxy sidecar is not enabled on %s/%s; set gateway.cliproxy.enabled: true in ada.yaml and run `ada install`", systemNamespace, sandbox.DefaultGatewayDeployment)
	}

	sbClient, err := sandbox.NewClient()
	if err != nil {
		return err
	}
	if err := sbClient.EnsureGatewayRunning(ctx, systemNamespace); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "waiting for %s/%s pod to be ready...\n", systemNamespace, sandbox.DefaultGatewayDeployment)
	waitCtx, cancelWait := context.WithTimeout(ctx, gatewayPodReadyTimeout)
	podName, err := waitForReadyGatewayPod(waitCtx, kubeClient, systemNamespace)
	cancelWait()
	if err != nil {
		return err
	}

	if oauthSpec.callbackPort > 0 {
		if portForward {
			pfCtx, cancelPF := context.WithCancel(ctx)
			defer cancelPF()
			pfCmd := exec.CommandContext(pfCtx, "kubectl", "-n", systemNamespace, "port-forward", podName, fmt.Sprintf("%d:%d", oauthSpec.callbackPort, oauthSpec.callbackPort))
			pfCmd.Stdout = io.Discard
			pfCmd.Stderr = io.Discard
			if err := pfCmd.Start(); err != nil {
				fmt.Fprintf(os.Stderr, "warning: could not start port-forward on %d (%v); run manually: kubectl -n %s port-forward %s %d:%d\n",
					oauthSpec.callbackPort, err, systemNamespace, podName, oauthSpec.callbackPort, oauthSpec.callbackPort)
			} else {
				defer func() {
					cancelPF()
					_ = pfCmd.Wait()
				}()
				fmt.Fprintf(os.Stderr, "forwarding localhost:%d -> %s/%s:%d for OAuth callback\n",
					oauthSpec.callbackPort, systemNamespace, podName, oauthSpec.callbackPort)
			}
		} else {
			fmt.Fprintf(os.Stderr, "note: if callback redirect is needed, run: kubectl -n %s port-forward %s %d:%d\n",
				systemNamespace, podName, oauthSpec.callbackPort, oauthSpec.callbackPort)
		}
	}

	execArgs := buildOAuthExecArgs(systemNamespace, podName, oauthSpec.loginFlag)
	cmd := exec.CommandContext(ctx, "kubectl", execArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func buildOAuthExecArgs(systemNamespace, podName, loginFlag string) []string {
	return []string{
		"-n", systemNamespace,
		"exec", "-it", podName,
		"-c", install.CLIProxyContainerName,
		"--",
		"/CLIProxyAPI/CLIProxyAPI",
		loginFlag,
		"-config", "/CLIProxyAPI/config.yaml",
		"--no-browser",
	}
}

func deploymentHasCLIProxy(deploy *appsv1.Deployment) bool {
	if deploy == nil {
		return false
	}
	for _, c := range deploy.Spec.Template.Spec.Containers {
		if c.Name == install.CLIProxyContainerName {
			return true
		}
	}
	return false
}

func waitForReadyGatewayPod(ctx context.Context, kube kubernetes.Interface, systemNamespace string) (string, error) {
	var readyPod string
	selector := fmt.Sprintf("%s=%s", install.GatewayAppLabel, sandbox.DefaultGatewayDeployment)
	err := wait.PollUntilContextCancel(ctx, time.Second, true, func(ctx context.Context) (bool, error) {
		pods, err := kube.CoreV1().Pods(systemNamespace).List(ctx, metav1.ListOptions{
			LabelSelector: selector,
		})
		if err != nil {
			return false, err
		}
		for i := range pods.Items {
			p := &pods.Items[i]
			if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
				continue
			}
			for _, cond := range p.Status.Conditions {
				if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
					readyPod = p.Name
					return true, nil
				}
			}
		}
		return false, nil
	})
	if err != nil {
		return "", fmt.Errorf("wait for ready %s/%s pod: %w", systemNamespace, sandbox.DefaultGatewayDeployment, err)
	}
	return readyPod, nil
}
