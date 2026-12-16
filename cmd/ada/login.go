package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/leomcl/ada/internal/install"
	"github.com/leomcl/ada/internal/sandbox"
)

const (
	loginUsage = "usage: ada login --api-key <openai|anthropic|gemini> [--value <key>] [--system-namespace <ns>]\n" +
		"       ada login --tailscale [--client-id <id>] [--client-secret <secret>] [--system-namespace <ns>]\n" +
		"       ada login <antigravity|claude|codex> [--system-namespace <ns>] [--port-forward=true]"
	antigravityCallbackPort = 51121
	gatewayPodReadyTimeout  = 2 * time.Minute
	portForwardReadyTimeout = 5 * time.Second
	defaultKubeTimeout      = 15 * time.Second
	restartedAtAnnotation   = "kubectl.kubernetes.io/restartedAt"
)

const tailscaleACLHint = `
Make sure MagicDNS and HTTPS certificates are enabled in Tailscale, and add a tag:ada ACL:
  "tagOwners": { "tag:ada": ["autogroup:admin"] },
  "acls": [
    { "action": "accept", "src": ["autogroup:member"], "dst": ["tag:ada:*"] }
  ]
`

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
	tailscaleLogin := fs.Bool("tailscale", false, "store Tailscale OAuth client credentials for per-sandbox key minting")
	tsClientID := fs.String("client-id", "", "Tailscale OAuth client ID (defaults to TS_OAUTH_CLIENT_ID or prompt)")
	tsClientSecret := fs.String("client-secret", "", "Tailscale OAuth client secret (defaults to TS_OAUTH_CLIENT_SECRET or prompt)")
	systemNs := fs.String("system-namespace", fullCfg.Install.SystemNamespace, "ada-gateway deployment namespace")
	portForward := fs.Bool("port-forward", true, "forward OAuth callback port locally when required (antigravity)")

	pos, err := parseFlags(fs, args, loginUsage)
	if err != nil {
		return err
	}

	if *tailscaleLogin {
		if strings.TrimSpace(*apiKeyName) != "" || len(pos) != 0 {
			return usageError{loginUsage}
		}
		return runTailscaleOAuthLogin(ctx, *systemNs, *tsClientID, *tsClientSecret)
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

func runTailscaleOAuthLogin(ctx context.Context, systemNamespace, flagClientID, flagClientSecret string) error {
	clientID, err := resolvePromptedValue("Tailscale OAuth client ID", "TS_OAUTH_CLIENT_ID", flagClientID, false, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	clientSecret, err := resolvePromptedValue("Tailscale OAuth client secret", "TS_OAUTH_CLIENT_SECRET", flagClientSecret, true, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}

	restCfg, err := loadKubeRestConfig()
	if err != nil {
		return err
	}
	kubeClient, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create kubernetes client: %w", err)
	}

	return applyTailscaleOAuthLogin(ctx, kubeClient, os.Stdout, systemNamespace, clientID, clientSecret)
}

func applyTailscaleOAuthLogin(ctx context.Context, kube kubernetes.Interface, w io.Writer, systemNamespace, clientID, clientSecret string) error {
	if err := install.PatchGatewaySecretKeys(ctx, kube, systemNamespace, map[string]string{
		install.TailscaleOAuthClientIDSecretKey:     clientID,
		install.TailscaleOAuthClientSecretSecretKey: clientSecret,
	}); err != nil {
		return err
	}
	ns := strings.TrimSpace(systemNamespace)
	if ns == "" {
		ns = install.DefaultSystemNamespace
	}
	fmt.Fprintf(w, "updated %s and %s in %s/%s\n",
		install.TailscaleOAuthClientIDSecretKey,
		install.TailscaleOAuthClientSecretSecretKey,
		ns,
		install.GatewaySecretsName,
	)

	if err := restartGatewayIfRunning(ctx, kube, w, ns); err != nil {
		return err
	}
	fmt.Fprint(w, tailscaleACLHint)
	return nil
}

func resolvePromptedValue(label, envVar, flagValue string, secret bool, stdin *os.File, stderr io.Writer) (string, error) {
	if val := strings.TrimSpace(flagValue); val != "" {
		return val, nil
	}
	if val := strings.TrimSpace(os.Getenv(envVar)); val != "" {
		return val, nil
	}
	if stdin != nil && term.IsTerminal(int(stdin.Fd())) {
		fmt.Fprintf(stderr, "Enter %s: ", label)
		if secret {
			raw, err := term.ReadPassword(int(stdin.Fd()))
			fmt.Fprintln(stderr)
			if err != nil {
				return "", fmt.Errorf("read %s: %w", label, err)
			}
			if val := strings.TrimSpace(string(raw)); val != "" {
				return val, nil
			}
			return "", fmt.Errorf("%s must not be empty", label)
		}
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("read %s: %w", label, err)
		}
		if val := strings.TrimSpace(line); val != "" {
			return val, nil
		}
		return "", fmt.Errorf("%s must not be empty", label)
	}
	return "", fmt.Errorf("%s required: set %s or pass flag", label, envVar)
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

	restCfg, err := loadKubeRestConfig()
	if err != nil {
		return err
	}
	kubeClient, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create kubernetes client: %w", err)
	}

	return applyAPIKeyLogin(ctx, kubeClient, os.Stdout, systemNamespace, spec, value)
}

func loadKubeRestConfig() (*rest.Config, error) {
	restCfg, err := install.LoadKubeConfig()
	if err != nil {
		return nil, err
	}
	if restCfg.Timeout == 0 {
		restCfg.Timeout = defaultKubeTimeout
	}
	return restCfg, nil
}

func applyAPIKeyLogin(ctx context.Context, kube kubernetes.Interface, w io.Writer, systemNamespace string, spec apiKeyProvider, value string) error {
	if err := install.PatchProviderAPIKey(ctx, kube, systemNamespace, spec.secretKey, value); err != nil {
		return err
	}
	ns := strings.TrimSpace(systemNamespace)
	if ns == "" {
		ns = install.DefaultSystemNamespace
	}
	fmt.Fprintf(w, "updated %s in %s/%s\n", spec.secretKey, ns, install.GatewaySecretsName)
	return restartGatewayIfRunning(ctx, kube, w, ns)
}

func restartGatewayIfRunning(ctx context.Context, kube kubernetes.Interface, w io.Writer, systemNamespace string) error {
	deploy, err := kube.AppsV1().Deployments(systemNamespace).Get(ctx, sandbox.DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get deployment %s/%s: %w", systemNamespace, sandbox.DefaultGatewayDeployment, err)
	}
	if desiredReplicas(deploy) == 0 {
		return nil
	}

	if err := restartGatewayDeployment(ctx, kube, systemNamespace); err != nil {
		return err
	}
	fmt.Fprintf(w, "triggered rollout restart of %s/%s\n", systemNamespace, sandbox.DefaultGatewayDeployment)
	return nil
}

func restartGatewayDeployment(ctx context.Context, kube kubernetes.Interface, systemNamespace string) error {
	patch, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]string{
						restartedAtAnnotation: time.Now().UTC().Format(time.RFC3339),
					},
				},
			},
		},
	})
	if err != nil {
		return fmt.Errorf("marshal rollout restart patch: %w", err)
	}
	if _, err := kube.AppsV1().Deployments(systemNamespace).Patch(
		ctx,
		sandbox.DefaultGatewayDeployment,
		types.MergePatchType,
		patch,
		metav1.PatchOptions{},
	); err != nil {
		return fmt.Errorf("restart deployment %s/%s: %w", systemNamespace, sandbox.DefaultGatewayDeployment, err)
	}
	return nil
}

func wakeGatewayDeployment(ctx context.Context, kube kubernetes.Interface, systemNamespace string) error {
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				sandbox.GatewayLastWakeAnnotation: time.Now().UTC().Format(time.RFC3339Nano),
			},
		},
		"spec": map[string]any{
			"replicas": 1,
		},
	})
	if err != nil {
		return fmt.Errorf("marshal gateway wake patch: %w", err)
	}
	if _, err := kube.AppsV1().Deployments(systemNamespace).Patch(
		ctx,
		sandbox.DefaultGatewayDeployment,
		types.MergePatchType,
		patch,
		metav1.PatchOptions{},
	); err != nil {
		return fmt.Errorf("wake gateway deployment %s/%s: %w", systemNamespace, sandbox.DefaultGatewayDeployment, err)
	}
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

	restCfg, err := loadKubeRestConfig()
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

	if err := wakeGatewayDeployment(ctx, kubeClient, systemNamespace); err != nil {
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
			pfCmd := exec.CommandContext(pfCtx, "kubectl", "-n", systemNamespace, "port-forward", podName, fmt.Sprintf("%d:%d", oauthSpec.callbackPort, oauthSpec.callbackPort))
			pf, err := startPortForward(ctx, pfCmd, cancelPF, portForwardReadyTimeout)
			if err != nil {
				return fmt.Errorf("port-forward localhost:%d -> %s/%s:%d: %w", oauthSpec.callbackPort, systemNamespace, podName, oauthSpec.callbackPort, err)
			}
			defer pf.Close()
			fmt.Fprintf(os.Stderr, "forwarding localhost:%d -> %s/%s:%d for OAuth callback\n",
				oauthSpec.callbackPort, systemNamespace, podName, oauthSpec.callbackPort)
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

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type portForwardProcess struct {
	cancel context.CancelFunc
	done   chan error
}

func (p *portForwardProcess) Close() {
	if p == nil {
		return
	}
	p.cancel()
	<-p.done
}

func startPortForward(ctx context.Context, cmd *exec.Cmd, cancel context.CancelFunc, timeout time.Duration) (*portForwardProcess, error) {
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("pipe kubectl port-forward stdout: %w", err)
	}
	var stderrBuf lockedBuffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start kubectl port-forward: %w", err)
	}

	stdoutDone := make(chan struct{})
	readyCh := make(chan struct{}, 1)
	go func() {
		defer close(stdoutDone)
		scanner := bufio.NewScanner(stdoutPipe)
		ready := false
		for scanner.Scan() {
			if !ready && strings.Contains(scanner.Text(), "Forwarding from") {
				ready = true
				readyCh <- struct{}{}
			}
		}
	}()

	doneCh := make(chan error, 1)
	go func() {
		<-stdoutDone
		doneCh <- cmd.Wait()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-readyCh:
		return &portForwardProcess{cancel: cancel, done: doneCh}, nil
	case waitErr := <-doneCh:
		cancel()
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" && waitErr != nil {
			return nil, fmt.Errorf("kubectl port-forward failed (%w): %s", waitErr, msg)
		}
		if msg != "" {
			return nil, fmt.Errorf("kubectl port-forward exited early: %s", msg)
		}
		if waitErr != nil {
			return nil, fmt.Errorf("kubectl port-forward failed: %w", waitErr)
		}
		return nil, fmt.Errorf("kubectl port-forward exited before becoming ready")
	case <-timer.C:
		cancel()
		<-doneCh
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" {
			return nil, fmt.Errorf("timed out waiting for kubectl port-forward: %s", msg)
		}
		return nil, fmt.Errorf("timed out waiting for kubectl port-forward")
	case <-ctx.Done():
		cancel()
		<-doneCh
		return nil, ctx.Err()
	}
}
