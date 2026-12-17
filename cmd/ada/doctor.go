package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/leomcl/ada/internal/install"
	"github.com/leomcl/ada/internal/sandbox"
)

const doctorUsage = "usage: ada doctor [--namespace <ns>] [--system-namespace <ns>]"

var crdGVR = schema.GroupVersionResource{
	Group:    "apiextensions.k8s.io",
	Version:  "v1",
	Resource: "customresourcedefinitions",
}

type checkStatus string

const (
	checkPass checkStatus = "PASS"
	checkWarn checkStatus = "WARN"
	checkFail checkStatus = "FAIL"
)

type checkResult struct {
	Name    string
	Status  checkStatus
	Message string
}

type doctorRunner struct {
	kube               kubernetes.Interface
	dynamic            dynamic.Interface
	workloadsNamespace string
	systemNamespace    string
	cliVersion         string
}

func runDoctor(ctx context.Context, args []string) error {
	fullCfg, err := loadFullConfig()
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	workloadsNs := fs.String("namespace", fullCfg.Install.WorkloadsNamespace, "workload namespace")
	systemNs := fs.String("system-namespace", fullCfg.Install.SystemNamespace, "ada-gateway deployment namespace")

	pos, err := parseFlags(fs, args, doctorUsage)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{doctorUsage}
	}

	restCfg, err := loadKubeRestConfig()
	if err != nil {
		return err
	}
	kubeClient, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create kubernetes client: %w", err)
	}
	dynamicClient, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("create dynamic client: %w", err)
	}

	runner := doctorRunner{
		kube:               kubeClient,
		dynamic:            dynamicClient,
		workloadsNamespace: *workloadsNs,
		systemNamespace:    *systemNs,
		cliVersion:         Version,
	}

	results := runner.run(ctx)
	return reportDoctorResults(os.Stdout, results)
}

func reportDoctorResults(w io.Writer, results []checkResult) error {
	failures := 0
	for _, r := range results {
		fmt.Fprintf(w, "[%s] %s: %s\n", r.Status, r.Name, r.Message)
		if r.Status == checkFail {
			failures++
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d check(s) failed", failures)
	}
	return nil
}

func (d doctorRunner) run(ctx context.Context) []checkResult {
	results := make([]checkResult, 0, 6)

	clusterCheck := d.checkClusterConnectivity()
	results = append(results, clusterCheck)
	if clusterCheck.Status == checkFail {
		return results
	}

	results = append(results, d.checkAgentSandbox(ctx))
	results = append(results, d.checkNetworkPolicy(ctx))

	gwCheck, gwDeploy := d.checkGatewayDeployment(ctx)
	results = append(results, gwCheck)
	results = append(results, d.checkSecrets(ctx, gwDeploy))
	results = append(results, d.checkVersion(gwDeploy))

	return results
}

func (d doctorRunner) checkClusterConnectivity() checkResult {
	ver, err := d.kube.Discovery().ServerVersion()
	if err != nil {
		return checkResult{
			Name:    "cluster",
			Status:  checkFail,
			Message: fmt.Sprintf("cannot reach Kubernetes API server: %v", err),
		}
	}
	return checkResult{
		Name:    "cluster",
		Status:  checkPass,
		Message: fmt.Sprintf("connected (Kubernetes %s)", ver.GitVersion),
	}
}

func (d doctorRunner) checkAgentSandbox(ctx context.Context) checkResult {
	if _, err := d.dynamic.Resource(crdGVR).Get(ctx, install.AgentSandboxCRDName, metav1.GetOptions{}); err != nil {
		if apierrors.IsNotFound(err) {
			return checkResult{
				Name:    "agent-sandbox",
				Status:  checkFail,
				Message: fmt.Sprintf("CRD %s not installed (run `ada install`)", install.AgentSandboxCRDName),
			}
		}
		return checkResult{
			Name:    "agent-sandbox",
			Status:  checkFail,
			Message: fmt.Sprintf("check CRD %s: %v", install.AgentSandboxCRDName, err),
		}
	}

	deploy, err := d.kube.AppsV1().Deployments(install.AgentSandboxSystemNamespace).Get(ctx, install.AgentSandboxControllerName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return checkResult{
				Name:    "agent-sandbox",
				Status:  checkWarn,
				Message: fmt.Sprintf("CRD %s installed, but deployment %s/%s not found (if managed via Helm or another namespace, verify the controller there)", install.AgentSandboxCRDName, install.AgentSandboxSystemNamespace, install.AgentSandboxControllerName),
			}
		}
		return checkResult{
			Name:    "agent-sandbox",
			Status:  checkFail,
			Message: fmt.Sprintf("get %s/%s: %v", install.AgentSandboxSystemNamespace, install.AgentSandboxControllerName, err),
		}
	}

	desired := desiredReplicas(deploy)
	ready := deploy.Status.ReadyReplicas
	if desired < 1 || ready < 1 {
		return checkResult{
			Name:    "agent-sandbox",
			Status:  checkFail,
			Message: fmt.Sprintf("controller %s/%s not ready (%d/%d)", install.AgentSandboxSystemNamespace, install.AgentSandboxControllerName, ready, desired),
		}
	}

	return checkResult{
		Name:    "agent-sandbox",
		Status:  checkPass,
		Message: fmt.Sprintf("CRD %s installed, controller ready (%d/%d)", install.AgentSandboxCRDName, ready, desired),
	}
}

func (d doctorRunner) checkNetworkPolicy(ctx context.Context) checkResult {
	_, err := d.kube.NetworkingV1().NetworkPolicies(d.workloadsNamespace).Get(ctx, install.SandboxIsolationPolicyName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return checkResult{
				Name:    "network-policy",
				Status:  checkFail,
				Message: fmt.Sprintf("%s/%s missing (run `ada install`)", d.workloadsNamespace, install.SandboxIsolationPolicyName),
			}
		}
		return checkResult{
			Name:    "network-policy",
			Status:  checkFail,
			Message: fmt.Sprintf("get %s/%s: %v", d.workloadsNamespace, install.SandboxIsolationPolicyName, err),
		}
	}
	return checkResult{
		Name:    "network-policy",
		Status:  checkPass,
		Message: fmt.Sprintf("%s/%s present", d.workloadsNamespace, install.SandboxIsolationPolicyName),
	}
}

func (d doctorRunner) checkGatewayDeployment(ctx context.Context) (checkResult, *appsv1.Deployment) {
	deploy, err := d.kube.AppsV1().Deployments(d.systemNamespace).Get(ctx, sandbox.DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return checkResult{
				Name:    "ada-gateway",
				Status:  checkFail,
				Message: fmt.Sprintf("deployment %s/%s not found (run `ada install`)", d.systemNamespace, sandbox.DefaultGatewayDeployment),
			}, nil
		}
		return checkResult{
			Name:    "ada-gateway",
			Status:  checkFail,
			Message: fmt.Sprintf("get %s/%s: %v", d.systemNamespace, sandbox.DefaultGatewayDeployment, err),
		}, nil
	}

	desired := desiredReplicas(deploy)
	if desired == 0 {
		runningCount, countErr := d.countSandboxes(ctx)
		if countErr != nil {
			return checkResult{
				Name:    "ada-gateway",
				Status:  checkWarn,
				Message: fmt.Sprintf("idle (scaled to 0), could not list sandboxes: %v", countErr),
			}, deploy
		}
		if runningCount == 0 {
			return checkResult{
				Name:    "ada-gateway",
				Status:  checkPass,
				Message: "idle (scaled to 0)",
			}, deploy
		}
		return checkResult{
			Name:    "ada-gateway",
			Status:  checkFail,
			Message: fmt.Sprintf("scaled to 0 while %d sandbox(es) exist in %s", runningCount, d.workloadsNamespace),
		}, deploy
	}

	ready := deploy.Status.ReadyReplicas
	if ready < 1 {
		return checkResult{
			Name:    "ada-gateway",
			Status:  checkFail,
			Message: fmt.Sprintf("not ready (%d/%d ready)", ready, desired),
		}, deploy
	}

	return checkResult{
		Name:    "ada-gateway",
		Status:  checkPass,
		Message: fmt.Sprintf("running (%d/%d ready)", ready, desired),
	}, deploy
}

func (d doctorRunner) countSandboxes(ctx context.Context) (int, error) {
	list, err := d.dynamic.Resource(sandbox.SandboxGVR).Namespace(d.workloadsNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: sandbox.ManagedBySelector,
	})
	if err != nil {
		return 0, err
	}
	return len(list.Items), nil
}

func (d doctorRunner) checkSecrets(ctx context.Context, gwDeploy *appsv1.Deployment) checkResult {
	var missing []string

	signingSecret, err := d.kube.CoreV1().Secrets(d.systemNamespace).Get(ctx, install.SigningKeySecretName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			missing = append(missing, install.SigningKeySecretName)
		} else {
			return checkResult{
				Name:    "secrets",
				Status:  checkFail,
				Message: fmt.Sprintf("get %s/%s: %v", d.systemNamespace, install.SigningKeySecretName, err),
			}
		}
	} else if !install.HasSecretKey(signingSecret.Data, install.SigningKeySecretKey) {
		missing = append(missing, install.SigningKeySecretName+"."+install.SigningKeySecretKey)
	}

	gwSecrets, err := d.kube.CoreV1().Secrets(d.systemNamespace).Get(ctx, install.GatewaySecretsName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			missing = append(missing, install.GatewaySecretsName)
		} else {
			return checkResult{
				Name:    "secrets",
				Status:  checkFail,
				Message: fmt.Sprintf("get %s/%s: %v", d.systemNamespace, install.GatewaySecretsName, err),
			}
		}
	} else {
		if !install.HasSecretKey(gwSecrets.Data, install.GitHubPATSecretKey) {
			missing = append(missing, install.GatewaySecretsName+"."+install.GitHubPATSecretKey)
		}
	}

	if len(missing) > 0 {
		return checkResult{
			Name:    "secrets",
			Status:  checkFail,
			Message: fmt.Sprintf("missing required secrets: %s", strings.Join(missing, ", ")),
		}
	}

	var providers []string
	if install.HasSecretKey(gwSecrets.Data, "openai-api-key") {
		providers = append(providers, "openai")
	}
	if install.HasSecretKey(gwSecrets.Data, "anthropic-api-key") {
		providers = append(providers, "anthropic")
	}
	if install.HasSecretKey(gwSecrets.Data, "gemini-api-key") {
		providers = append(providers, "gemini")
	}

	cliproxyEnabled := deploymentHasCLIProxy(gwDeploy)
	if cliproxyEnabled {
		var missingCLIProxy []string
		if !install.HasSecretKey(gwSecrets.Data, install.CLIProxyConfigSecretKey) {
			missingCLIProxy = append(missingCLIProxy, install.CLIProxyConfigSecretKey)
		}
		if !install.HasSecretKey(gwSecrets.Data, install.CLIProxyAPIKeySecretKey) {
			missingCLIProxy = append(missingCLIProxy, install.CLIProxyAPIKeySecretKey)
		}
		if len(missingCLIProxy) > 0 {
			return checkResult{
				Name:    "secrets",
				Status:  checkFail,
				Message: fmt.Sprintf("cliproxy is enabled but %s/%s is missing %s", d.systemNamespace, install.GatewaySecretsName, strings.Join(missingCLIProxy, ", ")),
			}
		}
		providers = append(providers, "cliproxy")
	}

	if len(providers) == 0 {
		return checkResult{
			Name:    "secrets",
			Status:  checkFail,
			Message: "no model provider credentials configured; run `ada login --api-key <openai|anthropic|gemini>` or enable cliproxy",
		}
	}

	hasTSID := install.HasSecretKey(gwSecrets.Data, install.TailscaleOAuthClientIDSecretKey)
	hasTSSecret := install.HasSecretKey(gwSecrets.Data, install.TailscaleOAuthClientSecretSecretKey)
	if hasTSID != hasTSSecret {
		return checkResult{
			Name:    "secrets",
			Status:  checkWarn,
			Message: fmt.Sprintf("ada-signing-key, github-pat, providers=[%s]; incomplete tailscale OAuth credentials (run `ada login --tailscale`)", strings.Join(providers, ", ")),
		}
	}

	msg := fmt.Sprintf("ada-signing-key, github-pat, providers=[%s]", strings.Join(providers, ", "))
	if hasTSID && hasTSSecret {
		if _, err := d.kube.CoreV1().ConfigMaps(d.workloadsNamespace).Get(ctx, install.TailscaleServeConfigMapName, metav1.GetOptions{}); err != nil {
			if apierrors.IsNotFound(err) {
				return checkResult{
					Name:    "secrets",
					Status:  checkFail,
					Message: fmt.Sprintf("tailscale OAuth is configured, but %s/%s ConfigMap is missing (run `ada install`)", d.workloadsNamespace, install.TailscaleServeConfigMapName),
				}
			}
			return checkResult{
				Name:    "secrets",
				Status:  checkFail,
				Message: fmt.Sprintf("check %s/%s ConfigMap: %v", d.workloadsNamespace, install.TailscaleServeConfigMapName, err),
			}
		}
		msg += ", tailscale=oauth"
	}

	return checkResult{
		Name:    "secrets",
		Status:  checkPass,
		Message: msg,
	}
}

func (d doctorRunner) checkVersion(gwDeploy *appsv1.Deployment) checkResult {
	cliVer := strings.TrimSpace(d.cliVersion)
	if cliVer == "" {
		cliVer = "dev"
	}
	deployedVer := deployedGatewayVersion(gwDeploy)

	if cliVer == "dev" {
		if deployedVer == "" {
			deployedVer = "unknown"
		}
		return checkResult{
			Name:    "version",
			Status:  checkPass,
			Message: fmt.Sprintf("cli=dev, gateway=%s", deployedVer),
		}
	}
	if deployedVer == "" {
		return checkResult{
			Name:    "version",
			Status:  checkWarn,
			Message: fmt.Sprintf("cli=%s, gateway=unknown (run `ada install` to record version)", cliVer),
		}
	}
	if cliVer != deployedVer {
		return checkResult{
			Name:    "version",
			Status:  checkWarn,
			Message: fmt.Sprintf("mismatch (cli=%s, gateway=%s); run `ada install` to align", cliVer, deployedVer),
		}
	}
	return checkResult{
		Name:    "version",
		Status:  checkPass,
		Message: fmt.Sprintf("cli=%s, gateway=%s", cliVer, deployedVer),
	}
}

func deployedGatewayVersion(deploy *appsv1.Deployment) string {
	if deploy == nil {
		return ""
	}
	if v := strings.TrimSpace(deploy.Annotations[install.VersionAnnotation]); v != "" {
		return v
	}
	if v := strings.TrimSpace(deploy.Labels[install.VersionAnnotation]); v != "" {
		return v
	}
	for _, c := range deploy.Spec.Template.Spec.Containers {
		if c.Name == sandbox.DefaultGatewayDeployment {
			return imageTag(c.Image)
		}
	}
	return ""
}

func imageTag(image string) string {
	img := strings.TrimSpace(image)
	if idx := strings.Index(img, "@"); idx != -1 {
		img = img[:idx]
	}
	lastSlash := strings.LastIndex(img, "/")
	lastColon := strings.LastIndex(img, ":")
	if lastColon > lastSlash {
		return img[lastColon+1:]
	}
	return ""
}

func desiredReplicas(deploy *appsv1.Deployment) int32 {
	if deploy.Spec.Replicas == nil {
		return 1
	}
	return *deploy.Spec.Replicas
}
