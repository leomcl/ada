package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/leomcl/ada/internal/install"
	"github.com/leomcl/ada/internal/sandbox"
)

func TestUnifiedAdaYAMLConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ada.yaml")
	t.Setenv("ADA_CONFIG", cfgPath)

	content := `repo: leomcl/ada
access: rex
harness: opencode
namespace: team-workloads
systemNamespace: team-system
gateway:
  cliproxy:
    enabled: true
  scaleToZero:
    enabled: false
    idleTimeout: 15m
install:
  gatewayImage: ghcr.io/leomcl/ada-gateway:v0.9.0
  maxSandboxes: 15
  controllerSpot: false
  nodeLocalDNSIP: 169.254.20.99/32
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	sbCfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if sbCfg.Repo != "leomcl/ada" || sbCfg.Namespace != "team-workloads" || sbCfg.SystemNamespace != "team-system" {
		t.Fatalf("unexpected sandbox config: %+v", sbCfg)
	}

	fullCfg, err := loadFullConfig()
	if err != nil {
		t.Fatalf("loadFullConfig: %v", err)
	}
	if !fullCfg.Gateway.CLIProxy.Enabled {
		t.Fatal("expected gateway.cliproxy.enabled=true")
	}
	if fullCfg.Gateway.ScaleToZero.Enabled {
		t.Fatal("expected gateway.scaleToZero.enabled=false")
	}
	if fullCfg.Gateway.ScaleToZero.IdleTimeout.Duration != 15*time.Minute {
		t.Fatalf("idleTimeout: got %s, want 15m", fullCfg.Gateway.ScaleToZero.IdleTimeout.Duration)
	}
	if fullCfg.Gateway.ScaleToZero.WakeCooldown.Duration != 15*time.Minute {
		t.Fatalf("wakeCooldown should default to idleTimeout: got %s, want 15m", fullCfg.Gateway.ScaleToZero.WakeCooldown.Duration)
	}
	if fullCfg.Gateway.ListenAddr != ":8080" {
		t.Fatalf("listenAddr: got %q, want :8080", fullCfg.Gateway.ListenAddr)
	}
	if fullCfg.Install.WorkloadsNamespace != "team-workloads" || fullCfg.Install.SystemNamespace != "team-system" {
		t.Fatalf("expected namespace inheritance, got workloads=%q system=%q", fullCfg.Install.WorkloadsNamespace, fullCfg.Install.SystemNamespace)
	}
	if fullCfg.Install.GatewayImage != "ghcr.io/leomcl/ada-gateway:v0.9.0" || fullCfg.Install.MaxSandboxes != 15 || fullCfg.Install.ControllerSpot || fullCfg.Install.NodeLocalDNSIP != "169.254.20.99/32" {
		t.Fatalf("unexpected install config: %+v", fullCfg.Install)
	}
}

func TestAdaYAMLRejectsSecretsAndUnknownKeys(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "top-level githubPat secret",
			yaml:    "repo: leomcl/ada\ngithubPat: ghp_secret\n",
			wantErr: "secret field",
		},
		{
			name:    "nested openaiApiKey secret",
			yaml:    "gateway:\n  openaiApiKey: sk-secret\n",
			wantErr: "secret field",
		},
		{
			name:    "unknown field rejected strictly",
			yaml:    "repo: leomcl/ada\nunknownField: 123\n",
			wantErr: "unknown field",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFullConfig([]byte(tc.yaml), "ada.yaml")
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestVersionAndPrintManifests(t *testing.T) {
	orig := Version
	Version = "v0.5.0"
	t.Cleanup(func() { Version = orig })

	var buf bytes.Buffer
	if err := writeVersion(&buf, nil); err != nil {
		t.Fatalf("writeVersion: %v", err)
	}
	if strings.TrimSpace(buf.String()) != "v0.5.0" {
		t.Fatalf("version output: got %q, want v0.5.0", buf.String())
	}

	buf.Reset()
	cfg := install.DefaultConfig()
	cfg.CLIVersion = Version
	if err := writeRenderedManifests(&buf, cfg); err != nil {
		t.Fatalf("writeRenderedManifests: %v", err)
	}
	if !strings.Contains(buf.String(), "ghcr.io/leomcl/ada-gateway:v0.5.0") {
		t.Fatal("rendered manifests missing versioned gateway image")
	}
}

func TestLoginAPIKeyPatchesOnlyTargetKeyWithoutWakingGateway(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset(
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Name:      sandbox.DefaultGatewayDeployment,
				Namespace: install.DefaultSystemNamespace,
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(0)),
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      install.GatewaySecretsName,
				Namespace: install.DefaultSystemNamespace,
			},
			Data: map[string][]byte{
				install.GitHubPATSecretKey: []byte("ghp_keep"),
				"anthropic-api-key":        []byte("sk-ant-keep"),
			},
		},
	)

	var out bytes.Buffer
	if err := applyAPIKeyLogin(ctx, kube, &out, install.DefaultSystemNamespace, directAPIKeyProviders["openai"], "sk-openai-123"); err != nil {
		t.Fatalf("applyAPIKeyLogin: %v", err)
	}
	if !strings.Contains(out.String(), "updated openai-api-key in ada-system/ada-gateway-secrets") {
		t.Fatalf("unexpected output: %q", out.String())
	}

	sec, err := kube.CoreV1().Secrets(install.DefaultSystemNamespace).Get(ctx, install.GatewaySecretsName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get secret: %v", err)
	}
	if string(sec.Data["openai-api-key"]) != "sk-openai-123" ||
		string(sec.Data["anthropic-api-key"]) != "sk-ant-keep" ||
		string(sec.Data[install.GitHubPATSecretKey]) != "ghp_keep" {
		t.Fatalf("unexpected secret data: %+v", sec.Data)
	}

	deploy, err := kube.AppsV1().Deployments(install.DefaultSystemNamespace).Get(ctx, sandbox.DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get deployment: %v", err)
	}
	if *deploy.Spec.Replicas != 0 {
		t.Fatalf("ada login --api-key must not wake ada-gateway; replicas=%d", *deploy.Spec.Replicas)
	}

	t.Setenv("GEMINI_API_KEY", "gem-from-env")
	val, err := resolveAPIKeyValue(directAPIKeyProviders["gemini"], "", nil, &out)
	if err != nil || val != "gem-from-env" {
		t.Fatalf("resolveAPIKeyValue env: got (%q, %v), want (gem-from-env, nil)", val, err)
	}

	execArgs := buildOAuthExecArgs("ada-system", "ada-gateway-abc", "-antigravity-login")
	wantArgs := "-n ada-system exec -it ada-gateway-abc -c cliproxy -- /CLIProxyAPI/CLIProxyAPI -antigravity-login -config /CLIProxyAPI/config.yaml --no-browser"
	if strings.Join(execArgs, " ") != wantArgs {
		t.Fatalf("oauth exec args:\n got: %s\nwant: %s", strings.Join(execArgs, " "), wantArgs)
	}
}

func TestDoctorIdleGatewayIsHealthy(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset(
		readyControllerDeployment(),
		isolationNetPol(),
		gatewayDeployment(0, 0, "v0.2.0", false),
		signingKeySecret(),
		gatewaySecrets(map[string][]byte{
			install.GitHubPATSecretKey: []byte("ghp_ok"),
			"openai-api-key":           []byte("sk-ok"),
		}),
	)
	kube.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{GitVersion: "v1.32.0"}

	dyn := newDoctorFakeDynamic(t, true, 0)
	runner := doctorRunner{
		kube:               kube,
		dynamic:            dyn,
		workloadsNamespace: install.DefaultWorkloadsNamespace,
		systemNamespace:    install.DefaultSystemNamespace,
		cliVersion:         "v0.2.0",
	}

	results := runner.run(ctx)
	var out bytes.Buffer
	if err := reportDoctorResults(&out, results); err != nil {
		t.Fatalf("expected healthy idle cluster to pass, got %v:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "[PASS] ada-gateway: idle (scaled to 0)") {
		t.Fatalf("expected idle gateway PASS message, got:\n%s", out.String())
	}

	// Verify doctor did NOT wake ada-gateway.
	deploy, _ := kube.AppsV1().Deployments(install.DefaultSystemNamespace).Get(ctx, sandbox.DefaultGatewayDeployment, metav1.GetOptions{})
	if *deploy.Spec.Replicas != 0 {
		t.Fatalf("ada doctor must not wake ada-gateway; replicas=%d", *deploy.Spec.Replicas)
	}
}

func TestDoctorActiveCLIProxyAndVersionChecks(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset(
		readyControllerDeployment(),
		isolationNetPol(),
		gatewayDeployment(1, 1, "v0.1.0", true),
		signingKeySecret(),
		gatewaySecrets(map[string][]byte{
			install.GitHubPATSecretKey:      []byte("ghp_ok"),
			install.CLIProxyConfigSecretKey: []byte("host: 127.0.0.1\n"),
		}),
	)
	kube.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{GitVersion: "v1.32.0"}
	dyn := newDoctorFakeDynamic(t, true, 1)

	// Version mismatch produces WARN (not FAIL).
	runner := doctorRunner{
		kube:               kube,
		dynamic:            dyn,
		workloadsNamespace: install.DefaultWorkloadsNamespace,
		systemNamespace:    install.DefaultSystemNamespace,
		cliVersion:         "v0.2.0",
	}
	results := runner.run(ctx)
	var out bytes.Buffer
	if err := reportDoctorResults(&out, results); err != nil {
		t.Fatalf("version mismatch should warn not fail, got %v:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "[WARN] version: mismatch (cli=v0.2.0, gateway=v0.1.0)") {
		t.Fatalf("expected version WARN, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "providers=[cliproxy]") {
		t.Fatalf("expected cliproxy provider pass, got:\n%s", out.String())
	}

	// CLI version "dev" ignores mismatch.
	runner.cliVersion = "dev"
	out.Reset()
	if err := reportDoctorResults(&out, runner.run(ctx)); err != nil {
		t.Fatalf("dev version check failed: %v", err)
	}
	if !strings.Contains(out.String(), "[PASS] version: cli=dev, gateway=v0.1.0") {
		t.Fatalf("expected dev version PASS, got:\n%s", out.String())
	}
}

func TestDoctorFailureCases(t *testing.T) {
	ctx := context.Background()

	t.Run("scaled to 0 with running sandbox fails", func(t *testing.T) {
		kube := fake.NewClientset(
			readyControllerDeployment(),
			isolationNetPol(),
			gatewayDeployment(0, 0, "v0.2.0", false),
			signingKeySecret(),
			gatewaySecrets(map[string][]byte{
				install.GitHubPATSecretKey: []byte("ghp_ok"),
				"openai-api-key":           []byte("sk-ok"),
			}),
		)
		kube.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{GitVersion: "v1.32.0"}
		dyn := newDoctorFakeDynamic(t, true, 2)

		runner := doctorRunner{
			kube:               kube,
			dynamic:            dyn,
			workloadsNamespace: install.DefaultWorkloadsNamespace,
			systemNamespace:    install.DefaultSystemNamespace,
			cliVersion:         "v0.2.0",
		}
		var out bytes.Buffer
		if err := reportDoctorResults(&out, runner.run(ctx)); err == nil {
			t.Fatalf("expected failure when gateway is scaled to 0 with running sandboxes:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "[FAIL] ada-gateway: scaled to 0 while 2 sandbox(es) exist") {
			t.Fatalf("unexpected output:\n%s", out.String())
		}
	})

	t.Run("missing provider credentials and missing netpol fail", func(t *testing.T) {
		kube := fake.NewClientset(
			readyControllerDeployment(),
			gatewayDeployment(0, 0, "v0.2.0", false),
			signingKeySecret(),
			gatewaySecrets(map[string][]byte{
				install.GitHubPATSecretKey: []byte("ghp_ok"),
			}),
		)
		kube.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{GitVersion: "v1.32.0"}
		dyn := newDoctorFakeDynamic(t, false, 0)

		runner := doctorRunner{
			kube:               kube,
			dynamic:            dyn,
			workloadsNamespace: install.DefaultWorkloadsNamespace,
			systemNamespace:    install.DefaultSystemNamespace,
			cliVersion:         "v0.2.0",
		}
		var out bytes.Buffer
		err := reportDoctorResults(&out, runner.run(ctx))
		if err == nil {
			t.Fatalf("expected failures, got nil:\n%s", out.String())
		}
		for _, want := range []string{
			"[FAIL] agent-sandbox: CRD sandboxes.agents.x-k8s.io not installed",
			"[FAIL] network-policy:",
			"[FAIL] secrets: no model provider credentials configured",
		} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("expected %q in output:\n%s", want, out.String())
			}
		}
	})
}

func newDoctorFakeDynamic(t *testing.T, withCRD bool, sandboxCount int) *dynamicfake.FakeDynamicClient {
	t.Helper()
	scheme := runtime.NewScheme()
	listKinds := map[schema.GroupVersionResource]string{
		crdGVR:             "CustomResourceDefinitionList",
		sandbox.SandboxGVR: "SandboxList",
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds)
	ctx := context.Background()
	if withCRD {
		if _, err := client.Resource(crdGVR).Create(ctx, &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "apiextensions.k8s.io/v1",
				"kind":       "CustomResourceDefinition",
				"metadata": map[string]any{
					"name": install.AgentSandboxCRDName,
				},
			},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create fake CRD: %v", err)
		}
	}
	for i := 0; i < sandboxCount; i++ {
		if _, err := client.Resource(sandbox.SandboxGVR).Namespace(install.DefaultWorkloadsNamespace).Create(ctx, &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": sandbox.SandboxGroupVersion.String(),
				"kind":       sandbox.SandboxKind,
				"metadata": map[string]any{
					"name":      "sb-" + string(rune('a'+i)),
					"namespace": install.DefaultWorkloadsNamespace,
					"labels": map[string]any{
						sandbox.ManagedByLabel: sandbox.ManagedByValue,
					},
				},
			},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create fake sandbox: %v", err)
		}
	}
	return client
}

func readyControllerDeployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      install.AgentSandboxControllerName,
			Namespace: install.AgentSandboxSystemNamespace,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
		},
		Status: appsv1.DeploymentStatus{
			ReadyReplicas: 1,
		},
	}
}

func isolationNetPol() *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      install.SandboxIsolationPolicyName,
			Namespace: install.DefaultWorkloadsNamespace,
		},
	}
}

func gatewayDeployment(replicas, ready int32, ver string, withCLIProxy bool) *appsv1.Deployment {
	containers := []corev1.Container{
		{
			Name:  sandbox.DefaultGatewayDeployment,
			Image: "ghcr.io/leomcl/ada-gateway:" + ver,
		},
	}
	if withCLIProxy {
		containers = append(containers, corev1.Container{
			Name:  install.CLIProxyContainerName,
			Image: install.CLIProxyImage,
		})
	}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      sandbox.DefaultGatewayDeployment,
			Namespace: install.DefaultSystemNamespace,
			Annotations: map[string]string{
				install.VersionAnnotation: ver,
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: containers,
				},
			},
		},
		Status: appsv1.DeploymentStatus{
			ReadyReplicas: ready,
		},
	}
}

func signingKeySecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      install.SigningKeySecretName,
			Namespace: install.DefaultSystemNamespace,
		},
		Data: map[string][]byte{
			install.SigningKeySecretKey: []byte("0123456789abcdef"),
		},
	}
}

func gatewaySecrets(data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      install.GatewaySecretsName,
			Namespace: install.DefaultSystemNamespace,
		},
		Data: data,
	}
}
