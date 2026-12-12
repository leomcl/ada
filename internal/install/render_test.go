package install

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	"github.com/leomcl/ada/internal/sandbox"
)

func findObject(t *testing.T, objects []*unstructured.Unstructured, kind, namespace, name string) *unstructured.Unstructured {
	t.Helper()
	for _, obj := range objects {
		if obj.GetKind() == kind && obj.GetNamespace() == namespace && obj.GetName() == name {
			return obj
		}
	}
	t.Fatalf("object %s %s/%s not found", kind, namespace, name)
	return nil
}

func hasObject(objects []*unstructured.Unstructured, kind, namespace, name string) bool {
	for _, obj := range objects {
		if obj.GetKind() == kind && obj.GetNamespace() == namespace && obj.GetName() == name {
			return true
		}
	}
	return false
}

func TestRenderDefaultStateless(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CLIVersion = "v0.2.0"

	rendered, err := Render(cfg, RenderOptions{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	if hasObject(rendered.Objects, "PersistentVolumeClaim", DefaultSystemNamespace, CLIProxyPVCName) {
		t.Fatal("default stateless install should not render cliproxy-state PVC")
	}

	var quota corev1.ResourceQuota
	quotaObj := findObject(t, rendered.Objects, "ResourceQuota", DefaultWorkloadsNamespace, SandboxQuotaName)
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(quotaObj.Object, &quota); err != nil {
		t.Fatalf("convert ResourceQuota: %v", err)
	}
	if got := quota.Spec.Hard[corev1.ResourcePods]; got.String() != "10" {
		t.Fatalf("expected pods quota 10, got %s", got.String())
	}

	var np networkingv1.NetworkPolicy
	npObj := findObject(t, rendered.Objects, "NetworkPolicy", DefaultWorkloadsNamespace, SandboxIsolationPolicyName)
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(npObj.Object, &np); err != nil {
		t.Fatalf("convert NetworkPolicy: %v", err)
	}
	if len(np.Spec.Egress) != 3 {
		t.Fatalf("expected 3 egress rules, got %d", len(np.Spec.Egress))
	}

	var deploy appsv1.Deployment
	deployObj := findObject(t, rendered.Objects, "Deployment", DefaultSystemNamespace, sandbox.DefaultGatewayDeployment)
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(deployObj.Object, &deploy); err != nil {
		t.Fatalf("convert ada-gateway Deployment: %v", err)
	}
	if deploy.Spec.Replicas == nil || *deploy.Spec.Replicas != 0 {
		t.Fatalf("expected initial replicas=0, got %v", deploy.Spec.Replicas)
	}
	if deploy.Annotations[VersionAnnotation] != "v0.2.0" {
		t.Fatalf("expected version annotation v0.2.0, got %q", deploy.Annotations[VersionAnnotation])
	}
	if deploy.Spec.Template.Annotations[ConfigSHAAnnotation] != rendered.ConfigSHA || rendered.ConfigSHA == "" {
		t.Fatalf("unexpected config-sha annotation: %q vs %q", deploy.Spec.Template.Annotations[ConfigSHAAnnotation], rendered.ConfigSHA)
	}
	if len(deploy.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("expected 1 container in stateless mode, got %d", len(deploy.Spec.Template.Spec.Containers))
	}
	gw := deploy.Spec.Template.Spec.Containers[0]
	if gw.Image != "ghcr.io/leomcl/ada-gateway:v0.2.0" {
		t.Fatalf("expected image ghcr.io/leomcl/ada-gateway:v0.2.0, got %q", gw.Image)
	}
	if gw.Resources.Requests.Cpu().String() != "250m" || gw.Resources.Requests.Memory().String() != "512Mi" {
		t.Fatalf("unexpected stateless resources: %+v", gw.Resources.Requests)
	}
	if deploy.Spec.Template.Spec.AutomountServiceAccountToken == nil || *deploy.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatal("expected automountServiceAccountToken=false on pod")
	}
}

func TestRenderCLIProxyEnabledAndConfigSHAChange(t *testing.T) {
	baseCfg := DefaultConfig()
	baseRendered, err := Render(baseCfg, RenderOptions{})
	if err != nil {
		t.Fatalf("Render base: %v", err)
	}

	cfg := DefaultConfig()
	cfg.Gateway.CLIProxy.Enabled = true
	cfg.Gateway.ScaleToZero.IdleTimeout = metav1.Duration{Duration: 5 * time.Minute}

	rendered, err := Render(cfg, RenderOptions{PreserveReplicas: ptr.To(int32(1))})
	if err != nil {
		t.Fatalf("Render cliproxy: %v", err)
	}

	if rendered.ConfigSHA == baseRendered.ConfigSHA {
		t.Fatal("expected ConfigSHA to change when gateway config changes")
	}
	findObject(t, rendered.Objects, "PersistentVolumeClaim", DefaultSystemNamespace, CLIProxyPVCName)

	var deploy appsv1.Deployment
	deployObj := findObject(t, rendered.Objects, "Deployment", DefaultSystemNamespace, sandbox.DefaultGatewayDeployment)
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(deployObj.Object, &deploy); err != nil {
		t.Fatalf("convert Deployment: %v", err)
	}
	if deploy.Spec.Replicas == nil || *deploy.Spec.Replicas != 1 {
		t.Fatalf("expected preserved replicas=1, got %v", deploy.Spec.Replicas)
	}
	if deploy.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType {
		t.Fatalf("expected Recreate strategy with cliproxy PVC, got %q", deploy.Spec.Strategy.Type)
	}
	if len(deploy.Spec.Template.Spec.Containers) != 2 {
		t.Fatalf("expected 2 containers with cliproxy, got %d", len(deploy.Spec.Template.Spec.Containers))
	}
	if deploy.Spec.Template.Spec.Containers[1].Image != CLIProxyImage {
		t.Fatalf("expected pinned cliproxy image %q, got %q", CLIProxyImage, deploy.Spec.Template.Spec.Containers[1].Image)
	}
}
