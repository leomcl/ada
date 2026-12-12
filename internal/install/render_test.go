package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	"github.com/leomcl/ada/internal/gateway"
	"github.com/leomcl/ada/internal/sandbox"
)

func TestRenderStatelessDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CLIVersion = "v0.3.0"

	rendered, err := Render(cfg, RenderOptions{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	if len(rendered.Objects) < 15 {
		t.Fatalf("expected full manifest set, got %d objects", len(rendered.Objects))
	}
	if rendered.Objects[0].GetKind() != "CustomResourceDefinition" || rendered.Objects[0].GetName() != AgentSandboxCRDName {
		t.Fatalf("expected CRD first, got %s/%s", rendered.Objects[0].GetKind(), rendered.Objects[0].GetName())
	}

	controllerObj := findObject(t, rendered.Objects, "Deployment", AgentSandboxSystemNamespace, AgentSandboxControllerName)
	var controllerDeploy appsv1.Deployment
	mustFromUnstructured(t, controllerObj, &controllerDeploy)

	if controllerDeploy.Spec.Template.Spec.TerminationGracePeriodSeconds == nil || *controllerDeploy.Spec.Template.Spec.TerminationGracePeriodSeconds != 25 {
		t.Fatalf("controller terminationGracePeriodSeconds: got %v, want 25", controllerDeploy.Spec.Template.Spec.TerminationGracePeriodSeconds)
	}
	if got := controllerDeploy.Spec.Template.Spec.NodeSelector["cloud.google.com/gke-spot"]; got != "true" {
		t.Fatalf("controller spot nodeSelector: got %q, want true", got)
	}
	ctrlContainer := findContainer(t, controllerDeploy.Spec.Template.Spec.Containers, AgentSandboxControllerName)
	assertFixedResources(t, ctrlContainer.Resources, "100m", "256Mi")

	netpolObj := findObject(t, rendered.Objects, "NetworkPolicy", DefaultWorkloadsNamespace, SandboxIsolationPolicyName)
	var netpol networkingv1.NetworkPolicy
	mustFromUnstructured(t, netpolObj, &netpol)
	if len(netpol.Spec.Egress) != 3 {
		t.Fatalf("expected 3 egress rules, got %d", len(netpol.Spec.Egress))
	}
	if got := netpol.Spec.Egress[0].To[1].IPBlock.CIDR; got != DefaultNodeLocalDNSIP {
		t.Fatalf("nodeLocalDNSIP: got %q, want %q", got, DefaultNodeLocalDNSIP)
	}

	quotaObj := findObject(t, rendered.Objects, "ResourceQuota", DefaultWorkloadsNamespace, SandboxQuotaName)
	var quota corev1.ResourceQuota
	mustFromUnstructured(t, quotaObj, &quota)
	if got := quota.Spec.Hard[corev1.ResourcePods]; got.Cmp(resource.MustParse("10")) != 0 {
		t.Fatalf("quota pods: got %s, want 10", got.String())
	}

	cmObj := findObject(t, rendered.Objects, "ConfigMap", DefaultSystemNamespace, GatewayConfigMapName)
	var cm corev1.ConfigMap
	mustFromUnstructured(t, cmObj, &cm)
	tmpGatewayPath := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(tmpGatewayPath, []byte(cm.Data["gateway.yaml"]), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	loadedSettings, err := gateway.LoadSettings(tmpGatewayPath)
	if err != nil {
		t.Fatalf("rendered gateway.yaml failed gateway.LoadSettings: %v\n%s", err, cm.Data["gateway.yaml"])
	}
	if loadedSettings.ListenAddr != ":8080" || !loadedSettings.ScaleToZero.Enabled || loadedSettings.ScaleToZero.IdleTimeout.Duration != 10*time.Minute || loadedSettings.CLIProxy.Enabled {
		t.Fatalf("unexpected gateway settings: %+v", loadedSettings)
	}

	if hasObject(rendered.Objects, "PersistentVolumeClaim", DefaultSystemNamespace, CLIProxyPVCName) {
		t.Fatal("did not expect cliproxy-state PVC when cliproxy is disabled")
	}

	gwObj := findObject(t, rendered.Objects, "Deployment", DefaultSystemNamespace, sandbox.DefaultGatewayDeployment)
	var gwDeploy appsv1.Deployment
	mustFromUnstructured(t, gwObj, &gwDeploy)
	if gwDeploy.Spec.Replicas == nil || *gwDeploy.Spec.Replicas != 0 {
		t.Fatalf("expected initial replicas=0, got %v", gwDeploy.Spec.Replicas)
	}
	if len(gwDeploy.Spec.Template.Spec.NodeSelector) != 0 {
		t.Fatalf("ada-gateway must not have Spot nodeSelector, got %v", gwDeploy.Spec.Template.Spec.NodeSelector)
	}
	if gwDeploy.Annotations[VersionAnnotation] != "v0.3.0" || gwDeploy.Labels[VersionAnnotation] != "v0.3.0" {
		t.Fatalf("expected version v0.3.0, got annotations=%v labels=%v", gwDeploy.Annotations, gwDeploy.Labels)
	}
	if gwDeploy.Spec.Template.Annotations[ConfigSHAAnnotation] != rendered.ConfigSHA {
		t.Fatalf("config-sha mismatch: got %q, want %q", gwDeploy.Spec.Template.Annotations[ConfigSHAAnnotation], rendered.ConfigSHA)
	}
	if gwDeploy.Spec.Template.Spec.AutomountServiceAccountToken == nil || *gwDeploy.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatal("expected automountServiceAccountToken=false on ada-gateway pod")
	}
	if len(gwDeploy.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("expected 1 container in stateless mode, got %d", len(gwDeploy.Spec.Template.Spec.Containers))
	}
	gwContainer := gwDeploy.Spec.Template.Spec.Containers[0]
	if gwContainer.Image != "ghcr.io/leomcl/ada-gateway:v0.3.0" {
		t.Fatalf("gateway image: got %q, want ghcr.io/leomcl/ada-gateway:v0.3.0", gwContainer.Image)
	}
	assertFixedResources(t, gwContainer.Resources, "250m", "512Mi")
	if gwContainer.SecurityContext == nil || !ptr.Deref(gwContainer.SecurityContext.RunAsNonRoot, false) || !ptr.Deref(gwContainer.SecurityContext.ReadOnlyRootFilesystem, false) {
		t.Fatalf("unexpected gateway securityContext: %+v", gwContainer.SecurityContext)
	}
	if gwDeploy.Spec.Strategy.Type == appsv1.RecreateDeploymentStrategyType {
		t.Fatal("did not expect Recreate strategy when cliproxy is disabled")
	}
}

func TestRenderDevVersionAndControllerNoSpot(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CLIVersion = "dev"
	cfg.ControllerSpot = false
	cfg.MaxSandboxes = 25
	cfg.WorkloadsNamespace = "custom-workloads"
	cfg.SystemNamespace = "custom-system"
	cfg.NodeLocalDNSIP = "169.254.20.20/32"

	rendered, err := Render(cfg, RenderOptions{PreserveReplicas: ptr.To(int32(1))})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	controllerObj := findObject(t, rendered.Objects, "Deployment", AgentSandboxSystemNamespace, AgentSandboxControllerName)
	var controllerDeploy appsv1.Deployment
	mustFromUnstructured(t, controllerObj, &controllerDeploy)
	if len(controllerDeploy.Spec.Template.Spec.NodeSelector) != 0 {
		t.Fatalf("expected no nodeSelector when controllerSpot=false, got %v", controllerDeploy.Spec.Template.Spec.NodeSelector)
	}

	gwObj := findObject(t, rendered.Objects, "Deployment", "custom-system", sandbox.DefaultGatewayDeployment)
	var gwDeploy appsv1.Deployment
	mustFromUnstructured(t, gwObj, &gwDeploy)
	if *gwDeploy.Spec.Replicas != 1 {
		t.Fatalf("expected preserved replicas=1, got %d", *gwDeploy.Spec.Replicas)
	}
	if got := gwDeploy.Spec.Template.Spec.Containers[0].Image; got != "ghcr.io/leomcl/ada-gateway:latest" {
		t.Fatalf("dev gateway image: got %q, want latest", got)
	}

	quotaObj := findObject(t, rendered.Objects, "ResourceQuota", "custom-workloads", SandboxQuotaName)
	var quota corev1.ResourceQuota
	mustFromUnstructured(t, quotaObj, &quota)
	if got := quota.Spec.Hard[corev1.ResourcePods]; got.Cmp(resource.MustParse("25")) != 0 {
		t.Fatalf("quota pods: got %s, want 25", got.String())
	}

	netpolObj := findObject(t, rendered.Objects, "NetworkPolicy", "custom-workloads", SandboxIsolationPolicyName)
	var netpol networkingv1.NetworkPolicy
	mustFromUnstructured(t, netpolObj, &netpol)
	if got := netpol.Spec.Egress[0].To[1].IPBlock.CIDR; got != "169.254.20.20/32" {
		t.Fatalf("nodeLocalDNSIP: got %q, want 169.254.20.20/32", got)
	}
	if got := netpol.Spec.Egress[1].To[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]; got != "custom-system" {
		t.Fatalf("gateway namespace in netpol: got %q, want custom-system", got)
	}
}

func TestRenderCLIProxyEnabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Gateway.CLIProxy.Enabled = true
	cfg.GatewayImage = "ghcr.io/example/ada-gateway:custom"

	rendered, err := Render(cfg, RenderOptions{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	pvcObj := findObject(t, rendered.Objects, "PersistentVolumeClaim", DefaultSystemNamespace, CLIProxyPVCName)
	var pvc corev1.PersistentVolumeClaim
	mustFromUnstructured(t, pvcObj, &pvc)
	if len(pvc.Spec.AccessModes) != 1 || pvc.Spec.AccessModes[0] != corev1.ReadWriteOnce {
		t.Fatalf("pvc accessModes: %+v", pvc.Spec.AccessModes)
	}
	if got := pvc.Spec.Resources.Requests[corev1.ResourceStorage]; got.Cmp(resource.MustParse("1Gi")) != 0 {
		t.Fatalf("pvc storage: got %s, want 1Gi", got.String())
	}

	gwObj := findObject(t, rendered.Objects, "Deployment", DefaultSystemNamespace, sandbox.DefaultGatewayDeployment)
	var gwDeploy appsv1.Deployment
	mustFromUnstructured(t, gwObj, &gwDeploy)

	if gwDeploy.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType {
		t.Fatalf("expected Recreate strategy, got %q", gwDeploy.Spec.Strategy.Type)
	}
	if len(gwDeploy.Spec.Template.Spec.Containers) != 2 {
		t.Fatalf("expected 2 containers with cliproxy, got %d", len(gwDeploy.Spec.Template.Spec.Containers))
	}

	gwContainer := findContainer(t, gwDeploy.Spec.Template.Spec.Containers, sandbox.DefaultGatewayDeployment)
	if gwContainer.Image != "ghcr.io/example/ada-gateway:custom" {
		t.Fatalf("custom gateway image: got %q", gwContainer.Image)
	}
	assertFixedResources(t, gwContainer.Resources, "125m", "256Mi")
	hasCLIProxyEnv := false
	for _, env := range gwContainer.Env {
		if env.Name == "CLIPROXY_API_KEY" {
			hasCLIProxyEnv = true
		}
	}
	if !hasCLIProxyEnv {
		t.Fatal("expected CLIPROXY_API_KEY env var on ada-gateway")
	}

	sidecar := findContainer(t, gwDeploy.Spec.Template.Spec.Containers, CLIProxyContainerName)
	if sidecar.Image != CLIProxyImage {
		t.Fatalf("cliproxy image: got %q, want %q", sidecar.Image, CLIProxyImage)
	}
	assertFixedResources(t, sidecar.Resources, "125m", "256Mi")
	if sidecar.LivenessProbe == nil || sidecar.LivenessProbe.Exec == nil || !strings.Contains(strings.Join(sidecar.LivenessProbe.Exec.Command, " "), "/dev/tcp/127.0.0.1/8317") {
		t.Fatalf("unexpected cliproxy liveness probe: %+v", sidecar.LivenessProbe)
	}
	if sidecar.ReadinessProbe == nil || sidecar.ReadinessProbe.Exec == nil || !strings.Contains(strings.Join(sidecar.ReadinessProbe.Exec.Command, " "), "/dev/tcp/127.0.0.1/8317") {
		t.Fatalf("unexpected cliproxy readiness probe: %+v", sidecar.ReadinessProbe)
	}
	for _, vm := range sidecar.VolumeMounts {
		if vm.Name == "kube-api-access" {
			t.Fatal("cliproxy sidecar must NOT mount kube-api-access")
		}
	}
}

func TestRenderConfigSHAStabilityAndChange(t *testing.T) {
	cfg1 := DefaultConfig()
	r1, err := Render(cfg1, RenderOptions{})
	if err != nil {
		t.Fatalf("Render 1: %v", err)
	}
	r2, err := Render(cfg1, RenderOptions{})
	if err != nil {
		t.Fatalf("Render 2: %v", err)
	}
	if r1.ConfigSHA != r2.ConfigSHA {
		t.Fatalf("ConfigSHA not stable: %q vs %q", r1.ConfigSHA, r2.ConfigSHA)
	}

	cfg2 := DefaultConfig()
	cfg2.Gateway.ScaleToZero.IdleTimeout = metav1.Duration{Duration: 20 * time.Minute}
	r3, err := Render(cfg2, RenderOptions{})
	if err != nil {
		t.Fatalf("Render 3: %v", err)
	}
	if r3.ConfigSHA == r1.ConfigSHA {
		t.Fatal("expected ConfigSHA to change when gateway.yaml changes")
	}
}

func TestRenderYAMLMultiDoc(t *testing.T) {
	rendered, err := Render(DefaultConfig(), RenderOptions{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	out, err := RenderYAML(rendered.Objects)
	if err != nil {
		t.Fatalf("RenderYAML: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "kind: CustomResourceDefinition") || !strings.Contains(text, "kind: ResourceQuota") || !strings.Contains(text, "kind: Deployment") {
		t.Fatal("rendered YAML missing expected kinds")
	}
	if strings.Contains(text, "creationTimestamp: null") {
		t.Fatal("rendered YAML should not include creationTimestamp: null")
	}
}

func findObject(t *testing.T, objects []*unstructured.Unstructured, kind, namespace, name string) *unstructured.Unstructured {
	t.Helper()
	for _, obj := range objects {
		if obj.GetKind() == kind && obj.GetNamespace() == namespace && obj.GetName() == name {
			return obj
		}
	}
	t.Fatalf("object %s/%s/%s not found", kind, namespace, name)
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

func mustFromUnstructured(t *testing.T, u *unstructured.Unstructured, out any) {
	t.Helper()
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, out); err != nil {
		t.Fatalf("FromUnstructured(%s/%s): %v", u.GetKind(), u.GetName(), err)
	}
}

func findContainer(t *testing.T, containers []corev1.Container, name string) corev1.Container {
	t.Helper()
	for _, c := range containers {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("container %q not found", name)
	return corev1.Container{}
}

func assertFixedResources(t *testing.T, res corev1.ResourceRequirements, cpu, mem string) {
	t.Helper()
	wantCPU := resource.MustParse(cpu)
	wantMem := resource.MustParse(mem)
	if got := res.Requests[corev1.ResourceCPU]; got.Cmp(wantCPU) != 0 {
		t.Fatalf("cpu request: got %s, want %s", got.String(), cpu)
	}
	if got := res.Limits[corev1.ResourceCPU]; got.Cmp(wantCPU) != 0 {
		t.Fatalf("cpu limit: got %s, want %s", got.String(), cpu)
	}
	if got := res.Requests[corev1.ResourceMemory]; got.Cmp(wantMem) != 0 {
		t.Fatalf("memory request: got %s, want %s", got.String(), mem)
	}
	if got := res.Limits[corev1.ResourceMemory]; got.Cmp(wantMem) != 0 {
		t.Fatalf("memory limit: got %s, want %s", got.String(), mem)
	}
}
