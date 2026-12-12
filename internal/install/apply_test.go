package install

import (
	"context"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/leomcl/ada/internal/sandbox"
)

func testRESTMapper() meta.RESTMapper {
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{
		{Version: "v1"},
		{Group: "apps", Version: "v1"},
		{Group: "networking.k8s.io", Version: "v1"},
		{Group: "rbac.authorization.k8s.io", Version: "v1"},
		{Group: "apiextensions.k8s.io", Version: "v1"},
	})
	add := func(group, version, kind string, scope meta.RESTScope) {
		mapper.Add(schema.GroupVersionKind{Group: group, Version: version, Kind: kind}, scope)
	}
	add("", "v1", "Namespace", meta.RESTScopeRoot)
	add("", "v1", "ServiceAccount", meta.RESTScopeNamespace)
	add("", "v1", "Service", meta.RESTScopeNamespace)
	add("", "v1", "ConfigMap", meta.RESTScopeNamespace)
	add("", "v1", "Secret", meta.RESTScopeNamespace)
	add("", "v1", "PersistentVolumeClaim", meta.RESTScopeNamespace)
	add("", "v1", "ResourceQuota", meta.RESTScopeNamespace)
	add("apps", "v1", "Deployment", meta.RESTScopeNamespace)
	add("networking.k8s.io", "v1", "NetworkPolicy", meta.RESTScopeNamespace)
	add("rbac.authorization.k8s.io", "v1", "Role", meta.RESTScopeNamespace)
	add("rbac.authorization.k8s.io", "v1", "RoleBinding", meta.RESTScopeNamespace)
	add("rbac.authorization.k8s.io", "v1", "ClusterRole", meta.RESTScopeRoot)
	add("rbac.authorization.k8s.io", "v1", "ClusterRoleBinding", meta.RESTScopeRoot)
	add("apiextensions.k8s.io", "v1", "CustomResourceDefinition", meta.RESTScopeRoot)
	return mapper
}

func TestApplierApplyInitialAndUpgradePreservesReplicas(t *testing.T) {
	ctx := context.Background()
	kube := fake.NewClientset()
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())

	type recordedApply struct {
		resource string
		name     string
		replicas *int64
		manager  string
		force    bool
		dryRun   []string
	}
	var applied []recordedApply

	dyn.PrependReactor("patch", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchActionImpl)
		if pa.GetPatchType() != types.ApplyPatchType {
			return false, nil, nil
		}
		var u unstructured.Unstructured
		if err := u.UnmarshalJSON(pa.GetPatch()); err != nil {
			return true, nil, err
		}
		var replicas *int64
		if r, found, err := unstructured.NestedInt64(u.Object, "spec", "replicas"); err != nil {
			return true, nil, err
		} else if found {
			replicas = &r
		}
		opts := pa.GetPatchOptions()
		applied = append(applied, recordedApply{
			resource: pa.GetResource().Resource,
			name:     pa.GetName(),
			replicas: replicas,
			manager:  opts.FieldManager,
			force:    ptr.Deref(opts.Force, false),
			dryRun:   opts.DryRun,
		})
		return true, &u, nil
	})

	applier := &Applier{Kube: kube, Dynamic: dyn, Mapper: testRESTMapper()}

	// Initial install: Deployment does not exist yet -> replicas=0.
	cfg := DefaultConfig()
	cfg.CLIVersion = "v0.4.0"
	res, err := applier.Apply(ctx, cfg, ApplyOptions{GitHubPAT: "ghp_test"})
	if err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	if res.GatewayReplicas != 0 {
		t.Fatalf("expected initial GatewayReplicas=0, got %d", res.GatewayReplicas)
	}
	if len(applied) == 0 {
		t.Fatal("expected SSA patches to be recorded")
	}
	if applied[0].resource != "customresourcedefinitions" {
		t.Fatalf("expected CRD applied first, got %s", applied[0].resource)
	}
	for _, rec := range applied {
		if rec.manager != FieldManager || !rec.force {
			t.Fatalf("expected fieldManager=%q force=true on %s/%s, got manager=%q force=%t", FieldManager, rec.resource, rec.name, rec.manager, rec.force)
		}
		if rec.resource == "deployments" && rec.name == sandbox.DefaultGatewayDeployment {
			if rec.replicas == nil || *rec.replicas != 0 {
				t.Fatalf("expected initial ada-gateway replicas=0, got %v", rec.replicas)
			}
		}
	}

	// Simulate active gateway scaled to 1 replica -> upgrade must preserve replicas=1!
	_, err = kube.AppsV1().Deployments(DefaultSystemNamespace).Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      sandbox.DefaultGatewayDeployment,
			Namespace: DefaultSystemNamespace,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create existing deployment: %v", err)
	}

	applied = nil
	res2, err := applier.Apply(ctx, cfg, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("upgrade dry-run Apply: %v", err)
	}
	if res2.GatewayReplicas != 1 {
		t.Fatalf("expected preserved GatewayReplicas=1 on upgrade, got %d", res2.GatewayReplicas)
	}
	foundGateway := false
	for _, rec := range applied {
		if !slices.Equal(rec.dryRun, []string{metav1.DryRunAll}) {
			t.Fatalf("expected DryRun=All on %s/%s, got %v", rec.resource, rec.name, rec.dryRun)
		}
		if rec.resource == "deployments" && rec.name == sandbox.DefaultGatewayDeployment {
			foundGateway = true
			if rec.replicas == nil || *rec.replicas != 1 {
				t.Fatalf("expected upgrade ada-gateway replicas=1, got %v", rec.replicas)
			}
		}
	}
	if !foundGateway {
		t.Fatal("ada-gateway deployment not applied during upgrade")
	}
}

func TestApplierUninstallOptions(t *testing.T) {
	ctx := context.Background()

	seedDynamic := func() *dynamicfake.FakeDynamicClient {
		scheme := runtime.NewScheme()
		_ = corev1.AddToScheme(scheme)
		objs := []runtime.Object{
			newUnstructured("apps/v1", "Deployment", DefaultSystemNamespace, sandbox.DefaultGatewayDeployment),
			newUnstructured("v1", "Service", DefaultSystemNamespace, GatewayServiceName),
			newUnstructured("v1", "ConfigMap", DefaultSystemNamespace, GatewayConfigMapName),
			newUnstructured("v1", "Secret", DefaultSystemNamespace, SigningKeySecretName),
			newUnstructured("v1", "Secret", DefaultSystemNamespace, GatewaySecretsName),
			newUnstructured("v1", "PersistentVolumeClaim", DefaultSystemNamespace, CLIProxyPVCName),
			newUnstructured("networking.k8s.io/v1", "NetworkPolicy", DefaultWorkloadsNamespace, SandboxIsolationPolicyName),
			newUnstructured("v1", "ResourceQuota", DefaultWorkloadsNamespace, SandboxQuotaName),
			newUnstructured("apps/v1", "Deployment", AgentSandboxSystemNamespace, AgentSandboxControllerName),
			newUnstructured("apiextensions.k8s.io/v1", "CustomResourceDefinition", "", AgentSandboxCRDName),
			newUnstructured("v1", "Namespace", "", AgentSandboxSystemNamespace),
		}
		return dynamicfake.NewSimpleDynamicClient(scheme, objs...)
	}

	t.Run("keep secrets and keep controller", func(t *testing.T) {
		applier := &Applier{Dynamic: seedDynamic(), Mapper: testRESTMapper()}
		res, err := applier.Uninstall(ctx, UninstallOptions{
			KeepSecrets:       true,
			IncludeController: false,
		})
		if err != nil {
			t.Fatalf("Uninstall: %v", err)
		}
		if slices.Contains(res.Deleted, "Secret/ada-system/ada-signing-key") ||
			slices.Contains(res.Deleted, "Secret/ada-system/ada-gateway-secrets") ||
			slices.Contains(res.Deleted, "PersistentVolumeClaim/ada-system/cliproxy-state") {
			t.Fatalf("secrets/pvc should not be deleted with KeepSecrets=true: %v", res.Deleted)
		}
		if slices.Contains(res.Deleted, "Deployment/agent-sandbox-system/agent-sandbox-controller") {
			t.Fatalf("controller should not be deleted with IncludeController=false: %v", res.Deleted)
		}
		if !slices.Contains(res.Deleted, "Deployment/ada-system/ada-gateway") ||
			!slices.Contains(res.Deleted, "NetworkPolicy/agent-sandbox-workloads/ada-sandbox-isolation") ||
			!slices.Contains(res.Deleted, "ResourceQuota/agent-sandbox-workloads/ada-sandbox-quota") {
			t.Fatalf("expected core ada resources deleted, got: %v", res.Deleted)
		}
	})

	t.Run("delete secrets and controller", func(t *testing.T) {
		applier := &Applier{Dynamic: seedDynamic(), Mapper: testRESTMapper()}
		res, err := applier.Uninstall(ctx, UninstallOptions{
			KeepSecrets:       false,
			IncludeController: true,
		})
		if err != nil {
			t.Fatalf("Uninstall: %v", err)
		}
		for _, want := range []string{
			"Deployment/ada-system/ada-gateway",
			"Secret/ada-system/ada-signing-key",
			"Secret/ada-system/ada-gateway-secrets",
			"PersistentVolumeClaim/ada-system/cliproxy-state",
			"Deployment/agent-sandbox-system/agent-sandbox-controller",
			"CustomResourceDefinition/sandboxes.agents.x-k8s.io",
			"Namespace/agent-sandbox-system",
		} {
			if !slices.Contains(res.Deleted, want) {
				t.Fatalf("expected %s to be deleted, got: %v", want, res.Deleted)
			}
		}
	})
}

func newUnstructured(apiVersion, kind, namespace, name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": apiVersion,
			"kind":       kind,
			"metadata": map[string]any{
				"name": name,
			},
		},
	}
	if namespace != "" {
		u.SetNamespace(namespace)
	}
	return u
}
