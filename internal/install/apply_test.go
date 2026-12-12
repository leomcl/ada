package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/leomcl/ada/internal/sandbox"
)

func newTestMapper() meta.RESTMapper {
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{
		{Group: "", Version: "v1"},
		{Group: "apps", Version: "v1"},
		{Group: "networking.k8s.io", Version: "v1"},
		{Group: "rbac.authorization.k8s.io", Version: "v1"},
		{Group: "apiextensions.k8s.io", Version: "v1"},
	})
	mapper.Add(schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}, meta.RESTScopeRoot)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Namespace"}, meta.RESTScopeRoot)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ServiceAccount"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Service"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ResourceQuota"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "PersistentVolumeClaim"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Secret"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "networking.k8s.io", Version: "v1", Kind: "NetworkPolicy"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "RoleBinding"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"}, meta.RESTScopeRoot)
	mapper.Add(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}, meta.RESTScopeRoot)
	return mapper
}

func TestApplierApplyPreservesLiveReplicasAndSecrets(t *testing.T) {
	kube := fake.NewClientset(
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: sandbox.DefaultGatewayDeployment, Namespace: DefaultSystemNamespace},
			Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(1))},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: SigningKeySecretName, Namespace: DefaultSystemNamespace},
			Data:       map[string][]byte{SigningKeySecretKey: []byte("existing-signing-key")},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: GatewaySecretsName, Namespace: DefaultSystemNamespace},
			Data: map[string][]byte{
				GitHubPATSecretKey: []byte("existing-pat"),
				"openai-api-key":   []byte("sk-existing"),
			},
		},
	)

	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	var appliedResources []string
	dyn.PrependReactor("patch", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		appliedResources = append(appliedResources, pa.GetResource().Resource+"/"+pa.GetName())
		return true, nil, nil
	})

	applier := &Applier{Kube: kube, Dynamic: dyn, Mapper: newTestMapper()}

	cfg := DefaultConfig()
	cfg.SkipController = true
	res, err := applier.Apply(context.Background(), cfg, ApplyOptions{})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.GatewayReplicas != 1 {
		t.Fatalf("expected preserved replicas=1, got %d", res.GatewayReplicas)
	}
	if res.Secrets.SigningKeyAction != "unchanged" || res.Secrets.GatewaySecretsAction != "unchanged" {
		t.Fatalf("expected secrets unchanged on upgrade, got %+v", res.Secrets)
	}
	if len(appliedResources) == 0 || !strings.HasPrefix(appliedResources[0], "namespaces/") {
		t.Fatalf("expected namespaces applied first, got %v", appliedResources)
	}

	sec, _ := kube.CoreV1().Secrets(DefaultSystemNamespace).Get(context.Background(), GatewaySecretsName, metav1.GetOptions{})
	if string(sec.Data["openai-api-key"]) != "sk-existing" {
		t.Fatalf("expected existing provider key preserved, got %q", string(sec.Data["openai-api-key"]))
	}
}

func TestApplierApplyWithUpstreamControllerAndUninstall(t *testing.T) {
	manifestPath := filepath.Join(t.TempDir(), "sandbox.yaml")
	if err := os.WriteFile(manifestPath, []byte(sampleUpstreamManifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	kube := fake.NewClientset()
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())

	var applied []string
	dyn.PrependReactor("patch", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		applied = append(applied, pa.GetResource().Resource)
		return true, nil, nil
	})
	var deleted []string
	dyn.PrependReactor("delete", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		da := action.(k8stesting.DeleteAction)
		deleted = append(deleted, da.GetResource().Resource+"/"+da.GetName())
		return true, nil, nil
	})

	applier := &Applier{Kube: kube, Dynamic: dyn, Mapper: newTestMapper()}

	cfg := DefaultConfig()
	cfg.AgentSandboxManifest = manifestPath
	if _, err := applier.Apply(context.Background(), cfg, ApplyOptions{GitHubPAT: "ghp_test"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(applied) == 0 || applied[0] != "customresourcedefinitions" {
		t.Fatalf("expected CRD applied first, got %v", applied)
	}

	unRes, err := applier.Uninstall(context.Background(), UninstallOptions{KeepSecrets: true})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(unRes.Deleted) == 0 {
		t.Fatal("expected resources deleted")
	}
	for _, d := range deleted {
		if strings.HasPrefix(d, "secrets/") {
			t.Fatalf("KeepSecrets=true should not delete %s", d)
		}
	}
}

func TestApplierApplyFreshScaleToZeroDisabled(t *testing.T) {
	kube := fake.NewClientset()
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	dyn.PrependReactor("patch", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, nil
	})

	applier := &Applier{Kube: kube, Dynamic: dyn, Mapper: newTestMapper()}
	cfg := DefaultConfig()
	cfg.SkipController = true
	cfg.Gateway.ScaleToZero.Enabled = false

	res, err := applier.Apply(context.Background(), cfg, ApplyOptions{GitHubPAT: "ghp_test"})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.GatewayReplicas != 1 {
		t.Fatalf("expected GatewayReplicas=1 on fresh install with scaleToZero disabled, got %d", res.GatewayReplicas)
	}
}

func TestApplierApplyDryRunOnEmptyCluster(t *testing.T) {
	manifestPath := filepath.Join(t.TempDir(), "sandbox.yaml")
	if err := os.WriteFile(manifestPath, []byte(sampleUpstreamManifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	kube := fake.NewClientset()
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	var appliedRefs []string
	dyn.PrependReactor("patch", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		if pa.GetNamespace() != "" {
			t.Errorf("dry-run on empty cluster must not apply namespaced resource %s/%s/%s", pa.GetResource().Resource, pa.GetNamespace(), pa.GetName())
		}
		appliedRefs = append(appliedRefs, pa.GetResource().Resource+"/"+pa.GetName())
		return true, nil, nil
	})

	applier := &Applier{Kube: kube, Dynamic: dyn, Mapper: newTestMapper()}
	cfg := DefaultConfig()
	cfg.AgentSandboxManifest = manifestPath

	res, err := applier.Apply(context.Background(), cfg, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("Apply dry-run on empty cluster: %v", err)
	}
	if len(appliedRefs) == 0 {
		t.Fatal("expected cluster-scoped objects (CRD, Namespaces) to be dry-run applied")
	}
	for _, ns := range []string{DefaultWorkloadsNamespace, DefaultSystemNamespace, AgentSandboxSystemNamespace} {
		if res.DryRunMissingNamespaces[ns] == 0 {
			t.Fatalf("expected skipped count for missing namespace %q, got %+v", ns, res.DryRunMissingNamespaces)
		}
	}
	secrets, err := kube.CoreV1().Secrets(DefaultSystemNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list secrets: %v", err)
	}
	if len(secrets.Items) != 0 {
		t.Fatalf("expected no secrets created on dry-run in missing namespace, got %d", len(secrets.Items))
	}
}

func TestApplierUninstallDeletesCRDBeforeController(t *testing.T) {
	kube := fake.NewClientset()
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	var deleted []string
	dyn.PrependReactor("delete", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		da := action.(k8stesting.DeleteAction)
		deleted = append(deleted, da.GetResource().Resource+"/"+da.GetName())
		return true, nil, nil
	})

	applier := &Applier{Kube: kube, Dynamic: dyn, Mapper: newTestMapper()}
	if _, err := applier.Uninstall(context.Background(), UninstallOptions{IncludeController: true}); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}

	crdIdx, deployIdx := -1, -1
	for i, d := range deleted {
		if d == "customresourcedefinitions/"+AgentSandboxCRDName {
			crdIdx = i
		}
		if d == "deployments/"+AgentSandboxControllerName {
			deployIdx = i
		}
	}
	if crdIdx == -1 || deployIdx == -1 {
		t.Fatalf("expected both CRD and controller deployment in deleted list, got %v", deleted)
	}
	if crdIdx >= deployIdx {
		t.Fatalf("expected CRD (idx %d) deleted before controller deployment (idx %d), got %v", crdIdx, deployIdx, deleted)
	}
}
