package install

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/leomcl/ada/internal/sandbox"
)

type UninstallOptions struct {
	WorkloadsNamespace string
	SystemNamespace    string
	KeepSecrets        bool
	IncludeController  bool
}

type UninstallResult struct {
	Deleted  []string
	NotFound []string
}

type resourceTarget struct {
	gvk       schema.GroupVersionKind
	namespace string
	name      string
}

func (a *Applier) Uninstall(ctx context.Context, opts UninstallOptions) (*UninstallResult, error) {
	workloadsNs := stringOrDefault(opts.WorkloadsNamespace, DefaultWorkloadsNamespace)
	systemNs := stringOrDefault(opts.SystemNamespace, DefaultSystemNamespace)

	targets := []resourceTarget{
		{gvk: schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, namespace: systemNs, name: sandbox.DefaultGatewayDeployment},
		{gvk: schema.GroupVersionKind{Version: "v1", Kind: "Service"}, namespace: systemNs, name: GatewayServiceName},
		{gvk: schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}, namespace: systemNs, name: GatewayConfigMapName},
		{gvk: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "RoleBinding"}, namespace: systemNs, name: GatewayScalerRBACName},
		{gvk: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"}, namespace: systemNs, name: GatewayScalerRBACName},
		{gvk: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "RoleBinding"}, namespace: workloadsNs, name: GatewayWorkloadsRBACName},
		{gvk: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"}, namespace: workloadsNs, name: GatewayWorkloadsRBACName},
		{gvk: schema.GroupVersionKind{Version: "v1", Kind: "ServiceAccount"}, namespace: systemNs, name: GatewayServiceAccountName},
		{gvk: schema.GroupVersionKind{Group: "networking.k8s.io", Version: "v1", Kind: "NetworkPolicy"}, namespace: workloadsNs, name: SandboxIsolationPolicyName},
		{gvk: schema.GroupVersionKind{Version: "v1", Kind: "ResourceQuota"}, namespace: workloadsNs, name: SandboxQuotaName},
		{gvk: schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}, namespace: workloadsNs, name: TailscaleServeConfigMapName},
	}

	if !opts.KeepSecrets {
		targets = append(targets,
			resourceTarget{gvk: schema.GroupVersionKind{Version: "v1", Kind: "Secret"}, namespace: systemNs, name: SigningKeySecretName},
			resourceTarget{gvk: schema.GroupVersionKind{Version: "v1", Kind: "Secret"}, namespace: systemNs, name: GatewaySecretsName},
			resourceTarget{gvk: schema.GroupVersionKind{Version: "v1", Kind: "PersistentVolumeClaim"}, namespace: systemNs, name: CLIProxyPVCName},
		)
	}

	if opts.IncludeController {
		targets = append(targets,
			resourceTarget{gvk: schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}, name: AgentSandboxCRDName},
			resourceTarget{gvk: schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, namespace: AgentSandboxSystemNamespace, name: AgentSandboxControllerName},
			resourceTarget{gvk: schema.GroupVersionKind{Version: "v1", Kind: "Service"}, namespace: AgentSandboxSystemNamespace, name: AgentSandboxControllerName},
			resourceTarget{gvk: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRoleBinding"}, name: AgentSandboxControllerName},
			resourceTarget{gvk: schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"}, name: AgentSandboxControllerName},
			resourceTarget{gvk: schema.GroupVersionKind{Version: "v1", Kind: "ServiceAccount"}, namespace: AgentSandboxSystemNamespace, name: AgentSandboxControllerName},
			resourceTarget{gvk: schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}, name: AgentSandboxSystemNamespace},
		)
	}

	result := &UninstallResult{}
	for _, target := range targets {
		deleted, err := a.deleteTarget(ctx, target)
		if err != nil {
			return result, err
		}
		ref := formatTargetRef(target)
		if deleted {
			result.Deleted = append(result.Deleted, ref)
		} else {
			result.NotFound = append(result.NotFound, ref)
		}
	}
	return result, nil
}

func (a *Applier) deleteTarget(ctx context.Context, target resourceTarget) (bool, error) {
	mapping, err := a.Mapper.RESTMapping(target.gvk.GroupKind(), target.gvk.Version)
	if err != nil {
		if meta.IsNoMatchError(err) {
			return false, nil
		}
		return false, fmt.Errorf("resolve REST mapping for %s: %w", target.gvk.String(), err)
	}

	var resourceClient dynamic.ResourceInterface
	if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
		resourceClient = a.Dynamic.Resource(mapping.Resource).Namespace(target.namespace)
	} else {
		resourceClient = a.Dynamic.Resource(mapping.Resource)
	}

	err = resourceClient.Delete(ctx, target.name, metav1.DeleteOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("delete %s: %w", formatTargetRef(target), err)
	}
	return true, nil
}

func formatTargetRef(target resourceTarget) string {
	if target.namespace != "" {
		return fmt.Sprintf("%s/%s/%s", target.gvk.Kind, target.namespace, target.name)
	}
	return fmt.Sprintf("%s/%s", target.gvk.Kind, target.name)
}
