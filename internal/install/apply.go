package install

import (
	"context"
	"fmt"
	"net/http"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/leomcl/ada/internal/sandbox"
)

type Applier struct {
	Kube    kubernetes.Interface
	Dynamic dynamic.Interface
	Mapper  meta.RESTMapper
}

type ApplyOptions struct {
	GitHubPAT  string
	DryRun     bool
	ResolvePAT func(ctx context.Context) (string, error)
	HTTPClient *http.Client
}

type ApplyResult struct {
	Applied                 []string
	DryRunMissingNamespaces map[string]int
	Secrets                 SecretResult
	ConfigSHA               string
	GatewayReplicas         int32
	GatewayImage            string
}

func NewApplier() (*Applier, error) {
	cfg, err := LoadKubeConfig()
	if err != nil {
		return nil, err
	}
	kubeClient, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create kubernetes client: %w", err)
	}
	dynamicClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create dynamic client: %w", err)
	}
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(kubeClient.Discovery()))
	return &Applier{
		Kube:    kubeClient,
		Dynamic: dynamicClient,
		Mapper:  mapper,
	}, nil
}

func LoadKubeConfig() (*rest.Config, error) {
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err == nil {
		return cfg, nil
	}
	inClusterCfg, inClusterErr := rest.InClusterConfig()
	if inClusterErr == nil {
		return inClusterCfg, nil
	}
	return nil, fmt.Errorf("load kubeconfig: %w", err)
}

func (a *Applier) Apply(ctx context.Context, cfg Config, opts ApplyOptions) (*ApplyResult, error) {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	var preserveReplicas *int32
	existingDeploy, err := a.Kube.AppsV1().Deployments(cfg.SystemNamespace).Get(ctx, sandbox.DefaultGatewayDeployment, metav1.GetOptions{})
	if err == nil && existingDeploy.Spec.Replicas != nil {
		r := *existingDeploy.Spec.Replicas
		preserveReplicas = &r
	} else if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("get existing deployment %s/%s: %w", cfg.SystemNamespace, sandbox.DefaultGatewayDeployment, err)
	}

	var upstreamObjects []*unstructured.Unstructured
	if !cfg.SkipController {
		var loadErr error
		upstreamObjects, loadErr = LoadAgentSandboxObjects(ctx, UpstreamOptions{
			ManifestFile:   cfg.AgentSandboxManifest,
			ControllerSpot: cfg.ControllerSpot,
			HTTPClient:     opts.HTTPClient,
		})
		if loadErr != nil {
			return nil, loadErr
		}
	}

	rendered, err := Render(cfg, RenderOptions{
		PreserveReplicas: preserveReplicas,
		UpstreamObjects:  upstreamObjects,
	})
	if err != nil {
		return nil, err
	}

	var bootstrap, remaining []*unstructured.Unstructured
	for _, obj := range rendered.Objects {
		if obj.GetKind() == "CustomResourceDefinition" || obj.GetKind() == "Namespace" {
			bootstrap = append(bootstrap, obj)
		} else {
			remaining = append(remaining, obj)
		}
	}

	var missingNamespaces map[string]bool
	var missingCounts map[string]int
	if opts.DryRun {
		targetNamespaces := []string{cfg.WorkloadsNamespace, cfg.SystemNamespace}
		if !cfg.SkipController {
			targetNamespaces = append(targetNamespaces, AgentSandboxSystemNamespace)
		}
		missingNamespaces = make(map[string]bool)
		missingCounts = make(map[string]int)
		for _, ns := range targetNamespaces {
			if _, err := a.Kube.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err != nil {
				if apierrors.IsNotFound(err) {
					missingNamespaces[ns] = true
					continue
				}
				return nil, fmt.Errorf("get namespace %s: %w", ns, err)
			}
		}
	}

	result := &ApplyResult{
		ConfigSHA:       rendered.ConfigSHA,
		GatewayReplicas: rendered.GatewayReplicas,
		GatewayImage:    cfg.ResolvedGatewayImage(),
	}

	for _, obj := range bootstrap {
		if err := a.applyObject(ctx, obj, opts.DryRun); err != nil {
			return nil, err
		}
		result.Applied = append(result.Applied, formatObjectRef(obj))
	}

	if opts.DryRun && missingNamespaces[cfg.SystemNamespace] {
		missingCounts[cfg.SystemNamespace] += 2
		result.Secrets = SecretResult{
			SigningKeyAction:     "skipped (namespace not yet created)",
			GatewaySecretsAction: "skipped (namespace not yet created)",
		}
	} else {
		secretResult, err := EnsureSecrets(ctx, a.Kube, SecretOptions{
			SystemNamespace: cfg.SystemNamespace,
			CLIProxyEnabled: cfg.Gateway.CLIProxy.Enabled,
			GitHubPAT:       opts.GitHubPAT,
			DryRun:          opts.DryRun,
			ResolvePAT:      opts.ResolvePAT,
		})
		if err != nil {
			return nil, err
		}
		result.Secrets = secretResult
	}

	for _, obj := range remaining {
		if ns := obj.GetNamespace(); opts.DryRun && ns != "" && missingNamespaces[ns] {
			missingCounts[ns]++
			continue
		}
		if err := a.applyObject(ctx, obj, opts.DryRun); err != nil {
			return nil, err
		}
		result.Applied = append(result.Applied, formatObjectRef(obj))
	}

	if len(missingCounts) > 0 {
		result.DryRunMissingNamespaces = missingCounts
	}

	return result, nil
}

func (a *Applier) applyObject(ctx context.Context, obj *unstructured.Unstructured, dryRun bool) error {
	gvk := obj.GroupVersionKind()
	mapping, err := a.Mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return fmt.Errorf("resolve REST mapping for %s: %w", gvk.String(), err)
	}

	applyOpts := metav1.ApplyOptions{
		FieldManager: FieldManager,
		Force:        true,
	}
	if dryRun {
		applyOpts.DryRun = []string{metav1.DryRunAll}
	}

	var resourceClient dynamic.ResourceInterface
	if mapping.Scope.Name() == meta.RESTScopeNameNamespace {
		resourceClient = a.Dynamic.Resource(mapping.Resource).Namespace(obj.GetNamespace())
	} else {
		resourceClient = a.Dynamic.Resource(mapping.Resource)
	}

	if _, err := resourceClient.Apply(ctx, obj.GetName(), obj, applyOpts); err != nil {
		return fmt.Errorf("apply %s: %w", formatObjectRef(obj), err)
	}
	return nil
}

func formatObjectRef(obj *unstructured.Unstructured) string {
	if ns := obj.GetNamespace(); ns != "" {
		return fmt.Sprintf("%s/%s/%s", obj.GetKind(), ns, obj.GetName())
	}
	return fmt.Sprintf("%s/%s", obj.GetKind(), obj.GetName())
}
