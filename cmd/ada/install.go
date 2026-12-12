package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/leomcl/ada/internal/install"
)

const (
	installUsage   = "usage: ada install [--gateway-image <image>] [--max-sandboxes 10] [--controller-spot=true] [--skip-controller] [--agent-sandbox-manifest <path>] [--node-local-dns-ip 169.254.20.10/32] [--namespace <ns>] [--system-namespace <ns>] [--cliproxy=false] [--github-pat <pat>] [--print-manifests] [--dry-run]"
	uninstallUsage = "usage: ada uninstall [--namespace <ns>] [--system-namespace <ns>] [--keep-secrets] [--include-controller]"
)

func runInstall(ctx context.Context, args []string) error {
	fullCfg, err := loadFullConfig()
	if err != nil {
		return err
	}
	cfg := fullCfg.Install
	prevWorkloadsNs := cfg.WorkloadsNamespace
	prevSystemNs := cfg.SystemNamespace

	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.StringVar(&cfg.GatewayImage, "gateway-image", cfg.GatewayImage, "ada-gateway container image override")
	fs.IntVar(&cfg.MaxSandboxes, "max-sandboxes", cfg.MaxSandboxes, "maximum concurrent sandbox pods (ResourceQuota)")
	fs.BoolVar(&cfg.ControllerSpot, "controller-spot", cfg.ControllerSpot, "schedule agent-sandbox-controller on GKE Spot nodes")
	fs.BoolVar(&cfg.SkipController, "skip-controller", cfg.SkipController, "skip installing upstream agent-sandbox controller and CRD (e.g. when managed via Helm)")
	fs.StringVar(&cfg.AgentSandboxManifest, "agent-sandbox-manifest", cfg.AgentSandboxManifest, "local path to agent-sandbox manifest YAML (default: download pinned release with SHA-256 verification)")
	fs.StringVar(&cfg.NodeLocalDNSIP, "node-local-dns-ip", cfg.NodeLocalDNSIP, "NodeLocal DNSCache CIDR allowed by sandbox egress NetworkPolicy")
	fs.StringVar(&cfg.WorkloadsNamespace, "namespace", cfg.WorkloadsNamespace, "workload namespace")
	fs.StringVar(&cfg.SystemNamespace, "system-namespace", cfg.SystemNamespace, "ada-gateway deployment namespace")
	fs.BoolVar(&cfg.Gateway.CLIProxy.Enabled, "cliproxy", cfg.Gateway.CLIProxy.Enabled, "enable CLIProxyAPI OAuth sidecar on ada-gateway")
	githubPAT := fs.String("github-pat", "", "GitHub PAT to seed ada-gateway-secrets when not already set (prefer GITHUB_PAT env var or gh auth token)")
	printManifests := fs.Bool("print-manifests", false, "print rendered manifests to stdout without touching the cluster")
	dryRun := fs.Bool("dry-run", false, "validate install via Kubernetes server-side dry-run")

	pos, err := parseFlags(fs, args, installUsage)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{installUsage}
	}

	if cfg.WorkloadsNamespace != prevWorkloadsNs && cfg.Gateway.WorkloadsNamespace == prevWorkloadsNs {
		cfg.Gateway.WorkloadsNamespace = cfg.WorkloadsNamespace
	}
	if cfg.SystemNamespace != prevSystemNs && cfg.Gateway.ScaleToZero.DeploymentNamespace == prevSystemNs {
		cfg.Gateway.ScaleToZero.DeploymentNamespace = cfg.SystemNamespace
	}
	cfg.CLIVersion = Version
	cfg = cfg.Normalized()

	if err := cfg.Validate(); err != nil {
		return err
	}

	if *printManifests {
		return writeRenderedManifests(ctx, os.Stdout, cfg)
	}

	applier, err := install.NewApplier()
	if err != nil {
		return err
	}

	result, err := applier.Apply(ctx, cfg, install.ApplyOptions{
		GitHubPAT: *githubPAT,
		DryRun:    *dryRun,
	})
	if err != nil {
		return err
	}

	prefix := ""
	if *dryRun {
		prefix = "(dry-run) "
	}
	fmt.Printf("%sapplied %d resources (gateway=%s replicas=%d config-sha=%.12s)\n",
		prefix, len(result.Applied), result.GatewayImage, result.GatewayReplicas, result.ConfigSHA)
	fmt.Printf("%ssecret %s/%s: %s\n", prefix, cfg.SystemNamespace, install.SigningKeySecretName, result.Secrets.SigningKeyAction)
	if len(result.Secrets.AddedGatewayKeys) > 0 {
		fmt.Printf("%ssecret %s/%s: %s (added: %s)\n",
			prefix, cfg.SystemNamespace, install.GatewaySecretsName, result.Secrets.GatewaySecretsAction, strings.Join(result.Secrets.AddedGatewayKeys, ", "))
	} else {
		fmt.Printf("%ssecret %s/%s: %s\n", prefix, cfg.SystemNamespace, install.GatewaySecretsName, result.Secrets.GatewaySecretsAction)
	}
	if len(result.DryRunMissingNamespaces) > 0 {
		namespaces := make([]string, 0, len(result.DryRunMissingNamespaces))
		for ns := range result.DryRunMissingNamespaces {
			namespaces = append(namespaces, ns)
		}
		slices.Sort(namespaces)
		parts := make([]string, 0, len(namespaces))
		for _, ns := range namespaces {
			parts = append(parts, fmt.Sprintf("%s (%d skipped)", ns, result.DryRunMissingNamespaces[ns]))
		}
		fmt.Printf("(dry-run) skipped namespace-scoped resources in non-existent namespaces: %s\n", strings.Join(parts, ", "))
	}
	return nil
}

func writeRenderedManifests(ctx context.Context, w io.Writer, cfg install.Config) error {
	var upstreamObjects []*unstructured.Unstructured
	if !cfg.SkipController {
		var err error
		upstreamObjects, err = install.LoadAgentSandboxObjects(ctx, install.UpstreamOptions{
			ManifestFile:   cfg.AgentSandboxManifest,
			ControllerSpot: cfg.ControllerSpot,
		})
		if err != nil {
			return err
		}
	}
	rendered, err := install.Render(cfg, install.RenderOptions{UpstreamObjects: upstreamObjects})
	if err != nil {
		return err
	}
	out, err := install.RenderYAML(rendered.Objects)
	if err != nil {
		return err
	}
	_, err = w.Write(out)
	return err
}

func runUninstall(ctx context.Context, args []string) error {
	fullCfg, err := loadFullConfig()
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	workloadsNs := fs.String("namespace", fullCfg.Install.WorkloadsNamespace, "workload namespace (preserved on uninstall for safety)")
	systemNs := fs.String("system-namespace", fullCfg.Install.SystemNamespace, "ada-gateway deployment namespace (preserved on uninstall for safety)")
	keepSecrets := fs.Bool("keep-secrets", false, "preserve ada-signing-key, ada-gateway-secrets, and cliproxy-state PVC")
	includeController := fs.Bool("include-controller", false, "also remove upstream agent-sandbox controller and CRD")

	pos, err := parseFlags(fs, args, uninstallUsage)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{uninstallUsage}
	}

	applier, err := install.NewApplier()
	if err != nil {
		return err
	}

	result, err := applier.Uninstall(ctx, install.UninstallOptions{
		WorkloadsNamespace: *workloadsNs,
		SystemNamespace:    *systemNs,
		KeepSecrets:        *keepSecrets,
		IncludeController:  *includeController,
	})
	if err != nil {
		return err
	}

	if len(result.Deleted) == 0 {
		fmt.Println("no Ada resources found to delete")
		return nil
	}
	for _, ref := range result.Deleted {
		fmt.Printf("deleted %s\n", ref)
	}
	fmt.Printf("note: namespaces %q and %q were preserved for safety\n", *workloadsNs, *systemNs)
	return nil
}
