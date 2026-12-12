package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/leomcl/ada/internal/install"
)

func TestParseFullConfigWithGatewayAndInstallSections(t *testing.T) {
	raw := []byte(`
repo: leomcl/ada
harness: opencode
namespace: custom-workloads
systemNamespace: custom-system
gateway:
  cliproxy:
    enabled: true
  scaleToZero:
    enabled: true
    idleTimeout: 5m
install:
  maxSandboxes: 4
  controllerSpot: false
  skipController: true
`)
	cfg, err := parseFullConfig(raw, "ada.yaml")
	if err != nil {
		t.Fatalf("parseFullConfig: %v", err)
	}
	if cfg.Sandbox.Repo != "leomcl/ada" || cfg.Sandbox.Harness != "opencode" {
		t.Fatalf("unexpected sandbox config: %+v", cfg.Sandbox)
	}
	if cfg.Install.WorkloadsNamespace != "custom-workloads" || cfg.Install.SystemNamespace != "custom-system" {
		t.Fatalf("expected namespace inheritance, got workloads=%q system=%q", cfg.Install.WorkloadsNamespace, cfg.Install.SystemNamespace)
	}
	if !cfg.Gateway.CLIProxy.Enabled || cfg.Install.MaxSandboxes != 4 || cfg.Install.ControllerSpot || !cfg.Install.SkipController {
		t.Fatalf("unexpected install/gateway config: install=%+v gateway=%+v", cfg.Install, cfg.Gateway)
	}
}

func TestParseFullConfigRejectsSecretFields(t *testing.T) {
	cases := []string{
		"githubPAT: ghp_leak\n",
		"gateway:\n  openai_api_key: sk-leak\n",
		"secrets:\n  signingKey: abc\n",
	}
	for _, raw := range cases {
		if _, err := parseFullConfig([]byte(raw), "ada.yaml"); err == nil {
			t.Fatalf("expected secret field rejection for %q", raw)
		}
	}
}

func TestWriteRenderedManifestsSkipController(t *testing.T) {
	cfg := install.DefaultConfig()
	cfg.CLIVersion = "v0.3.0"
	cfg.SkipController = true

	var buf bytes.Buffer
	if err := writeRenderedManifests(context.Background(), &buf, cfg); err != nil {
		t.Fatalf("writeRenderedManifests: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "ghcr.io/leomcl/ada-gateway:v0.3.0") {
		t.Fatalf("expected versioned gateway image in output")
	}
	if strings.Contains(out, "kind: CustomResourceDefinition") {
		t.Fatalf("expected no CRD when SkipController=true")
	}
}
