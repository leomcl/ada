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
	cases := []struct {
		raw      string
		wantPart string
	}{
		{raw: "githubPAT: ghp_leak\n", wantPart: "githubPAT"},
		{raw: "tailscaleAuthKey: tskey-leak\n", wantPart: "tailscaleAuthKey"},
		{raw: "tailscale_auth_key: tskey-leak\n", wantPart: "tailscale_auth_key"},
		{raw: "gateway:\n  openai_api_key: sk-leak\n", wantPart: "gateway.openai_api_key"},
		{raw: "secrets:\n  signingKey: abc\n", wantPart: "secrets"},
		{raw: "items:\n  - apiKey: sk-leak\n", wantPart: "items[0].apiKey"},
	}
	for _, tc := range cases {
		_, err := parseFullConfig([]byte(tc.raw), "ada.yaml")
		if err == nil {
			t.Fatalf("expected secret field rejection for %q", tc.raw)
		}
		if !strings.Contains(err.Error(), tc.wantPart) {
			t.Fatalf("expected error for %q to mention %q, got %v", tc.raw, tc.wantPart, err)
		}
	}
}

func TestParseFullConfigMaxSandboxesDefaultAndZeroRejection(t *testing.T) {
	omitted, err := parseFullConfig([]byte("repo: leomcl/ada\n"), "ada.yaml")
	if err != nil {
		t.Fatalf("parseFullConfig omitted: %v", err)
	}
	if omitted.Install.MaxSandboxes != install.DefaultMaxSandboxes {
		t.Fatalf("expected default maxSandboxes=%d, got %d", install.DefaultMaxSandboxes, omitted.Install.MaxSandboxes)
	}
	if err := omitted.Install.Validate(); err != nil {
		t.Fatalf("expected omitted maxSandboxes to validate, got %v", err)
	}

	explicitZero, err := parseFullConfig([]byte("install:\n  maxSandboxes: 0\n"), "ada.yaml")
	if err != nil {
		t.Fatalf("parseFullConfig explicit zero: %v", err)
	}
	if explicitZero.Install.MaxSandboxes != 0 {
		t.Fatalf("expected explicit maxSandboxes=0 preserved for validation, got %d", explicitZero.Install.MaxSandboxes)
	}
	if err := explicitZero.Install.Validate(); err == nil || !strings.Contains(err.Error(), "maxSandboxes") {
		t.Fatalf("expected Validate to reject explicit maxSandboxes: 0, got %v", err)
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
