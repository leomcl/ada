package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/leomcl/ada/internal/sandbox"
)

func TestLoadConfigAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv("TS_AUTHKEY", "")
	t.Setenv("ADA_CONFIG", "")

	missingDefault, err := loadConfig()
	if err != nil {
		t.Fatalf("expected missing default ada.yaml to succeed, got: %v", err)
	}
	if !reflect.DeepEqual(missingDefault, sandbox.Defaults()) {
		t.Fatalf("expected Defaults(), got %+v", missingDefault)
	}

	t.Setenv("ADA_CONFIG", filepath.Join(dir, "env-missing.yaml"))
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when ADA_CONFIG points to missing file")
	}
	t.Setenv("ADA_CONFIG", "")

	cfgPath := filepath.Join(dir, "ada.yaml")
	yamlContent := `repo: leomcl/ada
branch: develop
access: rex
harness: claude
image: ghcr.io/leomcl/ada-base:v1
namespace: team-sandboxes
systemNamespace: custom-system
gatewayURL: http://custom-gw:8080/
runtimeClass: kata
cpu: "4"
memory: 8Gi
ephemeralStorage: 20Gi
spot: true
ttl: 6h
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("TS_AUTHKEY", "dummy-tailscale-env")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Repo != "leomcl/ada" || cfg.Branch != "develop" || cfg.Access != "rex" || cfg.Harness != "claude" ||
		cfg.Image != "ghcr.io/leomcl/ada-base:v1" || cfg.Namespace != "team-sandboxes" ||
		cfg.SystemNamespace != "custom-system" ||
		cfg.RuntimeClass != "kata" || cfg.CPU != "4" || cfg.Memory != "8Gi" ||
		cfg.EphemeralStorage != "20Gi" || !cfg.Spot || cfg.TTL.Duration != 6*time.Hour ||
		cfg.TailscaleAuthKey != "" {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}

	// newUpFlags picks up TS_AUTHKEY and lets CLI flags override YAML and env (including empty values).
	fs, opts := newUpFlags(&cfg)
	if cfg.TailscaleAuthKey != "dummy-tailscale-env" {
		t.Fatalf("TailscaleAuthKey env default: got %q, want dummy-tailscale-env", cfg.TailscaleAuthKey)
	}

	if _, err := parseFlags(fs, []string{"--name", "ada-dev", "--branch", "feat/new", "--no-wip", "--no-exit-prompt", "--access", "tty", "--harness", "", "--system-namespace", "", "--runtime-class", "", "--cpu", "1", "--memory", "2Gi", "--ephemeral-storage", "5Gi", "--spot=false", "--ttl", "2h", "--tailscale-authkey", "dummy-tailscale-flag"}, upUsage); err != nil {
		t.Fatalf("parseFlags: %v", err)
	}

	if cfg.SandboxName != "ada-dev" {
		t.Fatalf("SandboxName override: got %q, want ada-dev", cfg.SandboxName)
	}
	if cfg.Branch != "feat/new" {
		t.Fatalf("Branch override: got %q, want feat/new", cfg.Branch)
	}
	if !opts.NoWIP {
		t.Fatal("expected NoWIP=true")
	}
	if !opts.NoExitPrompt {
		t.Fatal("expected NoExitPrompt=true")
	}

	if cfg.Access != "tty" {
		t.Fatalf("Access override: got %q, want tty", cfg.Access)
	}
	if cfg.Harness != "" {
		t.Fatalf("Harness empty override: got %q, want empty", cfg.Harness)
	}
	if cfg.SystemNamespace != "" {
		t.Fatalf("SystemNamespace empty override: got %q, want empty", cfg.SystemNamespace)
	}
	if cfg.RuntimeClass != "" {
		t.Fatalf("RuntimeClass empty override: got %q, want empty", cfg.RuntimeClass)
	}
	if cfg.CPU != "1" || cfg.Memory != "2Gi" || cfg.EphemeralStorage != "5Gi" || cfg.Spot {
		t.Fatalf("resource/spot override failed: %+v", cfg)
	}
	if cfg.TTL.Duration != 2*time.Hour {
		t.Fatalf("TTL override: got %s, want 2h", cfg.TTL.Duration)
	}
	if cfg.TailscaleAuthKey != "dummy-tailscale-flag" {
		t.Fatalf("TailscaleAuthKey override: got %q, want dummy-tailscale-flag", cfg.TailscaleAuthKey)
	}
}

func TestParseFlags(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantNS  string
		wantPos []string
	}{
		{
			name:    "positional before flags",
			args:    []string{"my-sb", "--namespace", "ns1"},
			wantNS:  "ns1",
			wantPos: []string{"my-sb"},
		},
		{
			name:    "flags before positional",
			args:    []string{"--namespace", "ns2", "my-sb"},
			wantNS:  "ns2",
			wantPos: []string{"my-sb"},
		},
		{
			name:    "positional between flags",
			args:    []string{"--namespace=ns3", "a", "b"},
			wantNS:  "ns3",
			wantPos: []string{"a", "b"},
		},
		{
			name:    "double dash stops flag parsing",
			args:    []string{"--namespace", "ns4", "--", "--not-a-flag"},
			wantNS:  "ns4",
			wantPos: []string{"--not-a-flag"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			ns := fs.String("namespace", "default", "")
			pos, err := parseFlags(fs, tc.args, "usage")
			if err != nil {
				t.Fatalf("parseFlags: %v", err)
			}
			if *ns != tc.wantNS {
				t.Fatalf("namespace: got %q, want %q", *ns, tc.wantNS)
			}
			if !reflect.DeepEqual(pos, tc.wantPos) {
				t.Fatalf("pos: got %v, want %v", pos, tc.wantPos)
			}
		})
	}
}

func TestConnectHelpers(t *testing.T) {
	gotDefault := kubectlExecArgs("ns1", "pod1", "", true)
	if strings.Join(gotDefault, " ") != "exec -it -n ns1 pod1 -c sandbox -- bash" {
		t.Fatalf("unexpected default args: %v", gotDefault)
	}

	gotHarness := kubectlExecArgs("ns1", "pod1", "claude", true)
	if strings.Join(gotHarness, " ") != "exec -it -n ns1 pod1 -c sandbox -- claude" {
		t.Fatalf("unexpected harness args: %v", gotHarness)
	}

	gotCustomTTY := kubectlExecArgs("ns1", "pod1", "claude", true, "git", "status")
	if strings.Join(gotCustomTTY, " ") != "exec -it -n ns1 pod1 -c sandbox -- git status" {
		t.Fatalf("unexpected custom tty args: %v", gotCustomTTY)
	}

	gotCustomPipe := kubectlExecArgs("ns1", "pod1", "claude", false, "cat")
	if strings.Join(gotCustomPipe, " ") != "exec -i -n ns1 pod1 -c sandbox -- cat" {
		t.Fatalf("unexpected custom pipe args: %v", gotCustomPipe)
	}

	if !rexSessionsEmpty([]byte(`{"sessions":[]}`)) {
		t.Fatal("expected empty sessions payload to return true")
	}
	if rexSessionsEmpty([]byte(`{"sessions":[{"session_id":"s1"}]}`)) {
		t.Fatal("expected non-empty sessions payload to return false")
	}
	if rexSessionsEmpty([]byte(`[]`)) {
		t.Fatal("expected non-object JSON payload to return false")
	}
	if rexSessionsEmpty([]byte(`{}`)) {
		t.Fatal("expected missing sessions field to return false")
	}
}

func TestTerminalSpinner(t *testing.T) {
	var nonTTYBuf bytes.Buffer
	sp := newSpinner(&nonTTYBuf, false, "Starting cloud sandbox sb-1...")
	sp.Update("Waiting for sandbox sb-1 readiness...")
	sp.Update("Waiting for sandbox sb-1 readiness...")
	sp.Stop()
	sp.Stop()

	gotNonTTY := nonTTYBuf.String()
	wantNonTTY := "Starting cloud sandbox sb-1...\nWaiting for sandbox sb-1 readiness...\n"
	if gotNonTTY != wantNonTTY {
		t.Fatalf("non-TTY spinner output:\ngot:  %q\nwant: %q", gotNonTTY, wantNonTTY)
	}
	if strings.Contains(gotNonTTY, "\033[") {
		t.Fatalf("non-TTY spinner must not emit ANSI escapes: %q", gotNonTTY)
	}

	var ttyBuf bytes.Buffer
	ttySpinner := newSpinner(&ttyBuf, true, "Starting cloud sandbox sb-2...")
	ttySpinner.Update("Waiting for sandbox sb-2 readiness...")
	ttySpinner.Stop()
	ttySpinner.Stop()

	gotTTY := ttyBuf.String()
	if !strings.Contains(gotTTY, "Starting cloud sandbox sb-2...") || !strings.Contains(gotTTY, "Waiting for sandbox sb-2 readiness...") {
		t.Fatalf("TTY spinner missing messages: %q", gotTTY)
	}
	if !strings.HasSuffix(gotTTY, "\r\033[K") {
		t.Fatalf("TTY spinner must clear line on Stop: %q", gotTTY)
	}
}

type fakeTeardownClient struct {
	getErr      error
	deleteErr   error
	deleteCalls int
	deletedNS   string
	deletedName string
}

func (f *fakeTeardownClient) Get(_ context.Context, _, name string) (*sandbox.Sandbox, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	sb := &sandbox.Sandbox{}
	sb.Name = name
	return sb, nil
}

func (f *fakeTeardownClient) Delete(_ context.Context, namespace, name string) error {
	f.deleteCalls++
	f.deletedNS = namespace
	f.deletedName = name
	return f.deleteErr
}

func TestHandleInteractiveExit(t *testing.T) {
	ctx := context.Background()
	notFoundErr := apierrors.NewNotFound(schema.GroupResource{Group: "agents.x-k8s.io", Resource: "sandboxes"}, "sb-1")

	t.Run("already torn down via ada-down returns nil even on connectErr", func(t *testing.T) {
		fc := &fakeTeardownClient{getErr: notFoundErr}
		var out bytes.Buffer
		err := handleInteractiveExit(ctx, fc, "ns1", "sb-1", errors.New("exit status 137"), strings.NewReader(""), &out)
		if err != nil {
			t.Fatalf("expected nil error when sandbox already deleted, got %v", err)
		}
		if fc.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls, got %d", fc.deleteCalls)
		}
		if !strings.Contains(out.String(), "already torn down") {
			t.Fatalf("unexpected output: %q", out.String())
		}
	})

	t.Run("pressing Enter deletes sandbox", func(t *testing.T) {
		fc := &fakeTeardownClient{}
		var out bytes.Buffer
		err := handleInteractiveExit(ctx, fc, "ns1", "sb-1", nil, strings.NewReader("\n"), &out)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fc.deleteCalls != 1 || fc.deletedNS != "ns1" || fc.deletedName != "sb-1" {
			t.Fatalf("expected Delete(ns1, sb-1), got calls=%d (%s/%s)", fc.deleteCalls, fc.deletedNS, fc.deletedName)
		}
		if !strings.Contains(out.String(), "Session exited on sb-1. Tear down cloud sandbox now? [Y/n]: ") {
			t.Fatalf("missing prompt in output: %q", out.String())
		}
	})

	t.Run("entering Y deletes sandbox", func(t *testing.T) {
		fc := &fakeTeardownClient{}
		var out bytes.Buffer
		err := handleInteractiveExit(ctx, fc, "ns1", "sb-2", nil, strings.NewReader("Y\n"), &out)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fc.deleteCalls != 1 || fc.deletedName != "sb-2" {
			t.Fatalf("expected Delete(sb-2), got calls=%d name=%q", fc.deleteCalls, fc.deletedName)
		}
	})

	t.Run("entering n leaves sandbox running", func(t *testing.T) {
		fc := &fakeTeardownClient{}
		var out bytes.Buffer
		err := handleInteractiveExit(ctx, fc, "ns1", "sb-3", nil, strings.NewReader("n\n"), &out)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fc.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls, got %d", fc.deleteCalls)
		}
		if !strings.Contains(out.String(), "ada down sb-3") {
			t.Fatalf("expected ada down hint, got %q", out.String())
		}
	})

	t.Run("EOF leaves sandbox running", func(t *testing.T) {
		fc := &fakeTeardownClient{}
		var out bytes.Buffer
		err := handleInteractiveExit(ctx, fc, "ns1", "sb-4", nil, strings.NewReader(""), &out)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fc.deleteCalls != 0 {
			t.Fatalf("expected 0 delete calls, got %d", fc.deleteCalls)
		}
		if !strings.Contains(out.String(), "ada down sb-4") {
			t.Fatalf("expected ada down hint, got %q", out.String())
		}
	})
}
