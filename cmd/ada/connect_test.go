package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/leomcl/ada/internal/sandbox"
)

type stubTeardownClient struct {
	sb          *sandbox.Sandbox
	getErr      error
	deleteCalls int
}

func (s *stubTeardownClient) Get(_ context.Context, _, _ string) (*sandbox.Sandbox, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.sb, nil
}

func (s *stubTeardownClient) Delete(_ context.Context, _, _ string) error {
	s.deleteCalls++
	return nil
}

func TestHandleInteractiveExitAlreadyTearingDown(t *testing.T) {
	now := metav1.NewTime(time.Now().UTC())
	sb := &sandbox.Sandbox{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "sb-terminating",
			DeletionTimestamp: &now,
		},
	}
	client := &stubTeardownClient{sb: sb}

	var out bytes.Buffer
	err := handleInteractiveExit(
		context.Background(),
		client,
		"ns1",
		"sb-terminating",
		errors.New("exit status 137"),
		strings.NewReader("y\n"),
		&out,
	)
	if err != nil {
		t.Fatalf("expected nil error when sandbox is already tearing down, got %v", err)
	}
	if client.deleteCalls != 0 {
		t.Fatalf("expected 0 Delete calls, got %d", client.deleteCalls)
	}
	got := out.String()
	want := "Sandbox sb-terminating is already tearing down.\n"
	if got != want {
		t.Fatalf("output:\ngot:  %q\nwant: %q", got, want)
	}
	if strings.Contains(got, "Tear down cloud sandbox now?") {
		t.Fatalf("teardown prompt must not be shown when DeletionTimestamp is set: %q", got)
	}
}

func TestAddAndRemoveRexHost(t *testing.T) {
	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "rex.log")
	fakeRex := filepath.Join(tmpDir, "rex")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> %q\n", logFile)
	if err := os.WriteFile(fakeRex, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake rex: %v", err)
	}

	var stderr bytes.Buffer
	addRexHost(context.Background(), fakeRex, "ada-1234", "http://ada-1234.tail1234.ts.net:7297", &stderr)
	removeRexHostWithBin(context.Background(), fakeRex, "ada-1234", &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read rex log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	wantLines := []string{
		"--autostart=false hosts add ada-1234 http://ada-1234.tail1234.ts.net:7297 --icon cloud",
		"--autostart=false hosts remove ada-1234",
	}
	if len(lines) != len(wantLines) || lines[0] != wantLines[0] || lines[1] != wantLines[1] {
		t.Fatalf("rex invocations:\ngot:  %q\nwant: %q", lines, wantLines)
	}
}

func TestAddRexHostFallbacksAndEditOnExisting(t *testing.T) {
	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "rex.log")
	fakeRex := filepath.Join(tmpDir, "rex")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
if [ "$2" = "hosts" ] && [ "$3" = "add" ] && [ "$4" = "ada-existing" ]; then
  echo 'Error: host "ada-existing" already exists' >&2
  exit 1
fi
`, logFile)
	if err := os.WriteFile(fakeRex, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake rex: %v", err)
	}

	var stderr bytes.Buffer
	addRexHost(context.Background(), fakeRex, "ada-empty-ep", "", &stderr)
	addRexHost(context.Background(), fakeRex, "ada-existing", "", &stderr)
	addRexHost(context.Background(), fakeRex, "ada-existing", "http://ada-existing.tail1234.ts.net:7297", &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read rex log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	wantLines := []string{
		"--autostart=false hosts add ada-empty-ep http://ada-empty-ep:7297 --icon cloud",
		"--autostart=false hosts add ada-existing http://ada-existing:7297 --icon cloud",
		"--autostart=false hosts edit ada-existing --endpoint http://ada-existing:7297 --icon cloud",
		"--autostart=false hosts add ada-existing http://ada-existing.tail1234.ts.net:7297 --icon cloud",
		"--autostart=false hosts edit ada-existing --endpoint http://ada-existing.tail1234.ts.net:7297 --icon cloud",
	}
	if len(lines) != len(wantLines) {
		t.Fatalf("rex invocations (%d vs %d):\ngot:  %q\nwant: %q", len(lines), len(wantLines), lines, wantLines)
	}
	for i := range wantLines {
		if lines[i] != wantLines[i] {
			t.Fatalf("rex invocation[%d]:\ngot:  %q\nwant: %q", i, lines[i], wantLines[i])
		}
	}
}

func TestRemoveRexHostIgnoresMissingLabel(t *testing.T) {
	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "rex.log")
	fakeRex := filepath.Join(tmpDir, "rex")
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
echo 'Error: no host has that label: "ada-1234"' >&2
exit 1
`, logFile)
	if err := os.WriteFile(fakeRex, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake rex: %v", err)
	}

	var stderr bytes.Buffer
	removeRexHostWithBin(context.Background(), fakeRex, "ada-1234", &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("expected missing label error to be suppressed, got: %q", stderr.String())
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read rex log: %v", err)
	}
	got := strings.TrimSpace(string(raw))
	want := "--autostart=false hosts remove ada-1234"
	if got != want {
		t.Fatalf("rex invocation:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestTailscaleMagicDNSSuffixAndEndpoint(t *testing.T) {
	tmpDir := t.TempDir()
	fakeTS := filepath.Join(tmpDir, "tailscale")
	script := "#!/bin/sh\nprintf '{\"MagicDNSSuffix\":\" .tail2eda6c.ts.net. \"}\\n'\n"
	if err := os.WriteFile(fakeTS, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake tailscale: %v", err)
	}

	suffix := tailscaleMagicDNSSuffixWithBin(context.Background(), fakeTS)
	if suffix != "tail2eda6c.ts.net" {
		t.Fatalf("suffix: got %q, want %q", suffix, "tail2eda6c.ts.net")
	}
	if got := rexHostEndpoint("ada-1234", suffix); got != "http://ada-1234.tail2eda6c.ts.net:7297" {
		t.Fatalf("endpoint: got %q, want %q", got, "http://ada-1234.tail2eda6c.ts.net:7297")
	}
	if got := rexHostEndpoint("ada-1234", " . "); got != "http://ada-1234:7297" {
		t.Fatalf("fallback endpoint: got %q, want %q", got, "http://ada-1234:7297")
	}

	invalidTS := filepath.Join(tmpDir, "tailscale-invalid")
	if err := os.WriteFile(invalidTS, []byte("#!/bin/sh\necho 'not-json'\n"), 0o755); err != nil {
		t.Fatalf("write invalid tailscale: %v", err)
	}
	if got := tailscaleMagicDNSSuffixWithBin(context.Background(), invalidTS); got != "" {
		t.Fatalf("invalid json suffix: got %q, want empty", got)
	}

	failingTS := filepath.Join(tmpDir, "tailscale-fail")
	if err := os.WriteFile(failingTS, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write failing tailscale: %v", err)
	}
	if got := tailscaleMagicDNSSuffixWithBin(context.Background(), failingTS); got != "" {
		t.Fatalf("failing suffix: got %q, want empty", got)
	}
}

func TestRexSessionCommand(t *testing.T) {
	bashCmd := rexSessionCommand("", false)
	if len(bashCmd) != 1 || bashCmd[0] != "bash" {
		t.Fatalf("empty harness command: got %v, want [bash]", bashCmd)
	}

	noPromptCmd := rexSessionCommand("agy", true)
	if len(noPromptCmd) != 1 || noPromptCmd[0] != "agy" {
		t.Fatalf("no-exit-prompt command: got %v, want [agy]", noPromptCmd)
	}

	agyCmd := rexSessionCommand("agy", false)
	if len(agyCmd) != 5 || agyCmd[0] != "sh" || agyCmd[1] != "-c" || agyCmd[3] != "_" || agyCmd[4] != "agy" {
		t.Fatalf("agy session command: got %v", agyCmd)
	}

	binDir := t.TempDir()
	logFile := filepath.Join(binDir, "calls.log")
	writeStub := func(name string) {
		script := fmt.Sprintf("#!/bin/sh\necho %s >> %q\n", name, logFile)
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(script), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", name, err)
		}
	}
	writeStub("agy")
	writeStub("ada-down")
	writeStub("bash")

	cases := []struct {
		name      string
		input     string
		wantCalls []string
	}{
		{name: "enter", input: "\n", wantCalls: []string{"agy", "ada-down"}},
		{name: "y", input: "y\n", wantCalls: []string{"agy", "ada-down"}},
		{name: "Yes", input: "Yes\n", wantCalls: []string{"agy", "ada-down"}},
		{name: "padded-y", input: " y \n", wantCalls: []string{"agy", "ada-down"}},
		{name: "n", input: "n\n", wantCalls: []string{"agy", "bash"}},
		{name: "eof", input: "", wantCalls: []string{"agy", "bash"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(logFile)
			cmd := exec.Command(agyCmd[0], agyCmd[1:]...)
			cmd.Env = []string{"PATH=" + binDir + ":/usr/bin:/bin"}
			cmd.Stdin = strings.NewReader(tc.input)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("run rexExitPromptScript (%s): %v\n%s", tc.name, err, string(out))
			}
			raw, err := os.ReadFile(logFile)
			if err != nil {
				t.Fatalf("read calls.log: %v", err)
			}
			gotCalls := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(gotCalls) != len(tc.wantCalls) {
				t.Fatalf("calls: got %v, want %v", gotCalls, tc.wantCalls)
			}
			for i := range tc.wantCalls {
				if gotCalls[i] != tc.wantCalls[i] {
					t.Fatalf("call[%d]: got %q, want %q", i, gotCalls[i], tc.wantCalls[i])
				}
			}
		})
	}
}
