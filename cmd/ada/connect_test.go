package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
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
	addRexHost(context.Background(), fakeRex, "ada-1234", &stderr)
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
		"--autostart=false hosts add ada-1234 ada-1234 --icon cloud",
		"--autostart=false hosts remove ada-1234",
	}
	if len(lines) != len(wantLines) || lines[0] != wantLines[0] || lines[1] != wantLines[1] {
		t.Fatalf("rex invocations:\ngot:  %q\nwant: %q", lines, wantLines)
	}
}
