package main

import (
	"bytes"
	"context"
	"errors"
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
