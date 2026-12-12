package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const sampleUpstreamManifest = `apiVersion: v1
kind: Namespace
metadata:
  name: agent-sandbox-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: agent-sandbox-controller
  namespace: agent-sandbox-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: agent-sandbox-controller
  template:
    metadata:
      labels:
        app: agent-sandbox-controller
    spec:
      containers:
        - name: agent-sandbox-controller
          image: registry.k8s.io/agent-sandbox/agent-sandbox-controller:v1.0.11
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: sandboxes.agents.x-k8s.io
`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestLoadAgentSandboxObjectsVerifiesSHA256AndPatchesController(t *testing.T) {
	sum := sha256.Sum256([]byte(sampleUpstreamManifest))
	wantSHA := hex.EncodeToString(sum[:])

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(sampleUpstreamManifest)),
			}, nil
		}),
	}

	objects, err := LoadAgentSandboxObjects(context.Background(), UpstreamOptions{
		ManifestURL:    "https://example.test/sandbox.yaml",
		ExpectedSHA256: wantSHA,
		ControllerSpot: true,
		HTTPClient:     client,
	})
	if err != nil {
		t.Fatalf("LoadAgentSandboxObjects: %v", err)
	}
	if len(objects) != 3 {
		t.Fatalf("expected 3 objects, got %d", len(objects))
	}
	if objects[0].GetKind() != "CustomResourceDefinition" || objects[1].GetKind() != "Namespace" || objects[2].GetKind() != "Deployment" {
		t.Fatalf("unexpected order: %s, %s, %s", objects[0].GetKind(), objects[1].GetKind(), objects[2].GetKind())
	}

	var deploy appsv1.Deployment
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(objects[2].Object, &deploy); err != nil {
		t.Fatalf("convert controller deployment: %v", err)
	}
	if deploy.Spec.Template.Spec.TerminationGracePeriodSeconds == nil || *deploy.Spec.Template.Spec.TerminationGracePeriodSeconds != 25 {
		t.Fatalf("expected terminationGracePeriodSeconds=25, got %v", deploy.Spec.Template.Spec.TerminationGracePeriodSeconds)
	}
	if deploy.Spec.Template.Spec.NodeSelector["cloud.google.com/gke-spot"] != "true" {
		t.Fatalf("expected spot nodeSelector, got %+v", deploy.Spec.Template.Spec.NodeSelector)
	}
	res := deploy.Spec.Template.Spec.Containers[0].Resources
	if got := res.Requests.Cpu().String(); got != "100m" {
		t.Fatalf("expected controller cpu=100m, got %s", got)
	}
	if got := res.Requests.Memory().String(); got != "256Mi" {
		t.Fatalf("expected controller memory=256Mi, got %s", got)
	}
}

func TestLoadAgentSandboxObjectsRejectsBadSHA256(t *testing.T) {
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewBufferString(sampleUpstreamManifest)),
			}, nil
		}),
	}

	_, err := LoadAgentSandboxObjects(context.Background(), UpstreamOptions{
		ManifestURL:    "https://example.test/sandbox.yaml",
		ExpectedSHA256: strings.Repeat("0", 64),
		HTTPClient:     client,
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
}

func TestLoadAgentSandboxObjectsLocalFileAndNoSpot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sandbox.yaml")
	if err := os.WriteFile(path, []byte(sampleUpstreamManifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	objects, err := LoadAgentSandboxObjects(context.Background(), UpstreamOptions{
		ManifestFile:   path,
		ControllerSpot: false,
	})
	if err != nil {
		t.Fatalf("LoadAgentSandboxObjects local file: %v", err)
	}

	var deploy appsv1.Deployment
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(objects[2].Object, &deploy); err != nil {
		t.Fatalf("convert controller deployment: %v", err)
	}
	if _, ok := deploy.Spec.Template.Spec.NodeSelector["cloud.google.com/gke-spot"]; ok {
		t.Fatalf("expected no spot nodeSelector when ControllerSpot=false, got %+v", deploy.Spec.Template.Spec.NodeSelector)
	}
}
