package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
)

const (
	AgentSandboxVersion        = "v1.0.11"
	AgentSandboxManifestURL    = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v1.0.11/sandbox.yaml"
	AgentSandboxManifestSHA256 = "4c54dc1284e9d34e9a00b88de2cb0f098f2dbce4ade814616fd49d44cfd5d1c2"
	maxUpstreamManifestBytes   = 8 << 20
)

type UpstreamOptions struct {
	ManifestFile   string
	ManifestURL    string
	ExpectedSHA256 string
	ControllerSpot bool
	HTTPClient     *http.Client
}

func LoadAgentSandboxObjects(ctx context.Context, opts UpstreamOptions) ([]*unstructured.Unstructured, error) {
	raw, err := readUpstreamManifest(ctx, opts)
	if err != nil {
		return nil, err
	}
	return ParseAndPatchAgentSandbox(raw, opts.ControllerSpot)
}

func readUpstreamManifest(ctx context.Context, opts UpstreamOptions) ([]byte, error) {
	if path := strings.TrimSpace(opts.ManifestFile); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read agent-sandbox manifest %s: %w", path, err)
		}
		return data, nil
	}

	url := stringOrDefault(opts.ManifestURL, AgentSandboxManifestURL)
	expectedSHA := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if expectedSHA == "" && url == AgentSandboxManifestURL {
		expectedSHA = AgentSandboxManifestSHA256
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request for %s: %w", url, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download agent-sandbox manifest %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download agent-sandbox manifest %s: unexpected HTTP %d", url, resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read agent-sandbox manifest response: %w", err)
	}
	if len(data) > maxUpstreamManifestBytes {
		return nil, fmt.Errorf("agent-sandbox manifest exceeds %d bytes", maxUpstreamManifestBytes)
	}

	if expectedSHA != "" {
		sum := sha256.Sum256(data)
		actual := hex.EncodeToString(sum[:])
		if actual != expectedSHA {
			return nil, fmt.Errorf("agent-sandbox manifest SHA-256 mismatch: got %s, expected %s", actual, expectedSHA)
		}
	}
	return data, nil
}

func ParseAndPatchAgentSandbox(manifestYAML []byte, spot bool) ([]*unstructured.Unstructured, error) {
	raw, err := decodeYAMLDocuments(bytes.NewReader(manifestYAML))
	if err != nil {
		return nil, fmt.Errorf("decode agent-sandbox manifest: %w", err)
	}

	objects := orderUpstreamObjects(raw)
	patchedController := false
	for i, obj := range objects {
		if obj.GetKind() == "Deployment" &&
			obj.GetNamespace() == AgentSandboxSystemNamespace &&
			obj.GetName() == AgentSandboxControllerName {
			patched, err := patchControllerDeployment(obj, spot)
			if err != nil {
				return nil, err
			}
			objects[i] = patched
			patchedController = true
		}
	}
	if !patchedController {
		return nil, fmt.Errorf("agent-sandbox manifest missing %s/%s Deployment", AgentSandboxSystemNamespace, AgentSandboxControllerName)
	}
	return objects, nil
}

func orderUpstreamObjects(objects []*unstructured.Unstructured) []*unstructured.Unstructured {
	rank := func(kind string) int {
		switch kind {
		case "CustomResourceDefinition":
			return 0
		case "Namespace":
			return 1
		case "ServiceAccount":
			return 2
		case "ClusterRole":
			return 3
		case "ClusterRoleBinding":
			return 4
		case "Service":
			return 5
		case "Deployment":
			return 6
		default:
			return 7
		}
	}

	ordered := make([]*unstructured.Unstructured, 0, len(objects))
	for targetRank := 0; targetRank <= 7; targetRank++ {
		for _, obj := range objects {
			if rank(obj.GetKind()) == targetRank {
				ordered = append(ordered, obj)
			}
		}
	}
	return ordered
}

func patchControllerDeployment(obj *unstructured.Unstructured, spot bool) (*unstructured.Unstructured, error) {
	var deploy appsv1.Deployment
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &deploy); err != nil {
		return nil, fmt.Errorf("convert controller deployment: %w", err)
	}

	deploy.Spec.Template.Spec.TerminationGracePeriodSeconds = ptr.To(int64(25))

	resources := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("256Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("256Mi"),
		},
	}
	foundContainer := false
	for i := range deploy.Spec.Template.Spec.Containers {
		if deploy.Spec.Template.Spec.Containers[i].Name == AgentSandboxControllerName {
			deploy.Spec.Template.Spec.Containers[i].Resources = resources
			foundContainer = true
			break
		}
	}
	if !foundContainer {
		return nil, fmt.Errorf("controller deployment missing container %q", AgentSandboxControllerName)
	}

	if spot {
		if deploy.Spec.Template.Spec.NodeSelector == nil {
			deploy.Spec.Template.Spec.NodeSelector = map[string]string{}
		}
		deploy.Spec.Template.Spec.NodeSelector["cloud.google.com/gke-spot"] = "true"
	} else if deploy.Spec.Template.Spec.NodeSelector != nil {
		delete(deploy.Spec.Template.Spec.NodeSelector, "cloud.google.com/gke-spot")
		if len(deploy.Spec.Template.Spec.NodeSelector) == 0 {
			deploy.Spec.Template.Spec.NodeSelector = nil
		}
	}

	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&deploy)
	if err != nil {
		return nil, fmt.Errorf("convert patched controller deployment: %w", err)
	}
	stripServerFields(raw)
	return &unstructured.Unstructured{Object: raw}, nil
}
