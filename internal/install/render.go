package install

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/template"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

//go:embed manifests/ada.yaml.tmpl
var adaManifestTemplateSource string

var adaManifestTemplate = template.Must(template.New("ada.yaml.tmpl").Parse(adaManifestTemplateSource))

type RenderOptions struct {
	PreserveReplicas *int32
	UpstreamObjects  []*unstructured.Unstructured
}

type RenderedManifests struct {
	Objects         []*unstructured.Unstructured
	GatewayYAML     string
	ConfigSHA       string
	GatewayReplicas int32
}

type adaTemplateData struct {
	WorkloadsNamespace  string
	SystemNamespace     string
	NodeLocalDNSIP      string
	MaxSandboxes        int
	GatewayYAMLIndented string
	ConfigSHA           string
	CLIVersion          string
	VersionLabel        string
	Replicas            int32
	GatewayImage        string
	GatewayCPU          string
	GatewayMemory       string
	CLIProxyEnabled     bool
	CLIProxyImage       string
}

func Render(cfg Config, opts RenderOptions) (*RenderedManifests, error) {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	gatewayYAMLBytes, err := yaml.Marshal(cfg.Gateway)
	if err != nil {
		return nil, fmt.Errorf("marshal gateway.yaml: %w", err)
	}
	gatewayYAML := string(gatewayYAMLBytes)
	sum := sha256.Sum256(gatewayYAMLBytes)
	configSHA := hex.EncodeToString(sum[:])

	replicas := int32(0)
	if !cfg.Gateway.ScaleToZero.Enabled {
		replicas = 1
	}
	if opts.PreserveReplicas != nil {
		replicas = *opts.PreserveReplicas
	}

	gatewayCPU, gatewayMemory := "250m", "512Mi"
	if cfg.Gateway.CLIProxy.Enabled {
		gatewayCPU, gatewayMemory = "125m", "256Mi"
	}

	versionLabel := ""
	if len(validation.IsValidLabelValue(cfg.CLIVersion)) == 0 {
		versionLabel = cfg.CLIVersion
	}

	data := adaTemplateData{
		WorkloadsNamespace:  cfg.WorkloadsNamespace,
		SystemNamespace:     cfg.SystemNamespace,
		NodeLocalDNSIP:      cfg.NodeLocalDNSIP,
		MaxSandboxes:        cfg.MaxSandboxes,
		GatewayYAMLIndented: indentLines(gatewayYAML, 4),
		ConfigSHA:           configSHA,
		CLIVersion:          cfg.CLIVersion,
		VersionLabel:        versionLabel,
		Replicas:            replicas,
		GatewayImage:        cfg.ResolvedGatewayImage(),
		GatewayCPU:          gatewayCPU,
		GatewayMemory:       gatewayMemory,
		CLIProxyEnabled:     cfg.Gateway.CLIProxy.Enabled,
		CLIProxyImage:       CLIProxyImage,
	}

	var rendered bytes.Buffer
	if err := adaManifestTemplate.Execute(&rendered, data); err != nil {
		return nil, fmt.Errorf("render ada manifest template: %w", err)
	}

	adaObjects, err := decodeYAMLDocuments(&rendered)
	if err != nil {
		return nil, fmt.Errorf("decode rendered ada manifests: %w", err)
	}

	objects := make([]*unstructured.Unstructured, 0, len(opts.UpstreamObjects)+len(adaObjects))
	objects = append(objects, opts.UpstreamObjects...)
	objects = append(objects, adaObjects...)

	return &RenderedManifests{
		Objects:         objects,
		GatewayYAML:     gatewayYAML,
		ConfigSHA:       configSHA,
		GatewayReplicas: replicas,
	}, nil
}

func RenderYAML(objects []*unstructured.Unstructured) ([]byte, error) {
	var buf bytes.Buffer
	for i, obj := range objects {
		if i > 0 {
			buf.WriteString("---\n")
		}
		doc, err := yaml.Marshal(obj.Object)
		if err != nil {
			return nil, fmt.Errorf("marshal %s %s/%s: %w", obj.GetKind(), obj.GetNamespace(), obj.GetName(), err)
		}
		buf.Write(doc)
	}
	return buf.Bytes(), nil
}

func decodeYAMLDocuments(r io.Reader) ([]*unstructured.Unstructured, error) {
	decoder := utilyaml.NewYAMLOrJSONDecoder(r, 4096)
	var objects []*unstructured.Unstructured
	for {
		var obj map[string]any
		err := decoder.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(obj) == 0 {
			continue
		}
		objects = append(objects, &unstructured.Unstructured{Object: obj})
	}
	return objects, nil
}

func indentLines(raw string, spaces int) string {
	prefix := strings.Repeat(" ", spaces)
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = prefix + line
		}
	}
	return strings.Join(lines, "\n")
}

func stripServerFields(raw map[string]any) {
	delete(raw, "status")
	if meta, ok := raw["metadata"].(map[string]any); ok {
		if ts, exists := meta["creationTimestamp"]; exists && ts == nil {
			delete(meta, "creationTimestamp")
		}
	}
	if spec, ok := raw["spec"].(map[string]any); ok {
		if tmpl, ok := spec["template"].(map[string]any); ok {
			if meta, ok := tmpl["metadata"].(map[string]any); ok {
				if ts, exists := meta["creationTimestamp"]; exists && ts == nil {
					delete(meta, "creationTimestamp")
				}
			}
		}
		if strat, ok := spec["strategy"].(map[string]any); ok && len(strat) == 0 {
			delete(spec, "strategy")
		}
	}
}
