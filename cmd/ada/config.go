package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/leomcl/ada/internal/gateway"
	"github.com/leomcl/ada/internal/install"
	"github.com/leomcl/ada/internal/sandbox"
)

const defaultConfigPath = "ada.yaml"

type adaConfig struct {
	Sandbox sandbox.Config
	Gateway gateway.Settings
	Install install.Config
}

type adaFileSchema struct {
	sandbox.Config
	Gateway gateway.Settings `json:"gateway,omitempty"`
	Install install.Config   `json:"install,omitempty"`
}

var forbiddenSecretKeys = map[string]bool{
	"secrets":                    true,
	"signingkey":                 true,
	"githubpat":                  true,
	"tailscaleauthkey":           true,
	"tailscaleoauthclientid":     true,
	"tailscaleoauthclientsecret": true,
	"tsoauthclientid":            true,
	"tsoauthclientsecret":        true,
	"openaiapikey":               true,
	"anthropicapikey":            true,
	"geminiapikey":               true,
	"googleapikey":               true,
	"cliproxyapikey":             true,
	"apikey":                     true,
	"apikeys":                    true,
	"secretkey":                  true,
	"password":                   true,
}

func loadConfig() (sandbox.Config, error) {
	full, err := loadFullConfig()
	if err != nil {
		return sandbox.Config{}, err
	}
	return full.Sandbox, nil
}

func loadFullConfig() (adaConfig, error) {
	defaultInstall := install.DefaultConfig()
	defaultInstall.CLIVersion = Version

	path := os.Getenv("ADA_CONFIG")
	explicit := path != ""
	if !explicit {
		path = defaultConfigPath
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return adaConfig{
				Sandbox: sandbox.Defaults(),
				Gateway: defaultInstall.Gateway,
				Install: defaultInstall,
			}, nil
		}
		return adaConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}

	return parseFullConfig(data, path)
}

func parseFullConfig(data []byte, source string) (adaConfig, error) {
	if err := rejectSecretFields(data); err != nil {
		return adaConfig{}, fmt.Errorf("parse config %s: %w", source, err)
	}

	gw := install.DefaultGatewaySettings()
	gw.WorkloadsNamespace = ""
	gw.ScaleToZero.DeploymentNamespace = ""
	gw.ScaleToZero.WakeCooldown = metav1.Duration{}

	inst := install.DefaultConfig()
	inst.WorkloadsNamespace = ""
	inst.SystemNamespace = ""
	inst.CLIVersion = Version

	raw := adaFileSchema{
		Config:  sandbox.Defaults(),
		Gateway: gw,
		Install: inst,
	}
	if err := yaml.UnmarshalStrict(data, &raw); err != nil {
		return adaConfig{}, fmt.Errorf("parse config %s: %w", source, err)
	}

	if raw.Install.WorkloadsNamespace == "" {
		raw.Install.WorkloadsNamespace = raw.Config.Namespace
	}
	if raw.Install.SystemNamespace == "" {
		raw.Install.SystemNamespace = raw.Config.SystemNamespace
	}
	raw.Install.Gateway = raw.Gateway
	raw.Install.CLIVersion = Version
	raw.Install = raw.Install.Normalized()

	return adaConfig{
		Sandbox: raw.Config,
		Gateway: raw.Install.Gateway,
		Install: raw.Install,
	}, nil
}

func rejectSecretFields(data []byte) error {
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	return scanForSecretKeys(doc, "")
}

func scanForSecretKeys(node any, prefix string) error {
	switch n := node.(type) {
	case map[string]any:
		for k, v := range n {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			norm := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(k))
			if forbiddenSecretKeys[norm] {
				return fmt.Errorf("secret field %q is not allowed in ada.yaml; store secrets in Kubernetes via `ada install` or `ada login`", path)
			}
			if err := scanForSecretKeys(v, path); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range n {
			path := fmt.Sprintf("%s[%d]", prefix, i)
			if err := scanForSecretKeys(item, path); err != nil {
				return err
			}
		}
	}
	return nil
}
