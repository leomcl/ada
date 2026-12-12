package install

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	"github.com/leomcl/ada/internal/sandbox"
)

//go:embed manifests/agent-sandbox-v1.0.11.yaml
var agentSandboxManifestYAML []byte

type RenderOptions struct {
	PreserveReplicas *int32
}

type RenderedManifests struct {
	Objects     []*unstructured.Unstructured
	GatewayYAML string
	ConfigSHA   string
}

func Render(cfg Config, opts RenderOptions) (*RenderedManifests, error) {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	upstreamObjects, err := renderAgentSandbox(cfg)
	if err != nil {
		return nil, fmt.Errorf("render agent-sandbox manifests: %w", err)
	}

	gatewayYAMLBytes, err := yaml.Marshal(cfg.Gateway)
	if err != nil {
		return nil, fmt.Errorf("marshal gateway.yaml: %w", err)
	}
	gatewayYAML := string(gatewayYAMLBytes)
	sum := sha256.Sum256(gatewayYAMLBytes)
	configSHA := hex.EncodeToString(sum[:])

	typedObjects := []any{
		buildNamespace(cfg.WorkloadsNamespace),
		buildSandboxNetworkPolicy(cfg),
		buildSandboxResourceQuota(cfg),
		buildNamespace(cfg.SystemNamespace),
		buildGatewayServiceAccount(cfg.SystemNamespace),
		buildGatewayWorkloadsRole(cfg.WorkloadsNamespace),
		buildGatewayWorkloadsRoleBinding(cfg.WorkloadsNamespace, cfg.SystemNamespace),
		buildGatewayScalerRole(cfg.SystemNamespace),
		buildGatewayScalerRoleBinding(cfg.SystemNamespace),
		buildGatewayConfigMap(cfg.SystemNamespace, gatewayYAML),
	}
	if cfg.Gateway.CLIProxy.Enabled {
		typedObjects = append(typedObjects, buildCLIProxyPVC(cfg.SystemNamespace))
	}
	typedObjects = append(typedObjects,
		buildGatewayDeployment(cfg, configSHA, opts.PreserveReplicas),
		buildGatewayService(cfg.SystemNamespace),
	)

	objects := make([]*unstructured.Unstructured, 0, len(upstreamObjects)+len(typedObjects))
	objects = append(objects, upstreamObjects...)
	for _, typed := range typedObjects {
		u, err := toUnstructured(typed)
		if err != nil {
			return nil, err
		}
		objects = append(objects, u)
	}

	return &RenderedManifests{
		Objects:     objects,
		GatewayYAML: gatewayYAML,
		ConfigSHA:   configSHA,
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

func ParseUpstreamAgentSandbox() ([]*unstructured.Unstructured, error) {
	decoder := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(agentSandboxManifestYAML), 4096)
	var raw []*unstructured.Unstructured
	for {
		var obj map[string]any
		err := decoder.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode embedded agent-sandbox manifest: %w", err)
		}
		if len(obj) == 0 {
			continue
		}
		raw = append(raw, &unstructured.Unstructured{Object: obj})
	}
	return orderUpstreamObjects(raw), nil
}

func renderAgentSandbox(cfg Config) ([]*unstructured.Unstructured, error) {
	objects, err := ParseUpstreamAgentSandbox()
	if err != nil {
		return nil, err
	}

	patchedController := false
	for i, obj := range objects {
		if obj.GetKind() == "Deployment" &&
			obj.GetNamespace() == AgentSandboxSystemNamespace &&
			obj.GetName() == AgentSandboxControllerName {
			patched, err := patchControllerDeployment(obj, cfg.ControllerSpot)
			if err != nil {
				return nil, err
			}
			objects[i] = patched
			patchedController = true
		}
	}
	if !patchedController {
		return nil, fmt.Errorf("embedded manifest missing %s/%s Deployment", AgentSandboxSystemNamespace, AgentSandboxControllerName)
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

	return toUnstructured(&deploy)
}

func buildNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				"kubernetes.io/metadata.name": name,
			},
		},
	}
}

func buildSandboxNetworkPolicy(cfg Config) *networkingv1.NetworkPolicy {
	dnsPeers := []networkingv1.NetworkPolicyPeer{
		{
			NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{
					"kubernetes.io/metadata.name": "kube-system",
				},
			},
		},
	}
	if cfg.NodeLocalDNSIP != "" {
		dnsPeers = append(dnsPeers, networkingv1.NetworkPolicyPeer{
			IPBlock: &networkingv1.IPBlock{CIDR: cfg.NodeLocalDNSIP},
		})
	}

	return &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      SandboxIsolationPolicyName,
			Namespace: cfg.WorkloadsNamespace,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{},
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To: dnsPeers,
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: ptr.To(corev1.ProtocolUDP), Port: ptr.To(intstr.FromInt32(53))},
						{Protocol: ptr.To(corev1.ProtocolTCP), Port: ptr.To(intstr.FromInt32(53))},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": cfg.SystemNamespace,
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									GatewayAppLabel: sandbox.DefaultGatewayDeployment,
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: ptr.To(corev1.ProtocolTCP), Port: ptr.To(intstr.FromInt32(8080))},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							IPBlock: &networkingv1.IPBlock{
								CIDR: "0.0.0.0/0",
								Except: []string{
									"10.0.0.0/8",
									"172.16.0.0/12",
									"192.168.0.0/16",
									"169.254.0.0/16",
									"100.64.0.0/10",
								},
							},
						},
					},
				},
			},
		},
	}
}

func buildSandboxResourceQuota(cfg Config) *corev1.ResourceQuota {
	return &corev1.ResourceQuota{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ResourceQuota"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      SandboxQuotaName,
			Namespace: cfg.WorkloadsNamespace,
		},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{
				corev1.ResourcePods: resource.MustParse(strconv.Itoa(cfg.MaxSandboxes)),
			},
		},
	}
}

func buildGatewayServiceAccount(systemNamespace string) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewayServiceAccountName,
			Namespace: systemNamespace,
		},
	}
}

func buildGatewayWorkloadsRole(workloadsNamespace string) *rbacv1.Role {
	return &rbacv1.Role{
		TypeMeta: metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewayWorkloadsRBACName,
			Namespace: workloadsNamespace,
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{sandbox.GroupName},
				Resources: []string{"sandboxes"},
				Verbs:     []string{"get", "list", "watch", "delete"},
			},
			{
				APIGroups: []string{""},
				Resources: []string{"secrets"},
				Verbs:     []string{"create"},
			},
		},
	}
}

func buildGatewayWorkloadsRoleBinding(workloadsNamespace, systemNamespace string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		TypeMeta: metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewayWorkloadsRBACName,
			Namespace: workloadsNamespace,
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     GatewayWorkloadsRBACName,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      "ServiceAccount",
				Name:      GatewayServiceAccountName,
				Namespace: systemNamespace,
			},
		},
	}
}

func buildGatewayScalerRole(systemNamespace string) *rbacv1.Role {
	return &rbacv1.Role{
		TypeMeta: metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewayScalerRBACName,
			Namespace: systemNamespace,
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups:     []string{"apps"},
				Resources:     []string{"deployments"},
				ResourceNames: []string{sandbox.DefaultGatewayDeployment},
				Verbs:         []string{"get"},
			},
			{
				APIGroups:     []string{"apps"},
				Resources:     []string{"deployments/scale"},
				ResourceNames: []string{sandbox.DefaultGatewayDeployment},
				Verbs:         []string{"update"},
			},
		},
	}
}

func buildGatewayScalerRoleBinding(systemNamespace string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		TypeMeta: metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewayScalerRBACName,
			Namespace: systemNamespace,
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     GatewayScalerRBACName,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      "ServiceAccount",
				Name:      GatewayServiceAccountName,
				Namespace: systemNamespace,
			},
		},
	}
}

func buildGatewayConfigMap(systemNamespace, gatewayYAML string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewayConfigMapName,
			Namespace: systemNamespace,
		},
		Data: map[string]string{
			"gateway.yaml": gatewayYAML,
		},
	}
}

func buildCLIProxyPVC(systemNamespace string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PersistentVolumeClaim"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      CLIProxyPVCName,
			Namespace: systemNamespace,
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{
				corev1.ReadWriteOnce,
			},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceStorage: resource.MustParse("1Gi"),
				},
			},
		},
	}
}

func buildGatewayDeployment(cfg Config, configSHA string, preserveReplicas *int32) *appsv1.Deployment {
	replicas := int32(0)
	if preserveReplicas != nil {
		replicas = *preserveReplicas
	}

	gatewayEnv := []corev1.EnvVar{
		secretEnvVar("ADA_SIGNING_KEY", SigningKeySecretName, SigningKeySecretKey, false),
		secretEnvVar("GITHUB_PAT", GatewaySecretsName, GitHubPATSecretKey, false),
		secretEnvVar("OPENAI_API_KEY", GatewaySecretsName, "openai-api-key", true),
		secretEnvVar("ANTHROPIC_API_KEY", GatewaySecretsName, "anthropic-api-key", true),
		secretEnvVar("GEMINI_API_KEY", GatewaySecretsName, "gemini-api-key", true),
	}

	gatewayCPU := "250m"
	gatewayMemory := "512Mi"
	if cfg.Gateway.CLIProxy.Enabled {
		gatewayEnv = append(gatewayEnv, secretEnvVar("CLIPROXY_API_KEY", GatewaySecretsName, CLIProxyAPIKeySecretKey, true))
		gatewayCPU = "125m"
		gatewayMemory = "256Mi"
	}

	gatewayContainer := corev1.Container{
		Name:  sandbox.DefaultGatewayDeployment,
		Image: cfg.ResolvedGatewayImage(),
		Ports: []corev1.ContainerPort{
			{Name: "http", ContainerPort: 8080},
		},
		Env: gatewayEnv,
		VolumeMounts: []corev1.VolumeMount{
			{
				Name:      "gateway-config",
				MountPath: "/etc/ada/gateway.yaml",
				SubPath:   "gateway.yaml",
				ReadOnly:  true,
			},
			{
				Name:      "kube-api-access",
				MountPath: "/var/run/secrets/kubernetes.io/serviceaccount",
				ReadOnly:  true,
			},
		},
		LivenessProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path: "/livez",
					Port: intstr.FromString("http"),
				},
			},
			InitialDelaySeconds: 5,
			PeriodSeconds:       10,
		},
		ReadinessProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path: "/healthz",
					Port: intstr.FromString("http"),
				},
			},
			InitialDelaySeconds: 2,
			PeriodSeconds:       5,
		},
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: ptr.To(false),
			RunAsNonRoot:             ptr.To(true),
			ReadOnlyRootFilesystem:   ptr.To(true),
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			},
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		},
		Resources: fixedResources(gatewayCPU, gatewayMemory),
	}

	containers := []corev1.Container{gatewayContainer}
	volumes := []corev1.Volume{
		{
			Name: "gateway-config",
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: GatewayConfigMapName},
				},
			},
		},
		{
			Name: "kube-api-access",
			VolumeSource: corev1.VolumeSource{
				Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{
						{
							ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
								ExpirationSeconds: ptr.To(int64(3600)),
								Path:              "token",
							},
						},
						{
							ConfigMap: &corev1.ConfigMapProjection{
								LocalObjectReference: corev1.LocalObjectReference{Name: "kube-root-ca.crt"},
								Items: []corev1.KeyToPath{
									{Key: "ca.crt", Path: "ca.crt"},
								},
							},
						},
						{
							DownwardAPI: &corev1.DownwardAPIProjection{
								Items: []corev1.DownwardAPIVolumeFile{
									{
										Path: "namespace",
										FieldRef: &corev1.ObjectFieldSelector{
											FieldPath: "metadata.namespace",
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	var strategy appsv1.DeploymentStrategy
	if cfg.Gateway.CLIProxy.Enabled {
		strategy.Type = appsv1.RecreateDeploymentStrategyType
		cliproxyProbe := &corev1.ProbeHandler{
			Exec: &corev1.ExecAction{
				Command: []string{"bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8317"},
			},
		}
		containers = append(containers, corev1.Container{
			Name:  CLIProxyContainerName,
			Image: CLIProxyImage,
			LivenessProbe: &corev1.Probe{
				ProbeHandler:        *cliproxyProbe,
				InitialDelaySeconds: 5,
				PeriodSeconds:       10,
			},
			ReadinessProbe: &corev1.Probe{
				ProbeHandler:        *cliproxyProbe,
				InitialDelaySeconds: 2,
				PeriodSeconds:       5,
			},
			VolumeMounts: []corev1.VolumeMount{
				{
					Name:      "cliproxy-config",
					MountPath: "/CLIProxyAPI/config.yaml",
					SubPath:   "config.yaml",
					ReadOnly:  true,
				},
				{
					Name:      "cliproxy-state",
					MountPath: "/root/.cli-proxy-api",
				},
			},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ptr.To(false),
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{"ALL"},
				},
				SeccompProfile: &corev1.SeccompProfile{
					Type: corev1.SeccompProfileTypeRuntimeDefault,
				},
			},
			Resources: fixedResources("125m", "256Mi"),
		})
		volumes = append(volumes,
			corev1.Volume{
				Name: "cliproxy-config",
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{
						SecretName: GatewaySecretsName,
						Items: []corev1.KeyToPath{
							{Key: CLIProxyConfigSecretKey, Path: "config.yaml"},
						},
					},
				},
			},
			corev1.Volume{
				Name: "cliproxy-state",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
						ClaimName: CLIProxyPVCName,
					},
				},
			},
		)
	}

	deployLabels := map[string]string{
		GatewayAppLabel: sandbox.DefaultGatewayDeployment,
	}
	if len(validation.IsValidLabelValue(cfg.CLIVersion)) == 0 {
		deployLabels[VersionAnnotation] = cfg.CLIVersion
	}

	return &appsv1.Deployment{
		TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      sandbox.DefaultGatewayDeployment,
			Namespace: cfg.SystemNamespace,
			Labels:    deployLabels,
			Annotations: map[string]string{
				VersionAnnotation: cfg.CLIVersion,
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
			Strategy: strategy,
			Selector: &metav1.LabelSelector{
				MatchLabels: map[string]string{
					GatewayAppLabel: sandbox.DefaultGatewayDeployment,
				},
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: map[string]string{
						GatewayAppLabel: sandbox.DefaultGatewayDeployment,
					},
					Annotations: map[string]string{
						ConfigSHAAnnotation: configSHA,
					},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName:           GatewayServiceAccountName,
					AutomountServiceAccountToken: ptr.To(false),
					Containers:                   containers,
					Volumes:                      volumes,
				},
			},
		},
	}
}

func buildGatewayService(systemNamespace string) *corev1.Service {
	return &corev1.Service{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewayServiceName,
			Namespace: systemNamespace,
			Labels: map[string]string{
				GatewayAppLabel: sandbox.DefaultGatewayDeployment,
			},
		},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeClusterIP,
			Selector: map[string]string{
				GatewayAppLabel: sandbox.DefaultGatewayDeployment,
			},
			Ports: []corev1.ServicePort{
				{
					Name:       "http",
					Port:       8080,
					TargetPort: intstr.FromString("http"),
				},
			},
		},
	}
}

func secretEnvVar(name, secretName, key string, optional bool) corev1.EnvVar {
	ref := &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
		Key:                  key,
	}
	if optional {
		ref.Optional = ptr.To(true)
	}
	return corev1.EnvVar{
		Name: name,
		ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: ref,
		},
	}
}

func fixedResources(cpu, memory string) corev1.ResourceRequirements {
	list := corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse(cpu),
		corev1.ResourceMemory: resource.MustParse(memory),
	}
	return corev1.ResourceRequirements{
		Requests: list.DeepCopy(),
		Limits:   list,
	}
}

func toUnstructured(obj any) (*unstructured.Unstructured, error) {
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return nil, fmt.Errorf("convert object to unstructured: %w", err)
	}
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
	return &unstructured.Unstructured{Object: raw}, nil
}
