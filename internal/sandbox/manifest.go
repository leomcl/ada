package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
)

const (
	ManagedByLabel              = "app.kubernetes.io/managed-by"
	ManagedByValue              = "ada"
	ManagedBySelector           = ManagedByLabel + "=" + ManagedByValue
	SandboxNameLabel            = "ada.io/sandbox"
	TokenSecretKey              = "token"
	TailscaleSecretKey          = "ts-authkey"
	TailscaleContainerName      = "tailscale"
	TailscaleServeConfigMapName = "ada-tailscale-serve"
	RepoAnnotation              = "ada.io/repo"
	TailscaleMintAnnotation     = "ada.io/tailscale-mint"
	accessAnnotation            = "ada.io/access"
	harnessAnnotation           = "ada.io/harness"
	spotAnnotation              = "ada.io/spot"
	podNameAnnotation           = "agents.x-k8s.io/pod-name"
	gkeSpotNodeSelectorKey      = "cloud.google.com/gke-spot"
	defaultGitAuthorName        = "Ada"
	defaultGitAuthorEmail       = "ada@localhost"
	rexServeVolumeName          = "rex-serve"
	rexServeMountPath           = "/tmp/rex-serve"
	tailscaleStateVolumeName    = "tailscale-state"
	tailscaleStateMountPath     = "/tmp/tailscale-state"
	tailscaleRunVolumeName      = "tailscale-run"
	tailscaleRunMountPath       = "/tmp/tailscale-run"
	tailscaleServeVolumeName    = "tailscale-serve-config"
	tailscaleServeMountPath     = "/etc/tailscale"
	tailscaleHealthPort         = 9002
)

func TokenSecretName(sandboxName string) string {
	return sandboxName + "-token"
}

func TailscaleSecretName(sandboxName string) string {
	return sandboxName + "-tailscale"
}

func PodName(sb *Sandbox) string {
	if name := sb.Annotations[podNameAnnotation]; name != "" {
		return name
	}
	return sb.Name
}

func Repo(sb *Sandbox) string {
	return sb.Annotations[RepoAnnotation]
}

func Harness(sb *Sandbox) string {
	return sb.Annotations[harnessAnnotation]
}

func Access(sb *Sandbox) string {
	return sb.Annotations[accessAnnotation]
}

func NeedsTailscaleMint(sb *Sandbox) bool {
	return sb.Annotations[TailscaleMintAnnotation] == "true"
}

func Spot(sb *Sandbox) bool {
	return sb.Annotations[spotAnnotation] == "true"
}

func GenerateName(repo string) (string, error) {
	if _, name, ok := strings.Cut(repo, "/"); ok {
		repo = name
	}
	prefix := sanitizeDNSLabel(strings.TrimSuffix(repo, ".git"))
	if prefix == "" {
		prefix = "s"
	} else if prefix[0] < 'a' || prefix[0] > 'z' {
		prefix = "s-" + prefix
	}
	if len(prefix) > 54 {
		prefix = strings.TrimRight(prefix[:54], "-")
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate sandbox suffix: %w", err)
	}
	return prefix + "-" + hex.EncodeToString(suffix[:]), nil
}

func sanitizeDNSLabel(raw string) string {
	var b strings.Builder
	lastDash := true
	for _, r := range strings.ToLower(raw) {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if isAlnum {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func buildSandbox(cfg Config, sandboxName string, expiresAt time.Time) *Sandbox {
	labels := map[string]string{
		ManagedByLabel:   ManagedByValue,
		SandboxNameLabel: sandboxName,
	}
	annotations := map[string]string{
		RepoAnnotation:   cfg.Repo,
		accessAnnotation: cfg.Access,
	}
	if cfg.Harness != "" {
		annotations[harnessAnnotation] = cfg.Harness
	}
	if cfg.Spot {
		annotations[spotAnnotation] = "true"
	}
	if cfg.Access == "rex" && cfg.TailscaleAuthKey == "" {
		annotations[TailscaleMintAnnotation] = "true"
	}

	sandboxContainer := corev1.Container{
		Name:       "sandbox",
		Image:      cfg.Image,
		WorkingDir: "/workspace",
		Env:        buildEnv(cfg, sandboxName),
		Resources:  buildResources(cfg),
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: ptr.To(false),
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			},
		},
		ReadinessProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				Exec: &corev1.ExecAction{
					Command: []string{"test", "-f", "/tmp/ada-ready"},
				},
			},
			PeriodSeconds: 1,
		},
	}

	containers := []corev1.Container{sandboxContainer}
	var initContainers []corev1.Container
	var volumes []corev1.Volume

	if cfg.Access == "rex" {
		containers[0].VolumeMounts = append(containers[0].VolumeMounts, corev1.VolumeMount{
			Name:      rexServeVolumeName,
			MountPath: rexServeMountPath,
		})
		initContainers = append(initContainers, buildTailscaleSidecar(cfg, sandboxName))
		volumes = append(volumes,
			corev1.Volume{
				Name:         rexServeVolumeName,
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
			},
			corev1.Volume{
				Name:         tailscaleStateVolumeName,
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
			},
			corev1.Volume{
				Name:         tailscaleRunVolumeName,
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
			},
			corev1.Volume{
				Name: tailscaleServeVolumeName,
				VolumeSource: corev1.VolumeSource{
					ConfigMap: &corev1.ConfigMapVolumeSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: TailscaleServeConfigMapName},
					},
				},
			},
		)
	}

	podSpec := corev1.PodSpec{
		AutomountServiceAccountToken: ptr.To(false),
		RestartPolicy:                corev1.RestartPolicyNever,
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: ptr.To(true),
			RunAsUser:    ptr.To[int64](1000),
			RunAsGroup:   ptr.To[int64](1000),
			FSGroup:      ptr.To[int64](1000),
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		},
		InitContainers: initContainers,
		Containers:     containers,
		Volumes:        volumes,
	}
	if cfg.RuntimeClass != "" {
		podSpec.RuntimeClassName = ptr.To(cfg.RuntimeClass)
	}
	if cfg.Spot {
		podSpec.NodeSelector = map[string]string{
			gkeSpotNodeSelectorKey: "true",
		}
	}

	return &Sandbox{
		TypeMeta: metav1.TypeMeta{
			APIVersion: SandboxGroupVersion.String(),
			Kind:       SandboxKind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:        sandboxName,
			Namespace:   cfg.Namespace,
			Labels:      labels,
			Annotations: annotations,
		},
		Spec: SandboxSpec{
			SandboxBlueprint: SandboxBlueprint{
				PodTemplate: PodTemplate{
					ObjectMeta: PodMetadata{
						Labels: map[string]string{
							ManagedByLabel:   ManagedByValue,
							SandboxNameLabel: sandboxName,
						},
					},
					Spec: podSpec,
				},
			},
			Lifecycle: Lifecycle{
				ShutdownTime:   ptr.To(metav1.NewTime(expiresAt)),
				ShutdownPolicy: ptr.To(ShutdownPolicyDelete),
			},
			OperatingMode: SandboxOperatingModeRunning,
		},
	}
}

func buildEnv(cfg Config, sandboxName string) []corev1.EnvVar {
	secretEnv := func(envName, secretName, key string) corev1.EnvVar {
		return corev1.EnvVar{
			Name: envName,
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
					Key:                  key,
				},
			},
		}
	}

	tokenSecret := TokenSecretName(sandboxName)
	env := []corev1.EnvVar{
		secretEnv("ADA_TOKEN", tokenSecret, TokenSecretKey),
		secretEnv("OPENAI_API_KEY", tokenSecret, TokenSecretKey),
		secretEnv("ANTHROPIC_AUTH_TOKEN", tokenSecret, TokenSecretKey),
		secretEnv("GEMINI_API_KEY", tokenSecret, TokenSecretKey),
	}

	env = append(env,
		corev1.EnvVar{Name: "ADA_REPO", Value: cfg.Repo},
		corev1.EnvVar{Name: "ADA_SANDBOX_NAME", Value: sandboxName},
		corev1.EnvVar{Name: "ACCESS", Value: cfg.Access},
	)
	if cfg.Branch != "" {
		env = append(env, corev1.EnvVar{Name: "ADA_BRANCH", Value: cfg.Branch})
	}
	if cfg.WIPRef != "" {
		env = append(env, corev1.EnvVar{Name: "ADA_WIP_REF", Value: cfg.WIPRef})
	}
	if cfg.Harness != "" {
		env = append(env, corev1.EnvVar{Name: "HARNESS", Value: cfg.Harness})
	}
	env = append(env,
		corev1.EnvVar{Name: "ADA_GATEWAY", Value: cfg.GatewayURL},
		corev1.EnvVar{Name: "OPENAI_BASE_URL", Value: cfg.GatewayURL + "/v1"},
		corev1.EnvVar{Name: "ANTHROPIC_BASE_URL", Value: cfg.GatewayURL + "/anthropic"},
		corev1.EnvVar{Name: "GEMINI_API_BASE_URL", Value: cfg.GatewayURL + "/google"},
		corev1.EnvVar{Name: "GOOGLE_GEMINI_BASE_URL", Value: cfg.GatewayURL + "/google"},
		corev1.EnvVar{Name: "GIT_CONFIG_COUNT", Value: "2"},
		corev1.EnvVar{Name: "GIT_CONFIG_KEY_0", Value: fmt.Sprintf("url.%s/github/.insteadOf", cfg.GatewayURL)},
		corev1.EnvVar{Name: "GIT_CONFIG_VALUE_0", Value: "https://github.com/"},
		corev1.EnvVar{Name: "GIT_CONFIG_KEY_1", Value: "credential.helper"},
		corev1.EnvVar{Name: "GIT_CONFIG_VALUE_1", Value: "!f() { echo username=x-access-token; echo password=$ADA_TOKEN; }; f"},
	)
	authorName := cfg.GitAuthorName
	if authorName == "" {
		authorName = defaultGitAuthorName
	}
	authorEmail := cfg.GitAuthorEmail
	if authorEmail == "" {
		authorEmail = defaultGitAuthorEmail
	}
	env = append(env,
		corev1.EnvVar{Name: "GIT_AUTHOR_NAME", Value: authorName},
		corev1.EnvVar{Name: "GIT_COMMITTER_NAME", Value: authorName},
		corev1.EnvVar{Name: "GIT_AUTHOR_EMAIL", Value: authorEmail},
		corev1.EnvVar{Name: "GIT_COMMITTER_EMAIL", Value: authorEmail},
	)
	return env
}

func buildTailscaleSidecar(cfg Config, sandboxName string) corev1.Container {
	image := strings.TrimSpace(cfg.TailscaleImage)
	if image == "" {
		image = defaultTailscaleImage
	}

	sidecarResources := corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse("100m"),
		corev1.ResourceMemory: resource.MustParse("256Mi"),
	}

	return corev1.Container{
		Name:          TailscaleContainerName,
		Image:         image,
		RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways),
		Env: []corev1.EnvVar{
			{
				Name: "TS_AUTHKEY",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: TailscaleSecretName(sandboxName)},
						Key:                  TailscaleSecretKey,
					},
				},
			},
			{Name: "TMPDIR", Value: tailscaleRunMountPath},
			{Name: "TS_USERSPACE", Value: "true"},
			{Name: "TS_KUBE_SECRET", Value: ""},
			{Name: "TS_HOSTNAME", Value: sandboxName},
			{Name: "TS_AUTH_ONCE", Value: "true"},
			{Name: "TS_STATE_DIR", Value: tailscaleStateMountPath},
			{Name: "TS_SOCKET", Value: tailscaleRunMountPath + "/tailscaled.sock"},
			{Name: "TS_SERVE_CONFIG", Value: tailscaleServeMountPath + "/serve.json"},
			{Name: "TS_ENABLE_HEALTH_CHECK", Value: "true"},
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: rexServeVolumeName, MountPath: rexServeMountPath},
			{Name: tailscaleServeVolumeName, MountPath: tailscaleServeMountPath, ReadOnly: true},
			{Name: tailscaleStateVolumeName, MountPath: tailscaleStateMountPath},
			{Name: tailscaleRunVolumeName, MountPath: tailscaleRunMountPath},
		},
		ReadinessProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path: "/healthz",
					Port: intstr.FromInt(tailscaleHealthPort),
				},
			},
			InitialDelaySeconds: 2,
			PeriodSeconds:       2,
		},
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: ptr.To(false),
			ReadOnlyRootFilesystem:   ptr.To(true),
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			},
		},
		Resources: corev1.ResourceRequirements{
			Requests: sidecarResources,
			Limits:   sidecarResources.DeepCopy(),
		},
	}
}

func buildResources(cfg Config) corev1.ResourceRequirements {
	resources := corev1.ResourceList{}
	if cfg.CPU != "" {
		resources[corev1.ResourceCPU] = resource.MustParse(cfg.CPU)
	}
	if cfg.Memory != "" {
		resources[corev1.ResourceMemory] = resource.MustParse(cfg.Memory)
	}
	if cfg.EphemeralStorage != "" {
		resources[corev1.ResourceEphemeralStorage] = resource.MustParse(cfg.EphemeralStorage)
	}
	if len(resources) == 0 {
		return corev1.ResourceRequirements{}
	}
	return corev1.ResourceRequirements{
		Requests: resources,
		Limits:   resources.DeepCopy(),
	}
}
