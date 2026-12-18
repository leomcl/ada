package sandbox

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
)

func newTestDynamicClient(t *testing.T) *dynamicfake.FakeDynamicClient {
	t.Helper()
	scheme := runtime.NewScheme()
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		scheme,
		map[schema.GroupVersionResource]string{
			SandboxGVR: "SandboxList",
		},
	)
	var seq atomic.Int64
	client.PrependReactor("create", "sandboxes", func(action k8stesting.Action) (bool, runtime.Object, error) {
		createAction, ok := action.(k8stesting.CreateAction)
		if !ok {
			return false, nil, nil
		}
		u, ok := createAction.GetObject().(*unstructured.Unstructured)
		if !ok {
			return false, nil, nil
		}
		if u.GetUID() == "" {
			u.SetUID(types.UID("uid-" + string(rune('a'+seq.Add(1)-1))))
		}
		if ts := u.GetCreationTimestamp(); ts.IsZero() {
			u.SetCreationTimestamp(metav1.NewTime(time.Unix(1700000000, 0).UTC()))
		}
		return false, nil, nil
	})
	return client
}

func newTestClient(t *testing.T, objects ...runtime.Object) (*Client, *kubefake.Clientset, *dynamicfake.FakeDynamicClient) {
	t.Helper()
	kubeClient := kubefake.NewSimpleClientset(objects...)
	dynamicClient := newTestDynamicClient(t)
	return &Client{kube: kubeClient, dynamic: dynamicClient}, kubeClient, dynamicClient
}

func TestGenerateName(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-z][a-z0-9-]*-[0-9a-f]{8}$`)

	nameA, err := GenerateName("leomcl/Better_Branch.git")
	if err != nil {
		t.Fatalf("GenerateName: %v", err)
	}
	nameB, err := GenerateName("leomcl/Better_Branch.git")
	if err != nil {
		t.Fatalf("GenerateName: %v", err)
	}

	if !strings.HasPrefix(nameA, "better-branch-") {
		t.Fatalf("expected prefix better-branch-, got %q", nameA)
	}
	if !pattern.MatchString(nameA) {
		t.Fatalf("invalid DNS label %q", nameA)
	}
	if nameA == nameB {
		t.Fatalf("expected unique names across calls, got duplicate %q", nameA)
	}

	numericName, err := GenerateName("org/123app")
	if err != nil {
		t.Fatalf("GenerateName(numeric): %v", err)
	}
	if !strings.HasPrefix(numericName, "s-123app-") {
		t.Fatalf("expected prefix s-123app-, got %q", numericName)
	}
	if !pattern.MatchString(numericName) {
		t.Fatalf("numeric repo did not produce valid DNS-1035 label: %q", numericName)
	}

	longRepo := "org/" + strings.Repeat("abcde-", 11)
	longName, err := GenerateName(longRepo)
	if err != nil {
		t.Fatalf("GenerateName(long): %v", err)
	}
	if len(longName) > maxSandboxNameLength {
		t.Fatalf("name exceeded %d chars: len=%d (%q)", maxSandboxNameLength, len(longName), longName)
	}
	if !ValidSandboxName(longName) {
		t.Fatalf("generated name failed ValidSandboxName: %q", longName)
	}
	if strings.Contains(longName, "--") {
		t.Fatalf("truncated name kept trailing dash before suffix: %q", longName)
	}
	if !pattern.MatchString(longName) {
		t.Fatalf("invalid truncated DNS label %q", longName)
	}
}

func TestCreateSandboxAndTailscaleSecret(t *testing.T) {
	ctx := context.Background()
	client, kubeClient, _ := newTestClient(t)

	cfg := Defaults()
	cfg.Repo = "leomcl/better-branch.git"
	cfg.Branch = "feature/ux"
	cfg.WIPRef = "refs/heads/ada/wip-test"
	cfg.GitAuthorName = "Ada Developer"
	cfg.GitAuthorEmail = "ada@example.com"
	cfg.Access = "rex"
	cfg.Harness = "claude"
	cfg.Spot = true
	cfg.TailscaleAuthKey = "dummy-tailscale-ephemeral-1"

	sb, err := client.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if sb.Name == "" {
		t.Fatal("expected generated sandbox name")
	}
	tokenSecretName := TokenSecretName(sb.Name)
	tailscaleSecretName := TailscaleSecretName(sb.Name)

	if _, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(ctx, tokenSecretName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected CLI not to create %s, got err=%v", tokenSecretName, err)
	}

	secret, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(ctx, tailscaleSecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get created tailscale secret: %v", err)
	}
	if gotTS := string(secret.Data[TailscaleSecretKey]); gotTS != "dummy-tailscale-ephemeral-1" {
		t.Fatalf("secret ts-authkey: got %q", gotTS)
	}
	if _, hasToken := secret.Data[TokenSecretKey]; hasToken {
		t.Fatal("tailscale secret must not contain sandbox token")
	}

	if len(secret.OwnerReferences) != 1 {
		t.Fatalf("expected 1 ownerReference on secret, got %d", len(secret.OwnerReferences))
	}
	owner := secret.OwnerReferences[0]
	if owner.APIVersion != "agents.x-k8s.io/v1beta1" || owner.Kind != "Sandbox" || owner.Name != sb.Name || owner.UID != sb.UID {
		t.Fatalf("unexpected ownerReference: %+v (sandbox UID=%s)", owner, sb.UID)
	}
	if owner.Controller != nil || owner.BlockOwnerDeletion != nil {
		t.Fatalf("expected Controller and BlockOwnerDeletion to be nil, got %+v", owner)
	}

	podSpec := sb.Spec.PodTemplate.Spec
	if podSpec.RuntimeClassName == nil || *podSpec.RuntimeClassName != "gvisor" {
		t.Fatalf("expected runtimeClassName gvisor, got %v", podSpec.RuntimeClassName)
	}
	if podSpec.AutomountServiceAccountToken == nil || *podSpec.AutomountServiceAccountToken {
		t.Fatalf("expected automountServiceAccountToken=false, got %v", podSpec.AutomountServiceAccountToken)
	}
	if podSpec.SecurityContext == nil ||
		podSpec.SecurityContext.RunAsNonRoot == nil || !*podSpec.SecurityContext.RunAsNonRoot ||
		podSpec.SecurityContext.RunAsUser == nil || *podSpec.SecurityContext.RunAsUser != 1000 ||
		podSpec.SecurityContext.RunAsGroup == nil || *podSpec.SecurityContext.RunAsGroup != 1000 ||
		podSpec.SecurityContext.FSGroup == nil || *podSpec.SecurityContext.FSGroup != 1000 ||
		podSpec.SecurityContext.SeccompProfile == nil ||
		podSpec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("unexpected pod SecurityContext: %+v", podSpec.SecurityContext)
	}
	if podSpec.NodeSelector[gkeSpotNodeSelectorKey] != "true" {
		t.Fatalf("expected spot nodeSelector, got %+v", podSpec.NodeSelector)
	}
	if !Spot(sb) {
		t.Fatal("expected Spot(sb) to be true")
	}
	if len(podSpec.Containers) != 1 {
		t.Fatalf("expected 1 regular container (sandbox), got %d", len(podSpec.Containers))
	}
	if len(podSpec.InitContainers) != 1 {
		t.Fatalf("expected 1 native sidecar initContainer (tailscale), got %d", len(podSpec.InitContainers))
	}
	if NeedsTailscaleMint(sb) {
		t.Fatal("expected TailscaleMintAnnotation to be unset when explicit TailscaleAuthKey is provided")
	}

	container := podSpec.Containers[0]
	if container.Image != "ghcr.io/leomcl/ada-base:latest" {
		t.Fatalf("default image: got %q, want ghcr.io/leomcl/ada-base:latest", container.Image)
	}
	if container.SecurityContext == nil ||
		container.SecurityContext.AllowPrivilegeEscalation == nil || *container.SecurityContext.AllowPrivilegeEscalation ||
		container.SecurityContext.Capabilities == nil ||
		!reflect.DeepEqual(container.SecurityContext.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Fatalf("unexpected container SecurityContext: %+v", container.SecurityContext)
	}
	wantResources := map[corev1.ResourceName]string{
		corev1.ResourceCPU:              "2",
		corev1.ResourceMemory:           "4Gi",
		corev1.ResourceEphemeralStorage: "9Gi",
	}
	for resName, wantQty := range wantResources {
		want := resource.MustParse(wantQty)
		if got := container.Resources.Requests[resName]; !got.Equal(want) {
			t.Fatalf("resource request %s: got %s, want %s", resName, got.String(), want.String())
		}
		if got := container.Resources.Limits[resName]; !got.Equal(want) {
			t.Fatalf("resource limit %s: got %s, want %s", resName, got.String(), want.String())
		}
	}
	if container.ReadinessProbe == nil || container.ReadinessProbe.Exec == nil {
		t.Fatalf("expected exec ReadinessProbe on sandbox container, got %+v", container.ReadinessProbe)
	}
	wantProbeCmd := []string{"test", "-f", "/tmp/ada-ready"}
	if !reflect.DeepEqual(container.ReadinessProbe.Exec.Command, wantProbeCmd) {
		t.Fatalf("ReadinessProbe command: got %v, want %v", container.ReadinessProbe.Exec.Command, wantProbeCmd)
	}

	envMap := make(map[string]corev1.EnvVar)
	for _, ev := range container.Env {
		envMap[ev.Name] = ev
	}

	if _, exists := envMap["ANTHROPIC_API_KEY"]; exists {
		t.Fatal("ANTHROPIC_API_KEY should not be set when ANTHROPIC_AUTH_TOKEN is used")
	}
	if _, exists := envMap["TS_AUTHKEY"]; exists {
		t.Fatal("TS_AUTHKEY must not be exposed to the sandbox container")
	}

	for _, secretEnvName := range []string{"ADA_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GEMINI_API_KEY"} {
		ev, ok := envMap[secretEnvName]
		if !ok {
			t.Fatalf("missing env %s", secretEnvName)
		}
		if ev.Value != "" {
			t.Fatalf("env %s must not embed inline token value", secretEnvName)
		}
		if ev.ValueFrom == nil || ev.ValueFrom.SecretKeyRef == nil ||
			ev.ValueFrom.SecretKeyRef.Name != tokenSecretName || ev.ValueFrom.SecretKeyRef.Key != TokenSecretKey {
			t.Fatalf("env %s has unexpected secretKeyRef: %+v", secretEnvName, ev.ValueFrom)
		}
	}

	sidecar := podSpec.InitContainers[0]
	if sidecar.Name != TailscaleContainerName || sidecar.Image != defaultTailscaleImage {
		t.Fatalf("unexpected tailscale sidecar: name=%q image=%q", sidecar.Name, sidecar.Image)
	}
	if sidecar.RestartPolicy == nil || *sidecar.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Fatalf("expected native sidecar RestartPolicy=Always, got %v", sidecar.RestartPolicy)
	}
	if gotMem := sidecar.Resources.Limits[corev1.ResourceMemory]; !gotMem.Equal(resource.MustParse("256Mi")) {
		t.Fatalf("sidecar memory limit: got %s, want 256Mi", gotMem.String())
	}
	if gotDisk := sidecar.Resources.Requests[corev1.ResourceEphemeralStorage]; !gotDisk.Equal(resource.MustParse("256Mi")) {
		t.Fatalf("sidecar ephemeral-storage request: got %s, want 256Mi", gotDisk.String())
	}
	if sidecar.SecurityContext == nil ||
		sidecar.SecurityContext.ReadOnlyRootFilesystem == nil || !*sidecar.SecurityContext.ReadOnlyRootFilesystem ||
		sidecar.SecurityContext.AllowPrivilegeEscalation == nil || *sidecar.SecurityContext.AllowPrivilegeEscalation ||
		sidecar.SecurityContext.Capabilities == nil ||
		!reflect.DeepEqual(sidecar.SecurityContext.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Fatalf("unexpected tailscale sidecar SecurityContext: %+v", sidecar.SecurityContext)
	}
	if sidecar.ReadinessProbe == nil || sidecar.ReadinessProbe.HTTPGet == nil || sidecar.ReadinessProbe.HTTPGet.Path != "/healthz" {
		t.Fatalf("unexpected tailscale sidecar ReadinessProbe: %+v", sidecar.ReadinessProbe)
	}

	sidecarEnv := make(map[string]corev1.EnvVar)
	for _, ev := range sidecar.Env {
		sidecarEnv[ev.Name] = ev
	}
	tsEnv := sidecarEnv["TS_AUTHKEY"]
	if tsEnv.ValueFrom == nil || tsEnv.ValueFrom.SecretKeyRef == nil ||
		tsEnv.ValueFrom.SecretKeyRef.Name != tailscaleSecretName || tsEnv.ValueFrom.SecretKeyRef.Key != TailscaleSecretKey {
		t.Fatalf("unexpected sidecar TS_AUTHKEY env: %+v", tsEnv)
	}
	for k, wantVal := range map[string]string{
		"TMPDIR":                 tailscaleRunMountPath,
		"TS_USERSPACE":           "true",
		"TS_KUBE_SECRET":         "",
		"TS_HOSTNAME":            sb.Name,
		"TS_AUTH_ONCE":           "true",
		"TS_STATE_DIR":           tailscaleStateMountPath,
		"TS_SOCKET":              tailscaleRunMountPath + "/tailscaled.sock",
		"TS_SERVE_CONFIG":        tailscaleServeMountPath + "/serve.json",
		"TS_ENABLE_HEALTH_CHECK": "true",
	} {
		ev, ok := sidecarEnv[k]
		if !ok || ev.Value != wantVal {
			t.Fatalf("sidecar env %s: got %q (present=%v), want %q", k, ev.Value, ok, wantVal)
		}
	}
	if sidecar.Lifecycle == nil || sidecar.Lifecycle.PreStop == nil || sidecar.Lifecycle.PreStop.Exec == nil {
		t.Fatalf("expected PreStop exec hook on tailscale sidecar, got %+v", sidecar.Lifecycle)
	}
	wantPreStop := []string{"tailscale", "--socket=" + tailscaleRunMountPath + "/tailscaled.sock", "logout"}
	if !reflect.DeepEqual(sidecar.Lifecycle.PreStop.Exec.Command, wantPreStop) {
		t.Fatalf("sidecar PreStop command: got %v, want %v", sidecar.Lifecycle.PreStop.Exec.Command, wantPreStop)
	}
	if len(container.VolumeMounts) != 0 {
		t.Fatalf("expected sandbox container to mount no Tailscale volumes, got %+v", container.VolumeMounts)
	}

	wantPlain := map[string]string{
		"ADA_REPO":               "leomcl/better-branch",
		"ADA_BRANCH":             "feature/ux",
		"ADA_WIP_REF":            "refs/heads/ada/wip-test",
		"ADA_SANDBOX_NAME":       sb.Name,
		"ACCESS":                 "rex",
		"HARNESS":                "claude",
		"ADA_GATEWAY":            defaultGatewayURL,
		"OPENAI_BASE_URL":        defaultGatewayURL + "/v1",
		"ANTHROPIC_BASE_URL":     defaultGatewayURL + "/anthropic",
		"GEMINI_API_BASE_URL":    defaultGatewayURL + "/google",
		"GOOGLE_GEMINI_BASE_URL": defaultGatewayURL + "/google",
		"GIT_CONFIG_COUNT":       "2",
		"GIT_CONFIG_KEY_0":       "url." + defaultGatewayURL + "/github/.insteadOf",
		"GIT_CONFIG_VALUE_0":     "https://github.com/",
		"GIT_CONFIG_KEY_1":       "credential.helper",
		"GIT_CONFIG_VALUE_1":     "!f() { echo username=x-access-token; echo password=$ADA_TOKEN; }; f",
		"GIT_AUTHOR_NAME":        "Ada Developer",
		"GIT_COMMITTER_NAME":     "Ada Developer",
		"GIT_AUTHOR_EMAIL":       "ada@example.com",
		"GIT_COMMITTER_EMAIL":    "ada@example.com",
	}
	for k, wantVal := range wantPlain {
		if got := envMap[k].Value; got != wantVal {
			t.Fatalf("env %s: got %q, want %q", k, got, wantVal)
		}
	}
}

func TestCreateWithoutTailscaleCreatesNoSecrets(t *testing.T) {
	ctx := context.Background()
	client, kubeClient, _ := newTestClient(t)

	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.SandboxName = "ada-no-ts"

	sb, err := client.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	secrets, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("List secrets: %v", err)
	}
	if len(secrets.Items) != 0 {
		t.Fatalf("expected 0 secrets created by CLI, got %d", len(secrets.Items))
	}
	forbiddenWhenEmpty := map[string]bool{
		"TS_AUTHKEY":  true,
		"ADA_BRANCH":  true,
		"ADA_WIP_REF": true,
	}
	envMap := make(map[string]string)
	for _, ev := range sb.Spec.PodTemplate.Spec.Containers[0].Env {
		if forbiddenWhenEmpty[ev.Name] {
			t.Fatalf("%s must not be set when config field is empty", ev.Name)
		}
		envMap[ev.Name] = ev.Value
	}
	wantFallbackAuthor := map[string]string{
		"GIT_AUTHOR_NAME":     "Ada",
		"GIT_COMMITTER_NAME":  "Ada",
		"GIT_AUTHOR_EMAIL":    "ada@localhost",
		"GIT_COMMITTER_EMAIL": "ada@localhost",
	}
	for k, want := range wantFallbackAuthor {
		if got := envMap[k]; got != want {
			t.Fatalf("fallback env %s: got %q, want %q", k, got, want)
		}
	}
}

func TestConfigValidateBranch(t *testing.T) {
	cfg := Defaults()
	cfg.Repo = "leomcl/ada"

	for _, valid := range []string{"", "main", "feat/m3a-local-ux"} {
		cfg.Branch = valid
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(branch=%q): unexpected error: %v", valid, err)
		}
	}

	for _, invalid := range []string{"feat bad", "feat\tbad", "feat\nbad", "feat\rbad"} {
		cfg.Branch = invalid
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate(branch=%q): expected error for whitespace in branch", invalid)
		}
	}
}

func TestCreateDoesNotLeaveSecretOnSandboxError(t *testing.T) {
	ctx := context.Background()
	client, kubeClient, dynamicClient := newTestClient(t)
	dynamicClient.PrependReactor("create", "sandboxes", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("webhook rejected sandbox")
	})

	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.SandboxName = "ada-fail"
	cfg.TailscaleAuthKey = "dummy-tailscale-1"

	if _, err := client.Create(ctx, cfg); err == nil {
		t.Fatal("expected error when sandbox creation fails")
	}

	_, getErr := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(ctx, TailscaleSecretName("ada-fail"), metav1.GetOptions{})
	if !apierrors.IsNotFound(getErr) {
		t.Fatalf("expected no secret to be created, got err=%v", getErr)
	}
}

func TestCreateCleansUpSandboxOnTailscaleSecretError(t *testing.T) {
	ctx := context.Background()
	client, kubeClient, dynamicClient := newTestClient(t)
	kubeClient.PrependReactor("create", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("secret quota exceeded")
	})

	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.SandboxName = "ada-secret-fail"
	cfg.Access = "rex"
	cfg.TailscaleAuthKey = "dummy-tailscale-1"

	if _, err := client.Create(ctx, cfg); err == nil {
		t.Fatal("expected error when secret creation fails")
	}

	_, getErr := dynamicClient.Resource(SandboxGVR).Namespace(DefaultWorkloadsNamespace).Get(ctx, "ada-secret-fail", metav1.GetOptions{})
	if !apierrors.IsNotFound(getErr) {
		t.Fatalf("expected sandbox to be cleaned up, got err=%v", getErr)
	}
}

func TestListAndDeleteSandboxes(t *testing.T) {
	ctx := context.Background()
	client, _, dynamicClient := newTestClient(t)

	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.SandboxName = "ada-one"
	cfg.Access = "tty"
	cfg.Harness = "opencode"

	if _, err := client.Create(ctx, cfg); err != nil {
		t.Fatalf("Create: %v", err)
	}

	unrelated := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": SandboxGroupVersion.String(),
			"kind":       SandboxKind,
			"metadata": map[string]any{
				"name":      "not-managed-by-ada",
				"namespace": DefaultWorkloadsNamespace,
			},
		},
	}
	if _, err := dynamicClient.Resource(SandboxGVR).Namespace(DefaultWorkloadsNamespace).Create(ctx, unrelated, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create unrelated sandbox: %v", err)
	}

	items, err := client.List(ctx, DefaultWorkloadsNamespace)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 ada-managed sandbox, got %d: %+v", len(items), items)
	}
	if items[0].Name != "ada-one" || items[0].Repo != "leomcl/ada" || items[0].Access != "tty" || items[0].Harness != "opencode" || items[0].Spot {
		t.Fatalf("unexpected summary: %+v", items[0])
	}

	if err := client.Delete(ctx, DefaultWorkloadsNamespace, "ada-one"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	itemsAfter, err := client.List(ctx, DefaultWorkloadsNamespace)
	if err != nil {
		t.Fatalf("List after delete: %v", err)
	}
	if len(itemsAfter) != 0 {
		t.Fatalf("expected 0 sandboxes after delete, got %d", len(itemsAfter))
	}
}

func TestWaitReady(t *testing.T) {
	ctx := context.Background()
	client, _, dynamicClient := newTestClient(t)

	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.SandboxName = "ada-wait"

	if _, err := client.Create(ctx, cfg); err != nil {
		t.Fatalf("Create: %v", err)
	}

	setStatusCondition := func(status metav1.ConditionStatus, reason, msg string) {
		u, err := dynamicClient.Resource(SandboxGVR).Namespace(DefaultWorkloadsNamespace).Get(ctx, "ada-wait", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Get sandbox: %v", err)
		}
		sb, err := FromUnstructured(u)
		if err != nil {
			t.Fatalf("FromUnstructured: %v", err)
		}
		sb.Status.Conditions = []metav1.Condition{
			{
				Type:    string(SandboxConditionReady),
				Status:  status,
				Reason:  reason,
				Message: msg,
			},
		}
		updated, err := ToUnstructured(sb)
		if err != nil {
			t.Fatalf("ToUnstructured: %v", err)
		}
		if _, err := dynamicClient.Resource(SandboxGVR).Namespace(DefaultWorkloadsNamespace).UpdateStatus(ctx, updated, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("UpdateStatus: %v", err)
		}
	}

	setStatusCondition(metav1.ConditionTrue, "DependenciesReady", "ready")

	readyCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	sb, err := client.WaitReady(readyCtx, DefaultWorkloadsNamespace, "ada-wait")
	if err != nil {
		t.Fatalf("WaitReady(ready): %v", err)
	}
	if sb.Name != "ada-wait" {
		t.Fatalf("unexpected sandbox returned: %s", sb.Name)
	}

	setStatusCondition(metav1.ConditionFalse, SandboxReasonPodFailed, "OOMKilled")
	failCtx, cancelFail := context.WithTimeout(ctx, 3*time.Second)
	defer cancelFail()
	if _, err := client.WaitReady(failCtx, DefaultWorkloadsNamespace, "ada-wait"); err == nil || !strings.Contains(err.Error(), "PodFailed") {
		t.Fatalf("expected terminal PodFailed error, got %v", err)
	}
}

func TestEnsureGatewayRunning(t *testing.T) {
	ctx := context.Background()
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      DefaultGatewayDeployment,
			Namespace: DefaultSystemNamespace,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(0)),
		},
	}
	client, kubeClient, _ := newTestClient(t, deploy)

	// Empty system namespace is a no-op.
	if err := client.EnsureGatewayRunning(ctx, ""); err != nil {
		t.Fatalf("EnsureGatewayRunning(empty): %v", err)
	}
	got, err := kubeClient.AppsV1().Deployments(DefaultSystemNamespace).Get(ctx, DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get deployment: %v", err)
	}
	if got.Spec.Replicas == nil || *got.Spec.Replicas != 0 {
		t.Fatalf("expected replicas to remain 0 when namespace empty, got %v", got.Spec.Replicas)
	}

	before := time.Now().UTC().Add(-time.Second)
	if err := client.EnsureGatewayRunning(ctx, DefaultSystemNamespace); err != nil {
		t.Fatalf("EnsureGatewayRunning: %v", err)
	}
	after := time.Now().UTC().Add(time.Second)

	got, err = kubeClient.AppsV1().Deployments(DefaultSystemNamespace).Get(ctx, DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get deployment after wake: %v", err)
	}
	if got.Spec.Replicas == nil || *got.Spec.Replicas != 1 {
		t.Fatalf("expected replicas=1 after wake, got %v", got.Spec.Replicas)
	}
	rawWake := got.Annotations[GatewayLastWakeAnnotation]
	firstWake, err := time.Parse(time.RFC3339Nano, rawWake)
	if err != nil {
		t.Fatalf("parse %s %q: %v", GatewayLastWakeAnnotation, rawWake, err)
	}
	if firstWake.Before(before) || firstWake.After(after) {
		t.Fatalf("wake timestamp %s outside [%s, %s]", firstWake, before, after)
	}

	// Second wake while already at replicas=1 still refreshes ada.io/last-wake.
	time.Sleep(2 * time.Millisecond)
	if err := client.EnsureGatewayRunning(ctx, DefaultSystemNamespace); err != nil {
		t.Fatalf("EnsureGatewayRunning(second): %v", err)
	}
	got, err = kubeClient.AppsV1().Deployments(DefaultSystemNamespace).Get(ctx, DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get deployment after second wake: %v", err)
	}
	secondWake, err := time.Parse(time.RFC3339Nano, got.Annotations[GatewayLastWakeAnnotation])
	if err != nil {
		t.Fatalf("parse second wake timestamp: %v", err)
	}
	if !secondWake.After(firstWake) {
		t.Fatalf("expected second wake %s to be after first wake %s", secondWake, firstWake)
	}
}

func TestCreateRexWithoutAuthKeyRequestsGatewayMint(t *testing.T) {
	ctx := context.Background()
	client, kubeClient, _ := newTestClient(t)

	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.Access = "rex"
	cfg.SandboxName = "ada-rex-mint"
	cfg.TailscaleAuthKey = "   "

	sb, err := client.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !NeedsTailscaleMint(sb) {
		t.Fatal("expected TailscaleMintAnnotation to be true when access=rex with blank TailscaleAuthKey")
	}
	if len(sb.Spec.PodTemplate.Spec.InitContainers) != 1 {
		t.Fatalf("expected tailscale native sidecar initContainer, got %d", len(sb.Spec.PodTemplate.Spec.InitContainers))
	}
	if _, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(ctx, TailscaleSecretName(sb.Name), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected CLI not to create tailscale secret when gateway mints it, got err=%v", err)
	}
}

func TestCreateNonRexDoesNotCreateUnusedTailscaleSecret(t *testing.T) {
	ctx := context.Background()
	client, kubeClient, _ := newTestClient(t)

	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.Access = "tty"
	cfg.SandboxName = "ada-tty-with-ts-env"
	cfg.TailscaleAuthKey = "dummy-tailscale-unused"

	sb, err := client.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(sb.Spec.PodTemplate.Spec.InitContainers) != 0 {
		t.Fatalf("expected no tailscale sidecar for tty access, got %d", len(sb.Spec.PodTemplate.Spec.InitContainers))
	}
	if _, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(ctx, TailscaleSecretName(sb.Name), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no tailscale secret for non-rex sandbox, got err=%v", err)
	}
}

func TestHasTailscaleOAuth(t *testing.T) {
	ctx := context.Background()

	clientEmpty, _, _ := newTestClient(t)
	has, err := clientEmpty.HasTailscaleOAuth(ctx, DefaultSystemNamespace)
	if err != nil || has {
		t.Fatalf("expected false, nil when secret missing; got has=%v err=%v", has, err)
	}

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GatewaySecretsName,
			Namespace: DefaultSystemNamespace,
		},
		Data: map[string][]byte{
			TailscaleOAuthClientIDKey:     []byte("cid"),
			TailscaleOAuthClientSecretKey: []byte("csec"),
		},
	}
	clientSet, _, _ := newTestClient(t, sec)
	has, err = clientSet.HasTailscaleOAuth(ctx, DefaultSystemNamespace)
	if err != nil || !has {
		t.Fatalf("expected true, nil when both keys present; got has=%v err=%v", has, err)
	}
}

func TestValidSandboxName(t *testing.T) {
	valid := []string{"a", "dev", "ada-dev", "dev1", strings.Repeat("a", maxSandboxNameLength)}
	for _, name := range valid {
		if !ValidSandboxName(name) {
			t.Errorf("expected %q to be valid", name)
		}
		cfg := Defaults()
		cfg.Repo = "leomcl/ada"
		cfg.SandboxName = " " + name + " "
		if err := cfg.Validate(); err != nil {
			t.Errorf("expected Validate() to accept %q, got %v", name, err)
		}
	}

	invalid := []string{"", "1dev", "-dev", "dev-", "Dev", "ada_dev", "ada.dev", strings.Repeat("a", maxSandboxNameLength+1)}
	for _, name := range invalid {
		if ValidSandboxName(name) {
			t.Errorf("expected %q to be invalid", name)
		}
		if name == "" {
			continue
		}
		cfg := Defaults()
		cfg.Repo = "leomcl/ada"
		cfg.SandboxName = name
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected Validate() to reject %q", name)
		}
	}
}

func TestCreateDistinguishesSandboxVsSecretAlreadyExists(t *testing.T) {
	ctx := context.Background()

	client, kubeClient, _ := newTestClient(t)
	cfg := Defaults()
	cfg.Repo = "leomcl/ada"
	cfg.Access = "tty"
	cfg.SandboxName = "ada-dup"

	if _, err := client.Create(ctx, cfg); err != nil {
		t.Fatalf("initial Create: %v", err)
	}
	_, err := client.Create(ctx, cfg)
	if !errors.Is(err, ErrSandboxAlreadyExists) {
		t.Fatalf("duplicate sandbox error: got %v, want ErrSandboxAlreadyExists", err)
	}

	staleSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      TailscaleSecretName("ada-stale-sec"),
			Namespace: DefaultWorkloadsNamespace,
		},
	}
	if _, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Create(ctx, staleSecret, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create stale secret: %v", err)
	}
	rexCfg := Defaults()
	rexCfg.Repo = "leomcl/ada"
	rexCfg.Access = "rex"
	rexCfg.SandboxName = "ada-stale-sec"
	rexCfg.TailscaleAuthKey = "dummy-tailscale-key"

	_, err = client.Create(ctx, rexCfg)
	if err == nil || !apierrors.IsAlreadyExists(err) {
		t.Fatalf("expected AlreadyExists from stale tailscale secret, got %v", err)
	}
	if errors.Is(err, ErrSandboxAlreadyExists) {
		t.Fatalf("stale tailscale secret error must not match ErrSandboxAlreadyExists: %v", err)
	}
}
