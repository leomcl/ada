package gateway

import (
	"context"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/leomcl/ada/internal/sandbox"
)

type stubActiveSandboxes struct {
	mu           sync.Mutex
	synced       bool
	activeCount  int
	lastActivity time.Time
}

func (s *stubActiveSandboxes) HasSynced() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.synced
}

func (s *stubActiveSandboxes) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeCount
}

func (s *stubActiveSandboxes) LastActivity() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastActivity
}

type fakeGatewayDeployment struct {
	kube      *kubefake.Clientset
	mu        sync.Mutex
	scaleReqs []*autoscalingv1.Scale
	conflict  bool
}

func newFakeGatewayDeployment(t *testing.T, replicas int32, rv string, annotations map[string]string) *fakeGatewayDeployment {
	t.Helper()
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:            DefaultGatewayDeployment,
			Namespace:       DefaultSystemNamespace,
			ResourceVersion: rv,
			Annotations:     annotations,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
		},
	}
	kubeClient := kubefake.NewSimpleClientset(deploy)
	f := &fakeGatewayDeployment{kube: kubeClient}
	kubeClient.PrependReactor("update", "deployments", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "scale" {
			return false, nil, nil
		}
		updateAction, ok := action.(k8stesting.UpdateAction)
		if !ok {
			return false, nil, nil
		}
		scale, ok := updateAction.GetObject().(*autoscalingv1.Scale)
		if !ok {
			return false, nil, nil
		}

		f.mu.Lock()
		f.scaleReqs = append(f.scaleReqs, scale.DeepCopy())
		forceConflict := f.conflict
		f.mu.Unlock()

		if forceConflict {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "apps", Resource: "deployments"}, scale.Name, nil)
		}

		obj, err := kubeClient.Tracker().Get(appsv1.SchemeGroupVersion.WithResource("deployments"), scale.Namespace, scale.Name)
		if err != nil {
			return true, nil, err
		}
		current := obj.(*appsv1.Deployment).DeepCopy()
		if scale.ResourceVersion != "" && current.ResourceVersion != scale.ResourceVersion {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "apps", Resource: "deployments"}, scale.Name, nil)
		}
		current.Spec.Replicas = ptr.To(scale.Spec.Replicas)
		if err := kubeClient.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), current, current.Namespace); err != nil {
			return true, nil, err
		}
		return true, scale, nil
	})
	return f
}

func (f *fakeGatewayDeployment) requests() []*autoscalingv1.Scale {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*autoscalingv1.Scale, len(f.scaleReqs))
	copy(out, f.scaleReqs)
	return out
}

func TestIdleScalerValidation(t *testing.T) {
	kubeClient := kubefake.NewSimpleClientset()
	src := &stubActiveSandboxes{}

	if _, err := NewIdleScaler(IdleScalerConfig{Sandboxes: src, IdleTimeout: time.Minute}); err == nil {
		t.Fatal("expected error for nil kube client")
	}
	if _, err := NewIdleScaler(IdleScalerConfig{Kube: kubeClient, IdleTimeout: time.Minute}); err == nil {
		t.Fatal("expected error for nil sandbox source")
	}
	if _, err := NewIdleScaler(IdleScalerConfig{Kube: kubeClient, Sandboxes: src, IdleTimeout: 0}); err == nil {
		t.Fatal("expected error for zero idle timeout")
	}
	if _, err := NewIdleScaler(IdleScalerConfig{Kube: kubeClient, Sandboxes: src, IdleTimeout: time.Minute, WakeCooldown: -time.Second}); err == nil {
		t.Fatal("expected error for negative wake cooldown")
	}
}

func TestIdleScalerLifecycleAndActivityReset(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 23, 19, 0, 0, 0, time.UTC)
	fakeDeploy := newFakeGatewayDeployment(t, 1, "rv-10", nil)
	src := &stubActiveSandboxes{synced: false, activeCount: 0}

	scaler, err := NewIdleScaler(IdleScalerConfig{
		IdleTimeout: 10 * time.Minute,
		Kube:        fakeDeploy.kube,
		Sandboxes:   src,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewIdleScaler: %v", err)
	}

	// Unsynced informer must never start idle clock or scale down.
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(unsynced): %v", err)
	}
	now = now.Add(20 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(still unsynced): %v", err)
	}
	if len(fakeDeploy.requests()) != 0 {
		t.Fatalf("expected no scale requests before sync, got %d", len(fakeDeploy.requests()))
	}

	// Sync with an active sandbox: never scales down.
	src.synced = true
	src.activeCount = 1
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(active): %v", err)
	}
	now = now.Add(30 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(still active): %v", err)
	}
	if len(fakeDeploy.requests()) != 0 {
		t.Fatalf("expected no scale requests while active, got %d", len(fakeDeploy.requests()))
	}

	// Drop to 0 active sandboxes at T=0.
	src.activeCount = 0
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(idle start): %v", err)
	}

	// Short-lived sandbox appeared and disappeared at T+8m between ticks.
	src.lastActivity = now.Add(8 * time.Minute)
	now = now.Add(11 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(after brief activity): %v", err)
	}
	if len(fakeDeploy.requests()) != 0 {
		t.Fatalf("expected brief sandbox activity to reset idle timer, got %d scale requests", len(fakeDeploy.requests()))
	}

	// Advance to 9m59s after lastActivity: still should not scale down.
	now = src.lastActivity.Add(10*time.Minute - time.Second)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(before timeout): %v", err)
	}
	if len(fakeDeploy.requests()) != 0 {
		t.Fatalf("expected no scale request before idle timeout, got %d", len(fakeDeploy.requests()))
	}

	// Reach full 10m idle: scales to 0 with matching resourceVersion.
	now = src.lastActivity.Add(10 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(scale to zero): %v", err)
	}
	reqs := fakeDeploy.requests()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 scale request, got %d", len(reqs))
	}
	if reqs[0].Spec.Replicas != 0 || reqs[0].ResourceVersion != "rv-10" {
		t.Fatalf("unexpected scale request: %+v", reqs[0])
	}

	// Once replicas == 0, subsequent checks are no-ops.
	now = now.Add(time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(already zero): %v", err)
	}
	if len(fakeDeploy.requests()) != 1 {
		t.Fatalf("expected no extra scale requests once at 0 replicas, got %d", len(fakeDeploy.requests()))
	}
}

func TestIdleScalerRespectsLastWakeCooldown(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 23, 19, 0, 0, 0, time.UTC)
	wakeTime := now.Add(9 * time.Minute)
	fakeDeploy := newFakeGatewayDeployment(t, 1, "rv-wake", map[string]string{
		sandbox.GatewayLastWakeAnnotation: wakeTime.Format(time.RFC3339Nano),
	})
	src := &stubActiveSandboxes{synced: true, activeCount: 0}

	scaler, err := NewIdleScaler(IdleScalerConfig{
		IdleTimeout:  10 * time.Minute,
		WakeCooldown: 5 * time.Minute,
		Kube:         fakeDeploy.kube,
		Sandboxes:    src,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewIdleScaler: %v", err)
	}

	// Start idle clock at T=0, then advance to T+10m (only 1m after last-wake).
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(start): %v", err)
	}
	now = now.Add(10 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(within cooldown): %v", err)
	}
	if len(fakeDeploy.requests()) != 0 {
		t.Fatalf("expected last-wake cooldown to block scale-down, got %d requests", len(fakeDeploy.requests()))
	}

	// Still inside 5m wakeCooldown at T+13m59s.
	now = wakeTime.Add(5*time.Minute - time.Second)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(just before cooldown end): %v", err)
	}
	if len(fakeDeploy.requests()) != 0 {
		t.Fatalf("expected no scale request before cooldown end, got %d", len(fakeDeploy.requests()))
	}

	// Once wakeCooldown elapses, scales down to 0.
	now = wakeTime.Add(5 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(after cooldown): %v", err)
	}
	if len(fakeDeploy.requests()) != 1 || fakeDeploy.requests()[0].Spec.Replicas != 0 {
		t.Fatalf("expected scale to 0 after cooldown, got %+v", fakeDeploy.requests())
	}
}

func TestIdleScalerAbortsOnConflict(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 23, 19, 0, 0, 0, time.UTC)
	fakeDeploy := newFakeGatewayDeployment(t, 1, "rv-old", nil)
	fakeDeploy.conflict = true
	src := &stubActiveSandboxes{synced: true, activeCount: 0}

	scaler, err := NewIdleScaler(IdleScalerConfig{
		IdleTimeout: 10 * time.Minute,
		Kube:        fakeDeploy.kube,
		Sandboxes:   src,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewIdleScaler: %v", err)
	}

	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(start): %v", err)
	}
	now = now.Add(10 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("expected 409 Conflict to be handled cleanly, got err=%v", err)
	}

	deploy, err := fakeDeploy.kube.AppsV1().Deployments(DefaultSystemNamespace).Get(ctx, DefaultGatewayDeployment, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get deployment: %v", err)
	}
	if deploy.Spec.Replicas == nil || *deploy.Spec.Replicas != 1 {
		t.Fatalf("expected deployment to stay at 1 replica after conflict, got %v", deploy.Spec.Replicas)
	}
}

func TestIdleScalerIgnoresMalformedLastWakeAnnotation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 23, 19, 0, 0, 0, time.UTC)
	fakeDeploy := newFakeGatewayDeployment(t, 1, "rv-bad-wake", map[string]string{
		sandbox.GatewayLastWakeAnnotation: "not-a-timestamp",
	})
	src := &stubActiveSandboxes{synced: true, activeCount: 0}

	scaler, err := NewIdleScaler(IdleScalerConfig{
		IdleTimeout: 10 * time.Minute,
		Kube:        fakeDeploy.kube,
		Sandboxes:   src,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewIdleScaler: %v", err)
	}

	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(start): %v", err)
	}
	now = now.Add(10 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(malformed annotation): %v", err)
	}
	if len(fakeDeploy.requests()) != 1 || fakeDeploy.requests()[0].Spec.Replicas != 0 {
		t.Fatalf("expected scale to 0 when last-wake annotation is malformed, got %+v", fakeDeploy.requests())
	}
}

func TestIdleScalerWithSandboxControllerTracksActivity(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Date(2026, 11, 23, 19, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	shutdown := now.Add(time.Hour)
	sb := newTestSandboxUnstructured(t, "sb-active", "leomcl/ada", true, &shutdown)

	fakeDeploy := newFakeGatewayDeployment(t, 1, "rv-ctrl", nil)
	dynamicClient := newFakeDynamicClient(t, sb)

	ctrl := startTestController(t, SandboxControllerConfig{
		Namespace:  DefaultWorkloadsNamespace,
		SigningKey: []byte("scaler-ctrl-key"),
		Kube:       fakeDeploy.kube,
		Dynamic:    dynamicClient,
		Now:        getNow,
	})
	waitFor(t, 3*time.Second, "active count == 1", func() bool { return ctrl.ActiveCount() == 1 })

	scaler, err := NewIdleScaler(IdleScalerConfig{
		IdleTimeout: 10 * time.Minute,
		Kube:        fakeDeploy.kube,
		Sandboxes:   ctrl,
		Now:         getNow,
	})
	if err != nil {
		t.Fatalf("NewIdleScaler: %v", err)
	}

	ctx := context.Background()
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(with running sandbox): %v", err)
	}
	if len(fakeDeploy.requests()) != 0 {
		t.Fatal("must not scale down while sandbox is running")
	}

	advance(2 * time.Minute)
	if err := dynamicClient.Resource(sandbox.SandboxGVR).Namespace(DefaultWorkloadsNamespace).Delete(ctx, "sb-active", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete sb-active: %v", err)
	}
	waitFor(t, 3*time.Second, "active count == 0", func() bool { return ctrl.ActiveCount() == 0 })

	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(just deleted): %v", err)
	}
	advance(10 * time.Minute)
	if err := scaler.check(ctx); err != nil {
		t.Fatalf("check(after idle timeout): %v", err)
	}
	if len(fakeDeploy.requests()) != 1 || fakeDeploy.requests()[0].Spec.Replicas != 0 {
		t.Fatalf("expected controller-backed scaler to scale to 0, got %+v", fakeDeploy.requests())
	}
}
