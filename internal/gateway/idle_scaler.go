package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	autoscalingv1 "k8s.io/api/autoscaling/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/leomcl/ada/internal/sandbox"
)

const (
	defaultIdleCheckInterval = 30 * time.Second
	idleScaleRequestTimeout  = 15 * time.Second
)

type ActiveSandboxSource interface {
	HasSynced() bool
	ActiveCount() int
	LastActivity() time.Time
}

type IdleScalerConfig struct {
	Namespace      string
	DeploymentName string
	IdleTimeout    time.Duration
	WakeCooldown   time.Duration
	CheckInterval  time.Duration
	Kube           kubernetes.Interface
	Sandboxes      ActiveSandboxSource
	Now            func() time.Time
}

type IdleScaler struct {
	namespace      string
	deploymentName string
	idleTimeout    time.Duration
	wakeCooldown   time.Duration
	checkInterval  time.Duration
	kube           kubernetes.Interface
	sandboxes      ActiveSandboxSource
	now            func() time.Time

	idleSince time.Time
}

func NewIdleScaler(cfg IdleScalerConfig) (*IdleScaler, error) {
	if cfg.Kube == nil {
		return nil, errors.New("kubernetes client is required")
	}
	if cfg.Sandboxes == nil {
		return nil, errors.New("sandbox source is required")
	}
	if cfg.IdleTimeout <= 0 {
		return nil, fmt.Errorf("idle timeout must be positive, got %s", cfg.IdleTimeout)
	}
	if cfg.WakeCooldown < 0 {
		return nil, fmt.Errorf("wake cooldown must be non-negative, got %s", cfg.WakeCooldown)
	}

	wakeCooldown := cfg.WakeCooldown
	if wakeCooldown == 0 {
		wakeCooldown = cfg.IdleTimeout
	}
	checkInterval := cfg.CheckInterval
	if checkInterval <= 0 {
		checkInterval = defaultIdleCheckInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &IdleScaler{
		namespace:      stringOrDefault(cfg.Namespace, DefaultSystemNamespace),
		deploymentName: stringOrDefault(cfg.DeploymentName, DefaultGatewayDeployment),
		idleTimeout:    cfg.IdleTimeout,
		wakeCooldown:   wakeCooldown,
		checkInterval:  checkInterval,
		kube:           cfg.Kube,
		sandboxes:      cfg.Sandboxes,
		now:            nowFn,
	}, nil
}

func (s *IdleScaler) Run(ctx context.Context) {
	ticker := time.NewTicker(s.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.check(ctx); err != nil && ctx.Err() == nil {
				log.Printf("idle scaler: %v", err)
			}
		}
	}
}

func (s *IdleScaler) check(ctx context.Context) error {
	if !s.sandboxes.HasSynced() {
		return nil
	}

	now := s.now().UTC()
	if s.sandboxes.ActiveCount() > 0 {
		s.idleSince = time.Time{}
		return nil
	}
	if s.idleSince.IsZero() {
		s.idleSince = now
	}
	if lastActivity := s.sandboxes.LastActivity(); lastActivity.After(s.idleSince) {
		s.idleSince = lastActivity
	}
	if now.Sub(s.idleSince) < s.idleTimeout {
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, idleScaleRequestTimeout)
	defer cancel()

	deploy, err := s.kube.AppsV1().Deployments(s.namespace).Get(reqCtx, s.deploymentName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get deployment %s/%s: %w", s.namespace, s.deploymentName, err)
	}
	if deploy.Spec.Replicas != nil && *deploy.Spec.Replicas == 0 {
		return nil
	}

	if rawWake := strings.TrimSpace(deploy.Annotations[sandbox.GatewayLastWakeAnnotation]); rawWake != "" {
		lastWake, err := time.Parse(time.RFC3339Nano, rawWake)
		if err != nil {
			log.Printf("idle scaler: ignore invalid %s annotation %q: %v", sandbox.GatewayLastWakeAnnotation, rawWake, err)
		} else if now.Before(lastWake.Add(s.wakeCooldown)) {
			return nil
		}
	}

	if s.sandboxes.ActiveCount() > 0 {
		s.idleSince = time.Time{}
		return nil
	}

	scale := &autoscalingv1.Scale{
		ObjectMeta: metav1.ObjectMeta{
			Name:            s.deploymentName,
			Namespace:       s.namespace,
			ResourceVersion: deploy.ResourceVersion,
		},
		Spec: autoscalingv1.ScaleSpec{
			Replicas: 0,
		},
	}
	if _, err := s.kube.AppsV1().Deployments(s.namespace).UpdateScale(reqCtx, s.deploymentName, scale, metav1.UpdateOptions{}); err != nil {
		if apierrors.IsConflict(err) {
			log.Printf("idle scaler: abort scale-to-zero on %s/%s due to concurrent update", s.namespace, s.deploymentName)
			return nil
		}
		return fmt.Errorf("scale deployment %s/%s to 0: %w", s.namespace, s.deploymentName, err)
	}

	log.Printf("idle scaler: scaled %s/%s to 0 replicas after %s idle", s.namespace, s.deploymentName, now.Sub(s.idleSince).Truncate(time.Second))
	return nil
}
