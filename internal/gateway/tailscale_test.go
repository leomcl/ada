package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/leomcl/ada/internal/sandbox"
)

func TestTailscaleOAuthMinterValidation(t *testing.T) {
	for _, badURL := range []string{"/relative", "ftp://api.tailscale.com", "https://"} {
		if _, err := NewTailscaleOAuthMinter(TailscaleOAuthConfig{
			APIBaseURL:   badURL,
			ClientID:     "cid",
			ClientSecret: "csec",
		}); err == nil {
			t.Fatalf("expected error for invalid APIBaseURL %q", badURL)
		}
	}

	for _, badTag := range []string{"ada", "tag:"} {
		if _, err := NewTailscaleOAuthMinter(TailscaleOAuthConfig{
			ClientID:     "cid",
			ClientSecret: "csec",
			Tags:         []string{badTag},
		}); err == nil {
			t.Fatalf("expected error for invalid tag %q", badTag)
		}
	}
}

func TestTailscaleOAuthMinterCachesTokenAndRetries401(t *testing.T) {
	var oauthCalls atomic.Int32
	var keyCalls atomic.Int32
	var forceUnauthorized atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			n := oauthCalls.Add(1)
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.FormValue("grant_type") != "client_credentials" ||
				r.FormValue("client_id") != "cid-1" ||
				r.FormValue("client_secret") != "csec-1" {
				http.Error(w, "invalid client credentials", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "oauth-tok-" + string(rune('0'+n)),
				"expires_in":   3600,
			})
		case "/api/v2/tailnet/-/keys":
			callNum := keyCalls.Add(1)
			if forceUnauthorized.Swap(false) {
				http.Error(w, "token expired", http.StatusUnauthorized)
				return
			}
			if gotAuth := r.Header.Get("Authorization"); gotAuth == "" {
				http.Error(w, "missing auth", http.StatusUnauthorized)
				return
			}
			var body tailscaleCreateKeyRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			create := body.Capabilities.Devices.Create
			if create.Reusable || !create.Ephemeral || !create.Preauthorized {
				http.Error(w, "unexpected capabilities", http.StatusBadRequest)
				return
			}
			if len(create.Tags) != 1 || create.Tags[0] != "tag:ada" {
				http.Error(w, "unexpected tags", http.StatusBadRequest)
				return
			}
			if body.ExpirySeconds != tailscaleAuthKeyExpirySeconds {
				http.Error(w, "unexpected expirySeconds", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key": "dummy-tailscale-minted-" + string(rune('0'+callNum)),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Unix(1700000000, 0).UTC()
	minter, err := NewTailscaleOAuthMinter(TailscaleOAuthConfig{
		APIBaseURL:   srv.URL,
		ClientID:     "cid-1",
		ClientSecret: "csec-1",
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTailscaleOAuthMinter: %v", err)
	}

	key1, err := minter.MintAuthKey(context.Background(), "ada-1")
	if err != nil {
		t.Fatalf("MintAuthKey #1: %v", err)
	}
	if key1 != "dummy-tailscale-minted-1" {
		t.Fatalf("key1: got %q", key1)
	}

	key2, err := minter.MintAuthKey(context.Background(), "ada-2")
	if err != nil {
		t.Fatalf("MintAuthKey #2: %v", err)
	}
	if key2 != "dummy-tailscale-minted-2" {
		t.Fatalf("key2: got %q", key2)
	}
	if got := oauthCalls.Load(); got != 1 {
		t.Fatalf("expected cached OAuth token across calls (1 oauth request), got %d", got)
	}

	forceUnauthorized.Store(true)
	key3, err := minter.MintAuthKey(context.Background(), "ada-3")
	if err != nil {
		t.Fatalf("MintAuthKey #3 after 401: %v", err)
	}
	if key3 != "dummy-tailscale-minted-4" {
		t.Fatalf("key3: got %q", key3)
	}
	if got := oauthCalls.Load(); got != 2 {
		t.Fatalf("expected OAuth token refresh after 401 (2 oauth requests), got %d", got)
	}
}

type stubTailscaleMinter struct {
	calls atomic.Int32
	key   string
	err   error
}

func (s *stubTailscaleMinter) MintAuthKey(_ context.Context, _ string) (string, error) {
	s.calls.Add(1)
	if s.err != nil {
		return "", s.err
	}
	return s.key, nil
}

func TestSandboxControllerMintsTailscaleSecretAndSkipsExpiredInvalidOrReady(t *testing.T) {
	signingKey := []byte("ts-controller-signing-key")
	fixedNow := time.Now().UTC().Truncate(time.Second)
	futureShutdown := fixedNow.Add(time.Hour)
	pastShutdown := fixedNow.Add(-time.Minute)

	setAnnotation := func(obj interface {
		GetAnnotations() map[string]string
		SetAnnotations(map[string]string)
	}, k, v string) {
		anns := obj.GetAnnotations()
		if anns == nil {
			anns = map[string]string{}
		}
		anns[k] = v
		obj.SetAnnotations(anns)
	}

	rexObj := newTestSandboxUnstructured(t, "sb-rex", "leomcl/ada", true, &futureShutdown)
	setAnnotation(rexObj, sandbox.TailscaleMintAnnotation, "true")

	expiredObj := newTestSandboxUnstructured(t, "sb-expired", "leomcl/ada", true, &pastShutdown)
	setAnnotation(expiredObj, sandbox.TailscaleMintAnnotation, "true")

	invalidRepoObj := newTestSandboxUnstructured(t, "sb-invalid", "not-a-repo", true, &futureShutdown)
	setAnnotation(invalidRepoObj, sandbox.TailscaleMintAnnotation, "true")

	readyObj := newTestSandboxUnstructured(t, "sb-ready", "leomcl/ada", true, &futureShutdown)
	setAnnotation(readyObj, sandbox.TailscaleMintAnnotation, "true")
	readySB, err := sandbox.FromUnstructured(readyObj)
	if err != nil {
		t.Fatalf("FromUnstructured(sb-ready): %v", err)
	}
	readySB.Status.Conditions = []metav1.Condition{
		{
			Type:   string(sandbox.SandboxConditionReady),
			Status: metav1.ConditionTrue,
		},
	}
	readyObj, err = sandbox.ToUnstructured(readySB)
	if err != nil {
		t.Fatalf("ToUnstructured(sb-ready): %v", err)
	}

	ttyObj := newTestSandboxUnstructured(t, "sb-tty", "leomcl/ada", true, &futureShutdown)

	kubeClient := kubefake.NewSimpleClientset()
	dynamicClient := newFakeDynamicClient(t, rexObj, expiredObj, invalidRepoObj, readyObj, ttyObj)
	minter := &stubTailscaleMinter{key: "dummy-tailscale-ephemeral-abc"}

	startTestController(t, SandboxControllerConfig{
		Namespace:       DefaultWorkloadsNamespace,
		SigningKey:      signingKey,
		Kube:            kubeClient,
		Dynamic:         dynamicClient,
		TailscaleMinter: minter,
		Now:             func() time.Time { return fixedNow },
	})

	waitFor(t, 3*time.Second, "sb-rex tailscale secret", func() bool {
		_, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TailscaleSecretName("sb-rex"), metav1.GetOptions{})
		return err == nil
	})
	waitFor(t, 3*time.Second, "sb-tty token secret", func() bool {
		_, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TokenSecretName("sb-tty"), metav1.GetOptions{})
		return err == nil
	})
	waitFor(t, 3*time.Second, "sb-ready token secret", func() bool {
		_, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TokenSecretName("sb-ready"), metav1.GetOptions{})
		return err == nil
	})

	tsSecret, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TailscaleSecretName("sb-rex"), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get sb-rex tailscale secret: %v", err)
	}
	if got := string(tsSecret.Data[sandbox.TailscaleSecretKey]); got != "dummy-tailscale-ephemeral-abc" {
		t.Fatalf("tailscale secret key: got %q, want dummy-tailscale-ephemeral-abc", got)
	}
	if len(tsSecret.OwnerReferences) != 1 || tsSecret.OwnerReferences[0].Name != "sb-rex" {
		t.Fatalf("unexpected ownerReferences on tailscale secret: %+v", tsSecret.OwnerReferences)
	}

	for _, skippedName := range []string{"sb-tty", "sb-expired", "sb-invalid", "sb-ready"} {
		if _, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TailscaleSecretName(skippedName), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected no tailscale secret for %s, got err=%v", skippedName, err)
		}
	}
	if got := minter.calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 tailscale key mint call, got %d", got)
	}
}
