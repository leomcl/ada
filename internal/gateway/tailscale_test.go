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
			var body struct {
				Capabilities struct {
					Devices struct {
						Create struct {
							Reusable      bool     `json:"reusable"`
							Ephemeral     bool     `json:"ephemeral"`
							Preauthorized bool     `json:"preauthorized"`
							Tags          []string `json:"tags"`
						} `json:"create"`
					} `json:"devices"`
				} `json:"capabilities"`
				ExpirySeconds int    `json:"expirySeconds"`
				Description   string `json:"description"`
			}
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
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key": "tskey-auth-minted-" + string(rune('0'+callNum)),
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
	if key1 != "tskey-auth-minted-1" {
		t.Fatalf("key1: got %q", key1)
	}

	key2, err := minter.MintAuthKey(context.Background(), "ada-2")
	if err != nil {
		t.Fatalf("MintAuthKey #2: %v", err)
	}
	if key2 != "tskey-auth-minted-2" {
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
	if key3 != "tskey-auth-minted-4" {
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

func TestSandboxControllerMintsTailscaleSecretWhenAnnotated(t *testing.T) {
	signingKey := []byte("ts-controller-signing-key")
	shutdown := time.Now().UTC().Add(time.Hour)

	rexObj := newTestSandboxUnstructured(t, "sb-rex", "leomcl/ada", true, &shutdown)
	anns := rexObj.GetAnnotations()
	anns[sandbox.TailscaleMintAnnotation] = "true"
	rexObj.SetAnnotations(anns)

	ttyObj := newTestSandboxUnstructured(t, "sb-tty", "leomcl/ada", true, &shutdown)

	kubeClient := kubefake.NewSimpleClientset()
	dynamicClient := newFakeDynamicClient(t, rexObj, ttyObj)
	minter := &stubTailscaleMinter{key: "tskey-auth-ephemeral-abc"}

	startTestController(t, SandboxControllerConfig{
		Namespace:       DefaultWorkloadsNamespace,
		SigningKey:      signingKey,
		Kube:            kubeClient,
		Dynamic:         dynamicClient,
		TailscaleMinter: minter,
	})

	waitFor(t, 3*time.Second, "sb-rex tailscale secret", func() bool {
		_, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TailscaleSecretName("sb-rex"), metav1.GetOptions{})
		return err == nil
	})
	waitFor(t, 3*time.Second, "sb-tty token secret", func() bool {
		_, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TokenSecretName("sb-tty"), metav1.GetOptions{})
		return err == nil
	})

	tsSecret, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TailscaleSecretName("sb-rex"), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get sb-rex tailscale secret: %v", err)
	}
	if got := string(tsSecret.Data[sandbox.TailscaleSecretKey]); got != "tskey-auth-ephemeral-abc" {
		t.Fatalf("tailscale secret key: got %q, want tskey-auth-ephemeral-abc", got)
	}
	if len(tsSecret.OwnerReferences) != 1 || tsSecret.OwnerReferences[0].Name != "sb-rex" {
		t.Fatalf("unexpected ownerReferences on tailscale secret: %+v", tsSecret.OwnerReferences)
	}

	if _, err := kubeClient.CoreV1().Secrets(DefaultWorkloadsNamespace).Get(context.Background(), sandbox.TailscaleSecretName("sb-tty"), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no tailscale secret for tty sandbox, got err=%v", err)
	}
	if got := minter.calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 tailscale key mint call, got %d", got)
	}
}
