package clientcredentials

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

const (
	testClientID     = "billing-batch"
	testClientSecret = "s3cr:et/+" // ':' や '/' を含めて Basic 認証のエンコードを確かめる // en: include ':' and '/' to check the Basic authentication encoding
	testResource     = "https://api.example.com/"
)

// fakeAS は client credentials grant に応答する偽の認可サーバー。
// en: fakeAS is a fake authorization server that responds to the client credentials grant.
type fakeAS struct {
	t         *testing.T
	expiresIn int    // 0 なら expires_in を返さない // en: if 0, expires_in is not returned
	failWith  string // 空でなければこのエラーコードを返す // en: if not empty, return this error code
	status    int    // failWith のときのステータス // en: the status used with failWith

	issued   atomic.Int32
	mu       sync.Mutex
	lastForm url.Values
}

func (as *fakeAS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		as.t.Errorf("parse form: %v", err)
	}
	as.mu.Lock()
	as.lastForm = r.PostForm
	as.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	// client_secret_basic: ID とシークレットは form-urlencode されている（RFC 6749 §2.3.1）
	// en: client_secret_basic: the ID and secret are form-urlencoded (RFC 6749 §2.3.1)
	user, pass, ok := r.BasicAuth()
	id, _ := url.QueryUnescape(user)
	secret, _ := url.QueryUnescape(pass)
	if !ok || id != testClientID || secret != testClientSecret {
		w.Header().Set("WWW-Authenticate", `Basic realm="as"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	if as.failWith != "" {
		w.WriteHeader(as.status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": as.failWith})
		return
	}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))
		return
	}
	n := as.issued.Add(1)
	resp := map[string]any{"access_token": fmt.Sprintf("at-%d", n), "token_type": "Bearer"}
	if as.expiresIn > 0 {
		resp["expires_in"] = as.expiresIn
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// fakeAPI はアクセストークンを検証する偽のリソースサーバー。
// revoked に入っているトークンは invalid_token として拒否する。
// en: fakeAPI is a fake resource server that validates access tokens.
// en: Tokens in revoked are rejected as invalid_token.
type fakeAPI struct {
	mu      sync.Mutex
	revoked map[string]bool
	seen    []string
	bodies  []string
}

func (api *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	body, _ := io.ReadAll(r.Body)
	api.mu.Lock()
	api.seen = append(api.seen, tok)
	api.bodies = append(api.bodies, string(body))
	revoked := api.revoked[tok] || tok == ""
	api.mu.Unlock()
	if revoked {
		w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func setup(t *testing.T, as *fakeAS) (*Client, *fakeAPI, string) {
	t.Helper()
	as.t = t
	asSrv := httptest.NewServer(as)
	t.Cleanup(asSrv.Close)
	api := &fakeAPI{revoked: map[string]bool{}}
	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)

	cfg := NewConfig(Settings{
		TokenURL:     asSrv.URL + "/token",
		ClientID:     testClientID,
		ClientSecret: testClientSecret,
		Scopes:       []string{"invoices.read", "invoices.write"},
		Resource:     testResource,
	})
	return New(cfg, &http.Client{Timeout: 5 * time.Second}), api, apiSrv.URL
}

func get(t *testing.T, c *Client, u string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// #region cache-test
// 同じ Client を使い回せば、トークンは期限まで再利用される。
// en: If the same Client is reused, the token is reused until it expires.
func TestTokenIsCachedAndReused(t *testing.T) {
	as := &fakeAS{expiresIn: 3600}
	c, _, apiURL := setup(t, as)
	for i := 0; i < 5; i++ {
		if resp := get(t, c, apiURL+"/invoices"); resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", resp.StatusCode)
		}
	}
	if n := as.issued.Load(); n != 1 {
		t.Fatalf("token requests = %d, want 1", n)
	}
}

// アンチパターン: cfg.Token(ctx) を呼ぶたびに TokenSource が新しく作られるので、
// キャッシュが効かず毎回トークンエンドポイントを叩く。
// en: Anti-pattern: every call to cfg.Token(ctx) creates a new TokenSource,
// en: so the cache has no effect and the token endpoint is hit every time.
func TestCallingConfigTokenEveryTimeDefeatsCaching(t *testing.T) {
	as := &fakeAS{expiresIn: 3600}
	c, _, _ := setup(t, as)
	for i := 0; i < 3; i++ {
		if _, err := c.cfg.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := as.issued.Load(); n != 3 {
		t.Fatalf("token requests = %d, want 3", n)
	}
}

// #endregion cache-test

func TestTokenRequestParameters(t *testing.T) {
	as := &fakeAS{expiresIn: 3600}
	c, _, apiURL := setup(t, as)
	get(t, c, apiURL)

	as.mu.Lock()
	f := as.lastForm
	as.mu.Unlock()
	if f.Get("grant_type") != "client_credentials" {
		t.Errorf("grant_type = %q", f.Get("grant_type"))
	}
	if f.Get("scope") != "invoices.read invoices.write" { // スペース区切り（RFC 6749 §3.3） // en: space-separated (RFC 6749 §3.3)
		t.Errorf("scope = %q", f.Get("scope"))
	}
	if f.Get("resource") != testResource { // RFC 8707 §2
		t.Errorf("resource = %q", f.Get("resource"))
	}
	if f.Has("client_secret") {
		t.Error("client_secret must not be sent in the body when using client_secret_basic")
	}
}

func TestConcurrentRequestsShareOneToken(t *testing.T) {
	as := &fakeAS{expiresIn: 3600}
	c, _, apiURL := setup(t, as)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, apiURL, nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()
	if n := as.issued.Load(); n != 1 {
		t.Fatalf("token requests = %d, want 1", n)
	}
}

func TestTokenIsRefetchedWhenExpiring(t *testing.T) {
	// expires_in=20 秒は、30 秒前倒しの判定では最初から「期限切れ間近」になる
	// en: expires_in=20 seconds is "about to expire" from the start under the 30-second early-expiry rule
	as := &fakeAS{expiresIn: 20}
	c, _, apiURL := setup(t, as)
	get(t, c, apiURL)
	get(t, c, apiURL)
	if n := as.issued.Load(); n != 2 {
		t.Fatalf("token requests = %d, want 2", n)
	}
}

// #region invalid-token-test
// 認可サーバーが expires_in を返さないと、x/oauth2 はトークンを「期限なし」とみなして
// 使い続ける。API 側で無効になったトークンは 401 invalid_token を受けて取り直す。
// en: If the authorization server does not return expires_in, x/oauth2 treats the token as "never expiring"
// en: and keeps using it. A token that became invalid on the API side is re-obtained after receiving 401 invalid_token.
func TestInvalidTokenTriggersOneRefetchAndRetry(t *testing.T) {
	as := &fakeAS{} // expires_in なし // en: no expires_in
	c, api, apiURL := setup(t, as)
	get(t, c, apiURL)

	api.mu.Lock()
	api.revoked["at-1"] = true // 期限前に取り消された // en: revoked before it expired
	api.mu.Unlock()

	req, _ := http.NewRequest(http.MethodPost, apiURL+"/invoices", strings.NewReader(`{"amount":100}`))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 after refetch", resp.StatusCode)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if got := api.seen[len(api.seen)-1]; got != "at-2" {
		t.Fatalf("retried with %q, want at-2", got)
	}
	if got := api.bodies[len(api.bodies)-1]; got != `{"amount":100}` {
		t.Fatalf("retried body = %q", got)
	}
}

// #endregion invalid-token-test

func TestPersistentInvalidTokenIsNotRetriedForever(t *testing.T) {
	as := &fakeAS{expiresIn: 3600}
	c, api, apiURL := setup(t, as)
	api.mu.Lock()
	api.revoked["at-1"], api.revoked["at-2"], api.revoked["at-3"] = true, true, true
	api.mu.Unlock()

	if resp := get(t, c, apiURL); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if n := as.issued.Load(); n != 2 {
		t.Fatalf("token requests = %d, want exactly 2 (one retry)", n)
	}
}

func TestTokenErrors(t *testing.T) {
	tests := []struct {
		name      string
		handler   http.Handler
		secret    string
		code      string
		retryable bool
	}{
		{name: "wrong secret", handler: &fakeAS{t: t}, secret: "wrong", code: "invalid_client"},
		{name: "scope not allowed", handler: &fakeAS{t: t, failWith: "invalid_scope", status: 400}, code: "invalid_scope"},
		{name: "unknown resource", handler: &fakeAS{t: t, failWith: "invalid_target", status: 400}, code: "invalid_target"},
		{name: "server unavailable", retryable: true,
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			secret := testClientSecret
			if tt.secret != "" {
				secret = tt.secret
			}
			c := New(NewConfig(Settings{TokenURL: srv.URL, ClientID: testClientID, ClientSecret: secret}), nil)
			// トークン取得に失敗するので、API へのリクエストは送られない
			// en: Token acquisition fails, so no request is sent to the API
			req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/unused", nil)
			_, err := c.Do(req)
			if err == nil {
				t.Fatal("expected an error")
			}
			var re *oauth2.RetrieveError
			if tt.code != "" && (!errors.As(err, &re) || re.ErrorCode != tt.code) {
				t.Errorf("err = %v, want error code %q", err, tt.code)
			}
			if got := IsRetryable(err); got != tt.retryable {
				t.Errorf("IsRetryable = %v, want %v (err = %v)", got, tt.retryable, err)
			}
		})
	}
}

func TestIsRetryable_NetworkError(t *testing.T) {
	c := New(NewConfig(Settings{TokenURL: "http://127.0.0.1:1/token", ClientID: "c", ClientSecret: "s"}),
		&http.Client{Timeout: time.Second})
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/unused", nil)
	_, err := c.Do(req)
	if err == nil || !IsRetryable(err) {
		t.Fatalf("err = %v, want a retryable network error", err)
	}
}

func TestSettingsFromEnv(t *testing.T) {
	t.Setenv("OAUTH_TOKEN_URL", "https://as.example/token")
	t.Setenv("OAUTH_CLIENT_ID", "id")
	t.Setenv("OAUTH_CLIENT_SECRET", "secret")
	t.Setenv("OAUTH_SCOPES", "a b")
	t.Setenv("API_RESOURCE", testResource)
	s, err := SettingsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Scopes) != 2 || s.Resource != testResource {
		t.Fatalf("settings = %+v", s)
	}

	t.Setenv("OAUTH_TOKEN_URL", "http://as.example/token")
	if _, err := SettingsFromEnv(); err == nil {
		t.Fatal("non-https token URL must be rejected")
	}
	t.Setenv("OAUTH_TOKEN_URL", "https://as.example/token")
	t.Setenv("OAUTH_CLIENT_SECRET", "")
	if _, err := SettingsFromEnv(); err == nil {
		t.Fatal("missing secret must be rejected")
	}
}
