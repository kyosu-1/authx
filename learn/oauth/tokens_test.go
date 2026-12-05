package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// rotatingAS はリフレッシュトークンのローテーションと RFC 7009 の取り消しを行う偽の認可サーバー。
// en: rotatingAS is a fake authorization server that performs refresh token rotation and RFC 7009 revocation.
type rotatingAS struct {
	store *RefreshTokenStore
	mu    sync.Mutex
	seq   int
}

func (as *rotatingAS) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (as *rotatingAS) authClient(w http.ResponseWriter, r *http.Request) (string, bool) {
	user, pass, ok := r.BasicAuth()
	id, _ := url.QueryUnescape(user)
	secret, _ := url.QueryUnescape(pass)
	if !ok || id != testClientID || secret != testClientSecret {
		w.Header().Set("WWW-Authenticate", `Basic realm="as"`)
		as.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return "", false
	}
	return id, true
}

func (as *rotatingAS) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	clientID, ok := as.authClient(w, r)
	if !ok {
		return
	}
	if r.PostForm.Get("grant_type") != "refresh_token" {
		as.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	next, scope, err := as.store.Rotate(clientID, r.PostForm.Get("refresh_token"), r.PostForm.Get("scope"))
	switch {
	case errors.Is(err, ErrInvalidScope):
		as.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_scope"})
		return
	case err != nil:
		as.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	as.mu.Lock()
	as.seq++
	at := fmt.Sprintf("at-%d", as.seq)
	as.mu.Unlock()
	as.writeJSON(w, http.StatusOK, map[string]any{
		"access_token": at, "token_type": "Bearer", "expires_in": 600, "refresh_token": next, "scope": scope,
	})
}

func (as *rotatingAS) revoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	clientID, ok := as.authClient(w, r)
	if !ok {
		return
	}
	if err := as.store.Revoke(clientID, r.PostForm.Get("token")); err != nil {
		// RFC 7009 はこの場合のエラーコードを定めていない。ここでは invalid_request を返す
		// en: RFC 7009 does not define an error code for this case. Here we return invalid_request
		as.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func setupRotatingAS(t *testing.T) (*rotatingAS, *Config, string) {
	t.Helper()
	as := &rotatingAS{store: &RefreshTokenStore{Lifetime: 8 * time.Hour}}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", as.token)
	mux.HandleFunc("/revoke", as.revoke)
	srv := httptest.NewTLSServer(mux) // RFC 7009 の取り消しエンドポイントは HTTPS 必須 // en: The RFC 7009 revocation endpoint requires HTTPS
	t.Cleanup(srv.Close)
	cfg := &Config{
		TokenEndpoint: srv.URL + "/token",
		ClientID:      testClientID,
		ClientSecret:  testClientSecret,
		HTTPClient:    srv.Client(),
	}
	return as, cfg, srv.URL + "/revoke"
}

func TestRefresh_RotatesAndClientKeepsLatest(t *testing.T) {
	as, cfg, _ := setupRotatingAS(t)
	rt, _ := as.store.Issue(testClientID, "photos.read photos.write")
	ctx := context.Background()

	tok, err := cfg.Refresh(ctx, rt)
	if err != nil {
		t.Fatal(err)
	}
	if tok.RefreshToken == "" || tok.RefreshToken == rt {
		t.Fatalf("expected a rotated refresh token, got %q", tok.RefreshToken)
	}
	rt = NextRefreshToken(rt, tok)

	// 新しいリフレッシュトークンで続けて更新できる。スコープを狭めることもできる
	// en: You can keep refreshing with the new refresh token. You can also narrow the scope
	tok, err = cfg.Refresh(ctx, rt, "photos.read")
	if err != nil {
		t.Fatal(err)
	}
	rt = NextRefreshToken(rt, tok)

	if tok.Scope != "photos.read" {
		t.Fatalf("scope = %q", tok.Scope)
	}

	// 元の認可にないスコープは拒否される（RFC 6749 §6）。拒否されてもトークンは消費されない
	// en: A scope not in the original authorization is rejected (RFC 6749 §6). The token is not consumed even when rejected
	var te *TokenError
	if _, err := cfg.Refresh(ctx, rt, "admin"); !errors.As(err, &te) || te.Code != "invalid_scope" {
		t.Fatalf("err = %v, want invalid_scope", err)
	}
	if _, err := cfg.Refresh(ctx, rt); err != nil {
		t.Fatalf("refresh token must still be usable: %v", err)
	}
}

func TestNextRefreshToken_KeepsCurrentWhenNotRotated(t *testing.T) {
	if got := NextRefreshToken("rt-1", &Token{AccessToken: "a", TokenType: "Bearer"}); got != "rt-1" {
		t.Fatalf("got %q", got)
	}
	if got := NextRefreshToken("rt-1", &Token{RefreshToken: "rt-2"}); got != "rt-2" {
		t.Fatalf("got %q", got)
	}
}

// #region reuse-test
// 攻撃者が盗んだリフレッシュトークンを使うと、正規クライアントが次に古いトークンを
// 使った時点で再利用が検知され、認可ごと取り消される（RFC 9700 §4.14.2）。
// en: If an attacker uses a stolen refresh token, reuse is detected the next time the legitimate client
// en: uses the old token, and the whole authorization is revoked (RFC 9700 §4.14.2).
func TestRefresh_ReuseDetectionRevokesTheWholeGrant(t *testing.T) {
	as, cfg, _ := setupRotatingAS(t)
	stolen, _ := as.store.Issue(testClientID, "photos.read")
	ctx := context.Background()

	// 1. 攻撃者が先に盗んだトークンで更新する（攻撃者は新しいトークンを手に入れる）
	// en: 1. The attacker refreshes first with the stolen token (the attacker obtains a new token)
	attackerTok, err := cfg.Refresh(ctx, stolen)
	if err != nil {
		t.Fatal(err)
	}

	// 2. 正規クライアントが手元の（すでにローテーション済みの）トークンで更新しようとする
	// en: 2. The legitimate client tries to refresh with the (already rotated) token it holds
	_, err = cfg.Refresh(ctx, stolen)
	if !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatalf("err = %v, want ErrReauthorizationRequired", err)
	}

	// 3. 認可ごと取り消されたので、攻撃者が得た新しいトークンも使えない
	// en: 3. The whole authorization was revoked, so the new token the attacker obtained cannot be used either
	if _, err := cfg.Refresh(ctx, attackerTok.RefreshToken); !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatalf("attacker's rotated token must be revoked too: err = %v", err)
	}
}

// #endregion reuse-test

func TestRefreshTokenStore_LifetimeIsNotExtendedByRotation(t *testing.T) {
	now := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	s := &RefreshTokenStore{Lifetime: 8 * time.Hour, now: func() time.Time { return now }}
	rt, _ := s.Issue("c", "read")

	// 7 時間 50 分の間、10 分ごとにローテーションする
	// en: Rotate every 10 minutes for 7 hours 50 minutes
	for i := 0; i < 47; i++ {
		now = now.Add(10 * time.Minute)
		next, _, err := s.Rotate("c", rt, "")
		if err != nil {
			t.Fatalf("rotation %d: %v", i, err)
		}
		rt = next
	}
	// 最初の発行から 8 時間が過ぎたら、ローテーションしてきたトークンでも使えない（RFC 10017 §6.3.2.3）
	// en: Once 8 hours have passed since the first issuance, even a rotated token cannot be used (RFC 10017 §6.3.2.3)
	now = now.Add(10 * time.Minute)
	if _, _, err := s.Rotate("c", rt, ""); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("err = %v, want ErrInvalidGrant after the absolute lifetime", err)
	}
}

func TestRefreshTokenStore_Rejections(t *testing.T) {
	now := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	s := &RefreshTokenStore{Lifetime: 24 * time.Hour, IdleTimeout: time.Hour, now: func() time.Time { return now }}

	t.Run("issued to another client", func(t *testing.T) {
		rt, _ := s.Issue("client-a", "read")
		if _, _, err := s.Rotate("client-b", rt, ""); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unknown token", func(t *testing.T) {
		if _, _, err := s.Rotate("client-a", "guess", ""); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("idle timeout", func(t *testing.T) {
		rt, _ := s.Issue("client-a", "read")
		now = now.Add(time.Hour)
		if _, _, err := s.Rotate("client-a", rt, ""); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("reuse is reported", func(t *testing.T) {
		rt, _ := s.Issue("client-a", "read")
		if _, _, err := s.Rotate("client-a", rt, ""); err != nil {
			t.Fatal(err)
		}
		_, _, err := s.Rotate("client-a", rt, "")
		if !errors.Is(err, ErrRefreshTokenReuse) || !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestRevoke(t *testing.T) {
	as, cfg, revokeURL := setupRotatingAS(t)
	ctx := context.Background()
	rt, _ := as.store.Issue(testClientID, "read")

	if err := cfg.Revoke(ctx, revokeURL, rt, HintRefreshToken); err != nil {
		t.Fatal(err)
	}
	// 取り消したリフレッシュトークンは使えない
	// en: A revoked refresh token cannot be used
	if _, err := cfg.Refresh(ctx, rt); !errors.Is(err, ErrReauthorizationRequired) {
		t.Fatalf("err = %v", err)
	}
	// 無効なトークンの取り消しも成功（200）として扱われる（RFC 7009 §2.2）
	// en: Revoking an invalid token is also treated as success (200) (RFC 7009 §2.2)
	if err := cfg.Revoke(ctx, revokeURL, "no-such-token", ""); err != nil {
		t.Fatalf("revoking an unknown token must succeed: %v", err)
	}
	// 他のクライアントに発行されたトークンは取り消せない（RFC 7009 §2.1）
	// en: A token issued to another client cannot be revoked (RFC 7009 §2.1)
	other, _ := as.store.Issue("someone-else", "read")
	var te *TokenError
	if err := cfg.Revoke(ctx, revokeURL, other, HintRefreshToken); !errors.As(err, &te) {
		t.Fatalf("err = %v, want TokenError", err)
	}
}

func TestRevoke_RequiresHTTPS(t *testing.T) {
	cfg := &Config{ClientID: "c", ClientSecret: "s"}
	if err := cfg.Revoke(context.Background(), "http://as.example/revoke", "t", ""); err == nil {
		t.Fatal("http revocation endpoint must be rejected (RFC 7009 §2)")
	}
}

func TestRevoke_ServiceUnavailable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	cfg := &Config{ClientID: "c", ClientSecret: "s", HTTPClient: srv.Client()}
	err := cfg.Revoke(context.Background(), srv.URL, "t", HintAccessToken)
	var ue *RevocationUnavailableError
	if !errors.As(err, &ue) || ue.RetryAfter != 30*time.Second {
		t.Fatalf("err = %v", err)
	}
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		name     string
		header   []string
		query    string
		want     string
		wantCode string // "" かつ want == "" は「認証情報なし」 // en: "" with want == "" means "no credentials"
		status   int
	}{
		// RFC 6750 §2.1 の例
		// en: Example from RFC 6750 §2.1
		{name: "rfc6750 example", header: []string{"Bearer mF_9.B5f-4.1JqM"}, want: "mF_9.B5f-4.1JqM"},
		{name: "scheme is case-insensitive", header: []string{"bearer mF_9.B5f-4.1JqM"}, want: "mF_9.B5f-4.1JqM"},
		{name: "padding allowed", header: []string{"Bearer abc+/=="}, want: "abc+/=="},
		{name: "no header", status: 401},
		{name: "query parameter is ignored", query: "access_token=mF_9.B5f-4.1JqM", status: 401},
		{name: "basic scheme", header: []string{"Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW"}, status: 401},
		{name: "empty token", header: []string{"Bearer "}, wantCode: "invalid_request", status: 400},
		{name: "invalid char", header: []string{"Bearer abc def"}, wantCode: "invalid_request", status: 400},
		{name: "padding in the middle", header: []string{"Bearer ab=c"}, wantCode: "invalid_request", status: 400},
		{name: "two headers", header: []string{"Bearer a", "Bearer b"}, wantCode: "invalid_request", status: 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/resource?"+tt.query, nil)
			for _, h := range tt.header {
				r.Header.Add("Authorization", h)
			}
			got, berr := BearerToken(r)
			if tt.want != "" {
				if berr != nil || got != tt.want {
					t.Fatalf("got %q, %v; want %q", got, berr, tt.want)
				}
				return
			}
			if berr == nil {
				t.Fatalf("got token %q, want error", got)
			}
			if berr.Code != tt.wantCode || berr.Status != tt.status {
				t.Fatalf("error = %+v, want code %q status %d", berr, tt.wantCode, tt.status)
			}
		})
	}
}

// RFC 6750 §3 の例と同じ WWW-Authenticate ヘッダーを組み立てられることを確かめる。
// en: Check that the same WWW-Authenticate headers as the examples in RFC 6750 §3 can be built.
func TestBearerError_Challenge_RFC6750Examples(t *testing.T) {
	noCreds := &BearerError{Status: 401}
	if got, want := noCreds.Challenge("example"), `Bearer realm="example"`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	expired := &BearerError{Status: 401, Code: "invalid_token", Description: "The access token expired"}
	if got, want := expired.Challenge("example"),
		`Bearer realm="example", error="invalid_token", error_description="The access token expired"`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	scope := &BearerError{Status: 403, Code: "insufficient_scope", Scope: "photos.write"}
	if got, want := scope.Challenge("example"),
		`Bearer realm="example", error="insufficient_scope", scope="photos.write"`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	// 使えない文字（'"'）を含む説明は出力しない
	// en: A description containing an unusable character ('"') is not output
	bad := &BearerError{Status: 401, Code: "invalid_token", Description: `say "hi"`}
	if got := bad.Challenge("example"); strings.Contains(got, "hi") {
		t.Errorf("unsafe description must be dropped: %s", got)
	}

	rec := httptest.NewRecorder()
	WriteError(rec, "example", expired)
	if rec.Code != 401 || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer ") {
		t.Fatalf("code=%d header=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

// 種類を理解できないトークン（ここでは Bearer 以外）は使わない（RFC 6749 §7.1）。
// token_type の値は大文字小文字を区別しない（RFC 6749 §5.1）。
// en: A token whose type is not understood (here, anything other than Bearer) is not used (RFC 6749 §7.1).
// en: The token_type value is case-insensitive (RFC 6749 §5.1).
func TestParseTokenResponse_TokenType(t *testing.T) {
	resp := func() *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}}
	}
	for typ, wantOK := range map[string]bool{"Bearer": true, "bearer": true, "DPoP": false, "mac": false} {
		body := []byte(`{"access_token":"at","token_type":"` + typ + `"}`)
		_, err := parseTokenResponse(resp(), body)
		if (err == nil) != wantOK {
			t.Errorf("token_type %q: err = %v, want ok=%v", typ, err, wantOK)
		}
	}
}
