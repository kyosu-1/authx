package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/kyosu-1/authx/learn/jose"
	"github.com/kyosu-1/authx/learn/oidc/fakeop"
)

func TestDiscover(t *testing.T) {
	testKeys()
	op := fakeop.New(testClientID, "secret", opKeyES)
	defer op.Close()

	md, err := Discover(context.Background(), op.Client(), op.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	if md.Issuer != op.Issuer || md.JWKSURI != op.Issuer+"/jwks" || md.EndSessionEndpoint != op.Issuer+"/logout" {
		t.Fatalf("metadata = %+v", md)
	}
}

// #region attack-impersonation
// なりすまし（OIDC Discovery §7.2）: 攻撃者のサーバーが、正規の OP の issuer を名乗る
// メタデータ（エンドポイントと署名鍵は攻撃者のもの）を返す。RP が取得に使った URL と
// メタデータの issuer が一致しないので、このメタデータは使われない。
func TestDiscoverRejectsImpersonation(t *testing.T) {
	testKeys()
	evil := fakeop.New(testClientID, "secret", attackerKey)
	defer evil.Close()
	evil.MetadataIssuer = "https://accounts.example.com" // 正規の OP の issuer を名乗る

	_, err := Discover(context.Background(), evil.Client(), evil.Issuer)
	if !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("err = %v, want ErrIssuerMismatch", err)
	}
}

// #endregion attack-impersonation

// issuer の比較は完全一致。末尾のスラッシュだけの違いでも拒否する。
func TestDiscoverTrailingSlash(t *testing.T) {
	testKeys()
	op := fakeop.New(testClientID, "secret", opKeyES)
	defer op.Close()

	_, err := Discover(context.Background(), op.Client(), op.Issuer+"/")
	if !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("err = %v, want ErrIssuerMismatch", err)
	}
}

// issuer にパスがある場合は、パスの後ろに /.well-known/openid-configuration を付ける（Discovery §4.1）。
func TestDiscoverIssuerWithPath(t *testing.T) {
	var srv *httptest.Server
	var gotPath string
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"issuer": "` + srv.URL + `/tenant1",
			"authorization_endpoint": "` + srv.URL + `/tenant1/authorize",
			"token_endpoint": "` + srv.URL + `/tenant1/token",
			"jwks_uri": "` + srv.URL + `/tenant1/jwks",
			"response_types_supported": ["code"],
			"subject_types_supported": ["public"],
			"id_token_signing_alg_values_supported": ["RS256"]
		}`))
	}))
	defer srv.Close()

	if _, err := Discover(context.Background(), srv.Client(), srv.URL+"/tenant1"); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/tenant1/.well-known/openid-configuration" {
		t.Fatalf("path = %q", gotPath)
	}
}

func TestDiscoverRejectsInvalidResponses(t *testing.T) {
	const good = `"authorization_endpoint": "https://op.example/authorize",
		"token_endpoint": "https://op.example/token",
		"response_types_supported": ["code"],
		"subject_types_supported": ["public"],
		"id_token_signing_alg_values_supported": ["RS256"]`
	tests := []struct {
		name        string
		status      int
		contentType string
		body        func(iss string) string
		wantErr     error
	}{
		{"404", http.StatusNotFound, "application/json", func(string) string { return `{}` }, ErrInvalidMetadata},
		{"HTML", http.StatusOK, "text/html", func(string) string { return `<html></html>` }, ErrInvalidMetadata},
		{"jwks_uri がない", http.StatusOK, "application/json",
			func(iss string) string { return `{"issuer": "` + iss + `", ` + good + `}` }, ErrInvalidMetadata},
		{"jwks_uri が http", http.StatusOK, "application/json",
			func(iss string) string {
				return `{"issuer": "` + iss + `", "jwks_uri": "http://op.example/jwks", ` + good + `}`
			}, ErrInvalidMetadata},
		{"issuer がない", http.StatusOK, "application/json",
			func(string) string { return `{"jwks_uri": "https://op.example/jwks", ` + good + `}` }, ErrIssuerMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body(srv.URL)))
			}))
			defer srv.Close()
			if _, err := Discover(context.Background(), srv.Client(), srv.URL); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestDiscoverRejectsInvalidIssuer(t *testing.T) {
	for _, iss := range []string{
		"http://op.example",            // https でない
		"https://op.example?x=1",       // クエリを含む
		"https://op.example#frag",      // フラグメントを含む
		"https://user@op.example",      // ユーザー情報を含む
		"op.example",                   // スキームがない
		"https:///no-host/.well-known", // ホストがない
	} {
		if _, err := Discover(context.Background(), nil, iss); !errors.Is(err, ErrInvalidIssuer) {
			t.Errorf("%q: err = %v, want ErrInvalidIssuer", iss, err)
		}
	}
}

// fakeClock はテスト用の時計。
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// setupRotation は偽の OP と、その OP の Discovery から作った検証器を返す。
func setupRotation(t *testing.T) (*fakeop.OP, *Validator, *fakeClock) {
	t.Helper()
	testKeys()
	op := fakeop.New(testClientID, "secret", opKeyRS)
	t.Cleanup(op.Close)
	md, err := Discover(context.Background(), op.Client(), op.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	v := NewValidator(md, op.Client(), testClientID)
	clock := &fakeClock{now: time.Now()}
	v.Keys.(*jose.KeySetCache).Now = clock.Now
	return op, v, clock
}

func signedBy(op *fakeop.OP, k *fakeop.Key) string {
	return k.Sign(op.IDTokenClaims(testNonce, time.Now()))
}

// #region rotation-test
// 鍵のローテーション（OIDC Core §10.1.1）: OP が新しい鍵で署名し始めたら、
// RP は知らない kid を見て jwks_uri から鍵を取り直す。
func TestKeyRotation(t *testing.T) {
	op, v, clock := setupRotation(t)
	ctx := context.Background()
	req := AuthRequest{Nonce: testNonce}

	// 1 回目の検証で JWK Set を取得し、2 回目はキャッシュを使う
	for range 2 {
		if _, err := v.Validate(ctx, signedBy(op, opKeyRS), req); err != nil {
			t.Fatal(err)
		}
	}
	if n := op.JWKSFetches(); n != 1 {
		t.Fatalf("JWKS fetches = %d, want 1", n)
	}

	// しばらくして、OP が新しい鍵 rs-2 を JWK Set に追加し、署名に使い始める。
	// キャッシュの有効期間（1 時間）内なので、取り直しのきっかけは「知らない kid」だけ
	clock.Advance(2 * time.Minute)
	newKey := fakeop.NewKey("rs-2", "RS256")
	op.RotateKey(newKey, true)
	if _, err := v.Validate(ctx, signedBy(op, newKey), req); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if n := op.JWKSFetches(); n != 2 {
		t.Fatalf("JWKS fetches = %d, want 2（知らない kid で取り直す）", n)
	}

	// ローテーション前に発行された（古い鍵の）ID トークンも、鍵が残っている間は検証できる
	if _, err := v.Validate(ctx, signedBy(op, opKeyRS), req); err != nil {
		t.Fatalf("old key: %v", err)
	}
}

// #endregion rotation-test

// でたらめな kid のトークンを大量に送られても、OP に何度も取りに行かない。
func TestUnknownKidDoesNotAmplifyRequests(t *testing.T) {
	op, v, clock := setupRotation(t)
	ctx := context.Background()
	req := AuthRequest{Nonce: testNonce}
	if _, err := v.Validate(ctx, signedBy(op, opKeyRS), req); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		forged := fakeop.NewKey("random-"+string(rune('a'+i)), "ES256")
		if _, err := v.Validate(ctx, signedBy(op, forged), req); !errors.Is(err, jose.ErrNoMatchingKey) {
			t.Fatalf("err = %v, want ErrNoMatchingKey", err)
		}
	}
	if n := op.JWKSFetches(); n != 1 {
		t.Fatalf("JWKS fetches = %d, want 1（MinRefreshInterval 内は取り直さない）", n)
	}
	// 間隔が空けば、知らない kid で再び取り直す
	clock.Advance(2 * time.Minute)
	_, _ = v.Validate(ctx, signedBy(op, fakeop.NewKey("unknown", "ES256")), req)
	if n := op.JWKSFetches(); n != 2 {
		t.Fatalf("JWKS fetches = %d, want 2", n)
	}
}

// キャッシュが古くなったら、知っている kid でも取り直す。
// OP が JWK Set から鍵を外した（失効させた）ことに、いずれ気づけるようにするため。
func TestKeySetCacheExpires(t *testing.T) {
	op, v, clock := setupRotation(t)
	ctx := context.Background()
	req := AuthRequest{Nonce: testNonce}
	if _, err := v.Validate(ctx, signedBy(op, opKeyRS), req); err != nil {
		t.Fatal(err)
	}
	// OP が古い鍵を残さずに切り替えた（推奨されない運用）
	op.RotateKey(fakeop.NewKey("rs-2", "RS256"), false)

	clock.Advance(2 * time.Hour) // キャッシュの有効期間（1 時間）を過ぎた
	if _, err := v.Validate(ctx, signedBy(op, opKeyRS), req); !errors.Is(err, jose.ErrNoMatchingKey) {
		t.Fatalf("err = %v, want ErrNoMatchingKey（JWK Set から消えた鍵の署名は受け入れない）", err)
	}
	if n := op.JWKSFetches(); n != 2 {
		t.Fatalf("JWKS fetches = %d, want 2", n)
	}
}

// NewValidator は、OP が "none" や HS256 を宣言していても、それらを許可リストに入れない。
func TestNewValidatorAlgs(t *testing.T) {
	md := &ProviderMetadata{
		Issuer:                           "https://op.example",
		JWKSURI:                          "https://op.example/jwks",
		IDTokenSigningAlgValuesSupported: []string{"RS256", "HS256", "none", "ES256"},
	}
	v := NewValidator(md, nil, testClientID)
	if len(v.AllowedAlgs) != 2 || v.AllowedAlgs[0] != "RS256" || v.AllowedAlgs[1] != "ES256" {
		t.Fatalf("AllowedAlgs = %v", v.AllowedAlgs)
	}
}
