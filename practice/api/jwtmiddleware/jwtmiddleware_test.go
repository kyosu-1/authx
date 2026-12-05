package jwtmiddleware

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const (
	issuer   = "https://as.example"
	audience = "https://photos.example/api"
	realm    = "photos"
)

var now = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)

// fakeAS は認可サーバーの jwks_uri を模した httptest サーバー。
// en: fakeAS is an httptest server that imitates the jwks_uri of an authorization server.
type fakeAS struct {
	srv     *httptest.Server
	mu      sync.Mutex
	public  jwk.Set
	extra   []json.RawMessage // jwx が解釈できない鍵など、そのまま JWKS に混ぜる JSON // en: JSON such as keys jwx cannot interpret, mixed into the JWKS as is
	fetches atomic.Int32
}

func newFakeAS(t *testing.T) *fakeAS {
	t.Helper()
	as := &fakeAS{public: jwk.NewSet()}
	as.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		as.fetches.Add(1)
		as.mu.Lock()
		defer as.mu.Unlock()
		w.Header().Set("Content-Type", "application/jwk-set+json")
		var doc struct {
			Keys []json.RawMessage `json:"keys"`
		}
		b, _ := json.Marshal(as.public)
		_ = json.Unmarshal(b, &doc)
		doc.Keys = append(doc.Keys, as.extra...)
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(as.srv.Close)
	return as
}

// newKey は署名鍵を作り、公開鍵を JWKS に載せる。
// en: newKey creates a signing key and puts the public key in the JWKS.
func (as *fakeAS) newKey(t *testing.T, kid string, alg jwa.SignatureAlgorithm, raw any) jwk.Key {
	t.Helper()
	priv, err := jwk.Import(raw)
	if err != nil {
		t.Fatal(err)
	}
	_ = priv.Set(jwk.KeyIDKey, kid)
	_ = priv.Set(jwk.AlgorithmKey, alg)
	_ = priv.Set(jwk.KeyUsageKey, "sig")
	pub, err := jwk.PublicKeyOf(priv)
	if err != nil {
		t.Fatal(err)
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if err := as.public.AddKey(pub); err != nil {
		t.Fatal(err)
	}
	return priv
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sign はヘッダとクレームを自由に指定して JWS を作る（攻撃用のトークンも作れるように）。
// en: sign creates a JWS with freely specified header and claims (so that attack tokens can also be made).
func sign(t *testing.T, key jwk.Key, alg jwa.SignatureAlgorithm, header, claims map[string]any) string {
	t.Helper()
	h := jws.NewHeaders()
	for k, v := range header {
		_ = h.Set(k, v)
	}
	payload, _ := json.Marshal(claims)
	tok, err := jws.Sign(payload, jws.WithKey(alg, key, jws.WithProtectedHeaders(h)))
	if err != nil {
		t.Fatal(err)
	}
	return string(tok)
}

func validClaims() map[string]any {
	return map[string]any{
		"iss":       issuer,
		"sub":       "user-1",
		"aud":       audience,
		"exp":       now.Add(5 * time.Minute).Unix(),
		"iat":       now.Unix(),
		"jti":       "b6a2c3d4",
		"client_id": "photo-printer",
		"scope":     "photos.read",
	}
}

type harness struct {
	as      *fakeAS
	key     jwk.Key // kid=k1, ES256
	handler http.Handler
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	as := newFakeAS(t)
	key := as.newKey(t, "k1", jwa.ES256(), ecKey(t))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := NewValidator(ctx, Config{
		Issuer:             issuer,
		JWKSURL:            as.srv.URL + "/jwks.json",
		Audience:           audience,
		Algorithms:         []jwa.SignatureAlgorithm{jwa.ES256()},
		Leeway:             30 * time.Second,
		MinRefreshInterval: time.Minute,
		HTTPClient:         as.srv.Client(),
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// #region wiring
	api := http.NewServeMux()
	api.Handle("GET /photos", RequireScope(realm, "photos.read", http.HandlerFunc(listPhotos)))
	api.Handle("POST /photos", RequireScope(realm, "photos.write", http.HandlerFunc(listPhotos)))
	handler := v.Authenticate(realm, api) // すべての API でトークンを検証する // en: validate the token for every API
	// #endregion wiring

	return &harness{as: as, key: key, handler: handler}
}

func listPhotos(w http.ResponseWriter, r *http.Request) {
	at, _ := FromContext(r.Context())
	_, _ = io.WriteString(w, "photos of "+at.Subject)
}

func (h *harness) do(method, authz string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/photos", nil)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

var atHeader = map[string]any{"typ": "at+jwt"}

func TestValidToken(t *testing.T) {
	h := newHarness(t)
	tok := sign(t, h.key, jwa.ES256(), atHeader, validClaims())
	for _, scheme := range []string{"Bearer ", "bearer "} { // 方式名は大文字小文字を区別しない // en: the scheme name is case-insensitive
		rec := h.do("GET", scheme+tok)
		if rec.Code != http.StatusOK || rec.Body.String() != "photos of user-1" {
			t.Fatalf("%q: code = %d body = %q", scheme, rec.Code, rec.Body)
		}
	}
}

// #region challenge-test
func TestChallenges(t *testing.T) {
	h := newHarness(t)
	valid := sign(t, h.key, jwa.ES256(), atHeader, validClaims())
	tests := []struct {
		name, method, authz string
		code                int
		wwwAuthenticate     string
	}{
		{"no credentials", "GET", "", 401, `Bearer realm="photos"`},
		{"other scheme", "GET", "Basic dXNlcjpwYXNz", 401, `Bearer realm="photos"`},
		{"empty bearer", "GET", "Bearer ", 400,
			`Bearer realm="photos", error="invalid_request", error_description="malformed Authorization header"`},
		{"invalid token", "GET", "Bearer abc.def.ghi", 401,
			`Bearer realm="photos", error="invalid_token", error_description="the access token is invalid"`},
		{"insufficient scope", "POST", "Bearer " + valid, 403,
			`Bearer realm="photos", error="insufficient_scope", scope="photos.write"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := h.do(tt.method, tt.authz)
			if rec.Code != tt.code {
				t.Fatalf("code = %d, want %d", rec.Code, tt.code)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != tt.wwwAuthenticate {
				t.Fatalf("WWW-Authenticate = %s", got)
			}
		})
	}
}

// #endregion challenge-test

// #region rejected-tokens-test
// 受け入れてはいけないトークンが、すべて 401 invalid_token になること。
// en: Every token that must not be accepted results in 401 invalid_token.
func TestRejectedTokens(t *testing.T) {
	h := newHarness(t)
	with := func(k string, v any) map[string]any {
		c := maps.Clone(validClaims())
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}

	// 同じ JWKS に載っている RSA 鍵（Config では ES256 しか許可していない）
	// en: An RSA key in the same JWKS (the Config allows only ES256)
	rsaRaw, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaKey := h.as.newKey(t, "rsa1", jwa.RS256(), rsaRaw)
	// JWKS に載っていない攻撃者の鍵
	// en: An attacker's key that is not in the JWKS
	attacker, _ := jwk.Import(ecKey(t))
	_ = attacker.Set(jwk.KeyIDKey, "k1") // kid だけ本物に似せる // en: make only the kid look like the real one

	tests := map[string]string{
		"expired":                sign(t, h.key, jwa.ES256(), atHeader, with("exp", now.Add(-time.Minute).Unix())),
		"no exp":                 sign(t, h.key, jwa.ES256(), atHeader, with("exp", nil)),
		"other audience":         sign(t, h.key, jwa.ES256(), atHeader, with("aud", "https://other.example/api")),
		"other issuer":           sign(t, h.key, jwa.ES256(), atHeader, with("iss", "https://evil.example")),
		"no client_id":           sign(t, h.key, jwa.ES256(), atHeader, with("client_id", nil)),
		"ID token (typ JWT)":     sign(t, h.key, jwa.ES256(), map[string]any{"typ": "JWT"}, with("aud", audience)),
		"no typ":                 sign(t, h.key, jwa.ES256(), nil, validClaims()),
		"algorithm not allowed":  sign(t, rsaKey, jwa.RS256(), atHeader, validClaims()),
		"signed by attacker":     sign(t, attacker, jwa.ES256(), atHeader, validClaims()),
		"alg none":               unsigned(map[string]any{"alg": "none", "typ": "at+jwt", "kid": "k1"}, validClaims()),
		"HS256 with JWKS as key": hs256WithPublicKey(t, h.as, validClaims()),
	}
	for name, tok := range tests {
		t.Run(name, func(t *testing.T) {
			rec := h.do("GET", "Bearer "+tok)
			if rec.Code != http.StatusUnauthorized ||
				!strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
				t.Fatalf("code = %d, WWW-Authenticate = %s", rec.Code, rec.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

// #endregion rejected-tokens-test

func unsigned(header, claims map[string]any) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb) + "."
}

// hs256WithPublicKey は、公開されている JWKS の中身を HMAC の鍵にして署名したトークンを作る
// （アルゴリズム混同攻撃、RFC 8725 §2.1）。
// en: hs256WithPublicKey creates a token signed using the contents of the public JWKS as an HMAC key
// en: (algorithm confusion attack, RFC 8725 §2.1).
func hs256WithPublicKey(t *testing.T, as *fakeAS, claims map[string]any) string {
	t.Helper()
	as.mu.Lock()
	secret, _ := json.Marshal(as.public)
	as.mu.Unlock()
	hb, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "at+jwt", "kid": "k1"})
	cb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// jku ヘッダで攻撃者の JWKS を指定されても、そこには取りに行かない（RFC 8725 §3.10）。
// en: Even if the jku header points to an attacker's JWKS, it is not fetched (RFC 8725 §3.10).
func TestIgnoresJKU(t *testing.T) {
	h := newHarness(t)
	evil := newFakeAS(t)
	evilKey := evil.newKey(t, "evil", jwa.ES256(), ecKey(t))
	tok := sign(t, evilKey, jwa.ES256(), map[string]any{"typ": "at+jwt", "jku": evil.srv.URL}, validClaims())
	if rec := h.do("GET", "Bearer "+tok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d", rec.Code)
	}
	if n := evil.fetches.Load(); n != 0 {
		t.Fatalf("attacker's JWKS was fetched %d times", n)
	}
}

// #region rotation-test
// 認可サーバーが新しい鍵 k2 で署名し始めても、JWKS を取り直して受け入れられること。
// デタラメな kid を大量に送られても、JWKS の取得は MinRefreshInterval に 1 回までであること。
// en: Even if the authorization server starts signing with a new key k2, the JWKS is re-fetched and the token is accepted.
// en: Even if a large number of random kids are sent, the JWKS is fetched at most once per MinRefreshInterval.
func TestKeyRotationAndRefreshLimit(t *testing.T) {
	h := newHarness(t)
	if n := h.as.fetches.Load(); n != 1 {
		t.Fatalf("initial fetches = %d", n)
	}

	k2 := h.as.newKey(t, "k2", jwa.ES256(), ecKey(t)) // ローテーション: 新しい鍵を公開 // en: rotation: publish the new key
	tok := sign(t, k2, jwa.ES256(), atHeader, validClaims())
	if rec := h.do("GET", "Bearer "+tok); rec.Code != http.StatusOK {
		t.Fatalf("rotated key: code = %d", rec.Code)
	}
	if n := h.as.fetches.Load(); n != 2 {
		t.Fatalf("fetches after rotation = %d, want 2", n)
	}

	unknown, _ := jwk.Import(ecKey(t))
	for i := range 50 {
		_ = unknown.Set(jwk.KeyIDKey, "unknown-"+string(rune('a'+i%26)))
		tok := sign(t, unknown, jwa.ES256(), atHeader, validClaims())
		if rec := h.do("GET", "Bearer "+tok); rec.Code != http.StatusUnauthorized {
			t.Fatalf("code = %d", rec.Code)
		}
	}
	if n := h.as.fetches.Load(); n != 2 {
		t.Fatalf("fetches = %d, want 2 (refresh must be rate limited)", n)
	}
}

// #endregion rotation-test

func TestNewValidatorRejectsUnsafeConfig(t *testing.T) {
	as := newFakeAS(t)
	base := Config{Issuer: issuer, Audience: audience, JWKSURL: as.srv.URL, HTTPClient: as.srv.Client()}
	for name, algs := range map[string][]jwa.SignatureAlgorithm{
		"none":  {jwa.ES256(), jwa.NoSignature()},
		"HS256": {jwa.HS256()},
		"empty": nil,
	} {
		cfg := base
		cfg.Algorithms = algs
		if _, err := NewValidator(context.Background(), cfg); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// RFC 7517 §5: 理解できない鍵は無視すべき（SHOULD）。jwx v3 の既定は JWKS 全体を
// エラーにするので、WithStrictKeySetParsing(false) を指定している。
// en: RFC 7517 §5: keys that cannot be understood SHOULD be ignored. The jwx v3 default makes the whole JWKS
// en: an error, so WithStrictKeySetParsing(false) is specified.
func TestUnknownKeyTypeInJWKSIsIgnored(t *testing.T) {
	as := newFakeAS(t)
	key := as.newKey(t, "k1", jwa.ES256(), ecKey(t))
	as.extra = []json.RawMessage{json.RawMessage(`{"kty":"AKP","alg":"ML-DSA-44","kid":"pq1","pub":"AAAA"}`)}

	v, err := NewValidator(context.Background(), Config{
		Issuer: issuer, Audience: audience, JWKSURL: as.srv.URL,
		Algorithms: []jwa.SignatureAlgorithm{jwa.ES256()},
		HTTPClient: as.srv.Client(), Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(context.Background(), sign(t, key, jwa.ES256(), atHeader, validClaims())); err != nil {
		t.Fatal(err)
	}

	// 参考: jwx の既定（厳格）では、同じ JWKS の解析そのものが失敗する
	// en: For reference: with the jwx default (strict), parsing this same JWKS itself fails
	b, _ := json.Marshal(map[string]any{"keys": as.extra})
	if _, err := jwk.Parse(b); err == nil {
		t.Fatal("expected jwx's default strict parsing to fail")
	}
}

// jwx の jwt.Parse は、exp が「ない」トークンを既定では拒否しない。
// そのため Validator は jwt.WithRequiredClaim(jwt.ExpirationKey) を指定している。
// en: jwx's jwt.Parse does not reject a token without exp by default.
// en: That is why the Validator specifies jwt.WithRequiredClaim(jwt.ExpirationKey).
func TestJWXDoesNotRequireExpByDefault(t *testing.T) {
	as := newFakeAS(t)
	key := as.newKey(t, "k1", jwa.ES256(), ecKey(t))
	pub, _ := jwk.PublicKeyOf(key)
	tok := sign(t, key, jwa.ES256(), atHeader, map[string]any{"sub": "user-1"})
	if _, err := jwt.ParseString(tok, jwt.WithKey(jwa.ES256(), pub)); err != nil {
		t.Fatalf("expected jwx to accept a token without exp by default, got %v", err)
	}
}

// 1 つの鍵は 1 つのアルゴリズムだけで使う（RFC 8725 §3.1）。alg のない RSA 鍵は、
// RS256 と PS256 の両方を許可しているとどちらの鍵か決められないので使わない。
// en: One key is used with only one algorithm (RFC 8725 §3.1). An RSA key without alg cannot be
// en: attributed to either RS256 or PS256 when both are allowed, so it is not used.
func TestRSAKeyWithoutAlgIsBoundToOneAlgorithm(t *testing.T) {
	raw, _ := rsa.GenerateKey(rand.Reader, 2048)
	key, err := jwk.PublicKeyOf(&raw.PublicKey) // JWK に alg がない // en: the JWK has no alg
	if err != nil {
		t.Fatal(err)
	}
	if err := checkKey(key, jwa.RS256(), []jwa.SignatureAlgorithm{jwa.RS256()}); err != nil {
		t.Fatalf("RS256 only: %v", err)
	}
	if err := checkKey(key, jwa.RS256(), []jwa.SignatureAlgorithm{jwa.RS256(), jwa.PS256()}); err == nil {
		t.Fatal("RS256+PS256 with a key without alg must be rejected")
	}
	_ = key.Set(jwk.AlgorithmKey, jwa.RS256())
	if err := checkKey(key, jwa.RS256(), []jwa.SignatureAlgorithm{jwa.RS256(), jwa.PS256()}); err != nil {
		t.Fatalf("key with alg RS256: %v", err)
	}
	if err := checkKey(key, jwa.PS256(), []jwa.SignatureAlgorithm{jwa.RS256(), jwa.PS256()}); err == nil {
		t.Fatal("key with alg RS256 must not be used for PS256")
	}
}
