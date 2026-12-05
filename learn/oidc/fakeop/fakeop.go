// Package fakeop は、テストで使う偽の OpenID Provider（OP）です。
//
// httptest の TLS サーバーとして動き、Discovery（/.well-known/openid-configuration）・
// JWK Set・認可エンドポイント・トークンエンドポイント・UserInfo エンドポイントを提供します。
// 認可エンドポイントはログイン画面を出さずに即座に「ログイン成功」として認可コードを返します。
//
// 攻撃シナリオを再現するために、発行する ID トークンを書き換えるフックや、
// 署名鍵のローテーションを行うメソッドを持っています。
//
// # テスト専用です
//
// 実在の OP の動作を簡略化しています。本番で使わないでください。
// en: Package fakeop is a fake OpenID Provider (OP) for use in tests.
// en:
// en: It runs as an httptest TLS server and provides Discovery (/.well-known/openid-configuration),
// en: the JWK Set, the authorization endpoint, the token endpoint, and the UserInfo endpoint.
// en: The authorization endpoint shows no login screen and immediately treats the login as successful,
// en: returning an authorization code.
// en:
// en: To reproduce attack scenarios, it has a hook that rewrites the ID Token it issues and a
// en: method that rotates the signing key.
// en:
// en: # For tests only
// en:
// en: It simplifies the behavior of a real OP. Do not use it in production.
package fakeop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Key は OP の署名鍵。
// en: Key is the OP's signing key.
type Key struct {
	ID     string
	Alg    string // "RS256" または "ES256" // en: "RS256" or "ES256"
	signer crypto.Signer
}

// NewKey は署名鍵を生成する。alg は "RS256" か "ES256"。
// en: NewKey generates a signing key. alg is "RS256" or "ES256".
func NewKey(id, alg string) *Key {
	var (
		s   crypto.Signer
		err error
	)
	switch alg {
	case "RS256":
		s, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		err = fmt.Errorf("fakeop: unsupported alg %q", alg)
	}
	if err != nil {
		panic(err)
	}
	return &Key{ID: id, Alg: alg, signer: s}
}

// JWK は公開鍵を JWK（RFC 7517）の形で返す。
// en: JWK returns the public key in JWK form (RFC 7517).
func (k *Key) JWK() map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	m := map[string]any{"kid": k.ID, "use": "sig", "alg": k.Alg}
	switch pub := k.signer.Public().(type) {
	case *rsa.PublicKey:
		m["kty"] = "RSA"
		m["n"] = b64(pub.N.Bytes())
		m["e"] = b64(big.NewInt(int64(pub.E)).Bytes())
	case *ecdsa.PublicKey:
		raw, err := pub.Bytes() // 0x04 || X || Y
		if err != nil {
			panic(err)
		}
		m["kty"] = "EC"
		m["crv"] = "P-256"
		m["x"] = b64(raw[1:33])
		m["y"] = b64(raw[33:])
	}
	return m
}

// Sign はクレームに署名した JWS Compact Serialization を返す。ヘッダは alg と kid。
// en: Sign returns the JWS Compact Serialization of the claims, signed. The header has alg and kid.
func (k *Key) Sign(claims map[string]any) string {
	return k.SignWithHeader(map[string]any{"alg": k.Alg, "kid": k.ID}, claims)
}

// SignWithHeader はヘッダを指定して署名する。alg ヘッダの値に関係なく、鍵本来のアルゴリズムで署名する。
// en: SignWithHeader signs with the given header. It signs with the key's own algorithm regardless of the value of the alg header.
func (k *Key) SignWithHeader(header, claims map[string]any) string {
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(header) + "." + enc(claims)
	h := sha256.Sum256([]byte(input))
	var sig []byte
	switch priv := k.signer.(type) {
	case *rsa.PrivateKey:
		s, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
		if err != nil {
			panic(err)
		}
		sig = s
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
		if err != nil {
			panic(err)
		}
		sig = make([]byte, 64) // JWS の ES256 は R || S（各 32 オクテット） // en: ES256 in JWS is R || S (32 octets each)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// grant は発行済みの認可コードに紐づく情報。
// en: grant is the information bound to an issued authorization code.
type grant struct {
	clientID      string
	redirectURI   string
	nonce         string
	codeChallenge string
	authTime      time.Time
}

// OP は偽の OpenID Provider。
// en: OP is the fake OpenID Provider.
type OP struct {
	Server *httptest.Server
	// Issuer は OP の issuer 識別子（サーバーの URL）。
	// en: Issuer is the OP's issuer identifier (the server's URL).
	Issuer       string
	ClientID     string
	ClientSecret string

	// Subject はログインしたことにするユーザーの sub。
	// en: Subject is the sub of the user treated as logged in.
	Subject string
	// ExtraClaims は ID トークンと UserInfo レスポンスに追加するクレーム（email など）。
	// en: ExtraClaims are claims added to the ID Token and the UserInfo response (email, etc.).
	ExtraClaims map[string]any
	// UserInfoSubject が空でなければ、UserInfo レスポンスの sub をこの値にする（すり替えの再現用）。
	// en: If UserInfoSubject is not empty, the sub in the UserInfo response is set to this value (to reproduce substitution).
	UserInfoSubject string
	// MetadataIssuer が空でなければ、Discovery の issuer をこの値にする（なりすましの再現用）。
	// en: If MetadataIssuer is not empty, the issuer in Discovery is set to this value (to reproduce impersonation).
	MetadataIssuer string
	// TamperIDToken が nil でなければ、署名直前の ID トークンのクレームを書き換える。
	// en: If TamperIDToken is not nil, it rewrites the ID Token's claims just before signing.
	TamperIDToken func(claims map[string]any)
	// OmitIssParam が true なら、認可レスポンスに iss パラメータ（RFC 9207）を付けない。
	// メタデータでは対応を宣言したままなので、RP はこのレスポンスを拒否しなければならない。
	// en: If OmitIssParam is true, the iss parameter (RFC 9207) is not added to the authorization response.
	// en: The metadata still declares support for it, so the RP MUST reject this response.
	OmitIssParam bool

	mu        sync.Mutex
	keys      []*Key // JWK Set に載せる鍵 // en: keys to include in the JWK Set
	signing   *Key   // ID トークンの署名に使う鍵 // en: key used to sign ID Tokens
	codes     map[string]grant
	tokens    map[string]string // アクセストークン → sub // en: access token -> sub
	jwksCount int
}

// New は偽の OP を起動する。使い終わったら Close を呼ぶ。
// en: New starts a fake OP. Call Close when you are done.
func New(clientID, clientSecret string, key *Key) *OP {
	op := &OP{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Subject:      "248289761001",
		keys:         []*Key{key},
		signing:      key,
		codes:        map[string]grant{},
		tokens:       map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", op.discovery)
	mux.HandleFunc("GET /jwks", op.jwks)
	mux.HandleFunc("GET /authorize", op.authorize)
	mux.HandleFunc("POST /token", op.token)
	mux.HandleFunc("GET /userinfo", op.userinfo)
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("logged out"))
	})
	op.Server = httptest.NewTLSServer(mux)
	op.Issuer = op.Server.URL
	return op
}

// Close はサーバーを止める。
// en: Close stops the server.
func (op *OP) Close() { op.Server.Close() }

// Client は OP の TLS 証明書を信頼する HTTP クライアントを返す。
// en: Client returns an HTTP client that trusts the OP's TLS certificate.
func (op *OP) Client() *http.Client { return op.Server.Client() }

// SigningKey は現在の署名鍵を返す。
// en: SigningKey returns the current signing key.
func (op *OP) SigningKey() *Key {
	op.mu.Lock()
	defer op.mu.Unlock()
	return op.signing
}

// RotateKey は新しい鍵で署名を始める。keepOld が true なら古い鍵も JWK Set に残す
// （OIDC Core §10.1.1 は、退役した鍵をしばらく残すことを推奨している）。
// en: RotateKey starts signing with a new key. If keepOld is true, the old key is also kept in the JWK Set
// en: (OIDC Core §10.1.1 recommends keeping retired keys for a while).
func (op *OP) RotateKey(k *Key, keepOld bool) {
	op.mu.Lock()
	defer op.mu.Unlock()
	if keepOld {
		op.keys = append(op.keys, k)
	} else {
		op.keys = []*Key{k}
	}
	op.signing = k
}

// JWKSFetches は JWK Set が取得された回数を返す。
// en: JWKSFetches returns the number of times the JWK Set has been fetched.
func (op *OP) JWKSFetches() int {
	op.mu.Lock()
	defer op.mu.Unlock()
	return op.jwksCount
}

// IDTokenClaims は、この OP が通常発行する ID トークンのクレームを返す。
// en: IDTokenClaims returns the claims of the ID Token this OP normally issues.
func (op *OP) IDTokenClaims(nonce string, authTime time.Time) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss":       op.Issuer,
		"sub":       op.Subject,
		"aud":       op.ClientID,
		"exp":       now.Add(5 * time.Minute).Unix(),
		"iat":       now.Unix(),
		"auth_time": authTime.Unix(),
	}
	if nonce != "" {
		c["nonce"] = nonce
	}
	for k, v := range op.ExtraClaims {
		c[k] = v
	}
	return c
}

func (op *OP) discovery(w http.ResponseWriter, r *http.Request) {
	iss := op.Issuer
	if op.MetadataIssuer != "" {
		iss = op.MetadataIssuer
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         op.Issuer + "/authorize",
		"token_endpoint":                                 op.Issuer + "/token",
		"userinfo_endpoint":                              op.Issuer + "/userinfo",
		"jwks_uri":                                       op.Issuer + "/jwks",
		"end_session_endpoint":                           op.Issuer + "/logout",
		"scopes_supported":                               []string{"openid", "profile", "email"},
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{"RS256", "ES256"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic"},
		"authorization_response_iss_parameter_supported": true, // RFC 9207 §3
	})
}

func (op *OP) jwks(w http.ResponseWriter, r *http.Request) {
	op.mu.Lock()
	op.jwksCount++
	keys := make([]map[string]any, 0, len(op.keys))
	for _, k := range op.keys {
		keys = append(keys, k.JWK())
	}
	op.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// authorize はユーザーがログインして同意した、という前提で即座に認可コードを返す。
// en: authorize immediately returns an authorization code, on the premise that the user has logged in and consented.
func (op *OP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != op.ClientID || q.Get("response_type") != "code" ||
		!slices.Contains(strings.Fields(q.Get("scope")), "openid") || q.Get("redirect_uri") == "" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	if q.Get("code_challenge") != "" && q.Get("code_challenge_method") != "S256" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	code := random()
	op.mu.Lock()
	op.codes[code] = grant{
		clientID:      q.Get("client_id"),
		redirectURI:   q.Get("redirect_uri"),
		nonce:         q.Get("nonce"),
		codeChallenge: q.Get("code_challenge"),
		authTime:      time.Now(),
	}
	op.mu.Unlock()

	cb, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	v := cb.Query()
	v.Set("code", code)
	if s := q.Get("state"); s != "" {
		v.Set("state", s)
	}
	if !op.OmitIssParam {
		v.Set("iss", op.Issuer) // RFC 9207 §2
	}
	cb.RawQuery = v.Encode()
	http.Redirect(w, r, cb.String(), http.StatusFound)
}

func (op *OP) token(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	id, _ := url.QueryUnescape(user)
	secret, _ := url.QueryUnescape(pass)
	if !ok || id != op.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(op.ClientSecret)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	op.mu.Lock()
	g, found := op.codes[r.PostForm.Get("code")]
	delete(op.codes, r.PostForm.Get("code")) // 認可コードは 1 回限り // en: an authorization code is single-use
	op.mu.Unlock()
	verifier := r.PostForm.Get("code_verifier")
	switch {
	case !found, g.clientID != id, g.redirectURI != r.PostForm.Get("redirect_uri"):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	case g.codeChallenge == "" && verifier != "": // PKCE ダウングレード対策（RFC 9700 §4.8） // en: PKCE downgrade protection (RFC 9700 §4.8)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	case g.codeChallenge != "" && s256(verifier) != g.codeChallenge:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}

	claims := op.IDTokenClaims(g.nonce, g.authTime)
	if op.TamperIDToken != nil {
		op.TamperIDToken(claims)
	}
	idToken := op.SigningKey().Sign(claims)
	at := random()
	op.mu.Lock()
	op.tokens[at] = op.Subject
	op.mu.Unlock()

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": at,
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     idToken,
	})
}

func (op *OP) userinfo(w http.ResponseWriter, r *http.Request) {
	at, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	op.mu.Lock()
	sub, known := op.tokens[at]
	op.mu.Unlock()
	if !ok || !known {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if op.UserInfoSubject != "" {
		sub = op.UserInfoSubject
	}
	body := map[string]any{"sub": sub}
	for k, v := range op.ExtraClaims {
		body[k] = v
	}
	writeJSON(w, http.StatusOK, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func random() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
