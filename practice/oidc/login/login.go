// Package login は、github.com/coreos/go-oidc/v3 と golang.org/x/oauth2 を使って、
// サーバーサイドの Go Web アプリに OpenID Connect の「ログイン」を組み込む例です。
//
// ライブラリが Discovery・ID トークンの署名と基本クレームの検証・トークンリクエストを
// 肩代わりしてくれる一方で、次の点はアプリ側の責任として残ります。この例はそこを中心に示します。
//
//   - state・nonce・code_verifier を「ログインを始めたブラウザ」に紐づけて保存する
//   - ID トークンの nonce を検証する（go-oidc は nonce を検証しない）
//   - UserInfo レスポンスの sub が ID トークンの sub と一致することを確認する
//   - ユーザーを (iss, sub) の組で識別する（メールアドレスで識別しない）
//   - アプリ自身のセッションを作り、ログアウトで確実に消す
//
// en: Package login is an example of building OpenID Connect "login" into a server-side Go web app
// en: using github.com/coreos/go-oidc/v3 and golang.org/x/oauth2.
// en:
// en: While the library takes care of Discovery, ID token signature and basic claim validation, and the token request,
// en: the following points remain the application's responsibility. This example focuses on them.
// en:
// en:   - store state, nonce, and code_verifier bound to "the browser that started the login"
// en:   - validate the nonce of the ID token (go-oidc does not validate the nonce)
// en:   - confirm that the sub in the UserInfo response matches the sub in the ID token
// en:   - identify the user by the pair (iss, sub) (not by email address)
// en:   - create the app's own session and reliably delete it on logout
package login

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config はアプリの静的な設定。
// en: Config is the static configuration of the app.
type Config struct {
	// Issuer は使う OP の issuer 識別子（例: "https://accounts.example.com"）。
	// en: Issuer is the issuer identifier of the OP to use (example: "https://accounts.example.com").
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL は OP に登録したリダイレクト URI（例: "https://app.example/callback"）。
	// en: RedirectURL is the redirect URI registered with the OP (example: "https://app.example/callback").
	RedirectURL string
	// PostLogoutRedirectURL は OP でのログアウト後に戻る先。OP に登録しておく。
	// en: PostLogoutRedirectURL is where to return after logging out at the OP. Register it with the OP.
	PostLogoutRedirectURL string
	// HTTPClient は OP との通信に使う。nil なら http.DefaultClient。
	// en: HTTPClient is used for communication with the OP. If nil, http.DefaultClient.
	HTTPClient *http.Client
	// SecureCookie は本番（HTTPS）では必ず true にする。
	// en: SecureCookie MUST be true in production (HTTPS).
	SecureCookie bool
}

// App は OpenID Connect の RP として動く Web アプリ。
// en: App is a web app that acts as an OpenID Connect RP.
type App struct {
	cfg                Config
	provider           *oidc.Provider
	oauth2             *oauth2.Config
	verifier           *oidc.IDTokenVerifier
	endSessionEndpoint string
	issParamSupported  bool

	Users *UserStore

	mu       sync.Mutex
	pending  map[string]pendingLogin
	sessions map[string]*Session
	now      func() time.Time
}

// #region setup
// New は Discovery で OP の設定を取得し、アプリを初期化する。
// en: New fetches the OP's configuration by Discovery and initializes the app.
func New(ctx context.Context, cfg Config) (*App, error) {
	ctx = withClient(ctx, cfg.HTTPClient)

	// Discovery（/.well-known/openid-configuration）を取得する。
	// go-oidc は、メタデータの issuer が cfg.Issuer と完全一致しなければ
	// *oidc.IssuerMismatchError を返す（OIDC Discovery §4.3）。
	// en: Fetch Discovery (/.well-known/openid-configuration).
	// en: go-oidc returns *oidc.IssuerMismatchError unless the issuer in the metadata
	// en: exactly matches cfg.Issuer (OIDC Discovery §4.3).
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	// go-oidc が直接は公開していないメタデータは Claims で読む
	// en: Read the metadata that go-oidc does not expose directly with Claims
	var md struct {
		EndSessionEndpoint string `json:"end_session_endpoint"` // RP-Initiated Logout 1.0
		// OP が認可レスポンスに iss パラメータを付けるか（RFC 9207 §3）
		// en: Whether the OP adds the iss parameter to the authorization response (RFC 9207 §3)
		IssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
	}
	if err := provider.Claims(&md); err != nil {
		return nil, err
	}

	endpoint := provider.Endpoint()
	// クライアント認証方式は OP に登録したものに合わせて明示する
	// en: Set the client authentication method explicitly to match what is registered with the OP
	endpoint.AuthStyle = oauth2.AuthStyleInHeader

	return &App{
		cfg:      cfg,
		provider: provider,
		oauth2: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     endpoint,
			// openid は必須（OIDC Core §3.1.2.1）。profile と email はプロフィール情報の要求
			// en: openid is REQUIRED (OIDC Core §3.1.2.1). profile and email request profile information
			Scopes: []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail},
		},
		// ClientID を指定すると、aud に client_id が含まれるかを確認する。
		// 署名アルゴリズムは Discovery の id_token_signing_alg_values_supported から決まる。
		// en: When ClientID is specified, it checks that aud contains the client_id.
		// en: The signature algorithms are determined from id_token_signing_alg_values_supported in Discovery.
		verifier:           provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		endSessionEndpoint: md.EndSessionEndpoint,
		issParamSupported:  md.IssParameterSupported,
		Users:              NewUserStore(),
		pending:            map[string]pendingLogin{},
		sessions:           map[string]*Session{},
	}, nil
}

// #endregion setup

// withClient は go-oidc と x/oauth2 が使う HTTP クライアントを context に載せる。
// oidc.ClientContext は x/oauth2 と同じ context キーを使うので、両方に効く。
// en: withClient puts the HTTP client used by go-oidc and x/oauth2 into the context.
// en: oidc.ClientContext uses the same context key as x/oauth2, so it takes effect for both.
func withClient(ctx context.Context, hc *http.Client) context.Context {
	if hc == nil {
		return ctx
	}
	return oidc.ClientContext(ctx, hc)
}

func (a *App) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// #region pending
// pendingLogin はログイン開始〜コールバックの間だけサーバー側に保持する値。
// ブラウザには推測不能なランダム ID だけを Cookie で渡す。
// en: pendingLogin is the value the server holds only between the start of the login and the callback.
// en: Only an unguessable random ID is passed to the browser, in a cookie.
type pendingLogin struct {
	state     string // CSRF 対策（RFC 6749 §10.12） // en: CSRF protection (RFC 6749 §10.12)
	nonce     string // ID トークンをこのログイン試行に結びつける（OIDC Core §3.1.2.1） // en: binds the ID token to this login attempt (OIDC Core §3.1.2.1)
	verifier  string // PKCE の code_verifier（RFC 7636） // en: PKCE code_verifier (RFC 7636)
	expiresAt time.Time
}

// #endregion pending

// #region login
// Login はログインを開始し、ブラウザを OP の認可エンドポイントへリダイレクトする。
// en: Login starts the login and redirects the browser to the OP's authorization endpoint.
func (a *App) Login(w http.ResponseWriter, r *http.Request) {
	p := pendingLogin{
		state:     randomString(),
		nonce:     randomString(), // 32 バイトの暗号論的乱数。ログイン試行ごとに作り直す // en: 32 bytes of cryptographic randomness. Create a new one for every login attempt
		verifier:  oauth2.GenerateVerifier(),
		expiresAt: a.clock().Add(10 * time.Minute),
	}
	id := randomString()
	a.mu.Lock()
	a.pending[id] = p
	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName("oidc_tx"),
		Value:    id,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   a.cfg.SecureCookie,
		SameSite: http.SameSiteLaxMode, // OP からのトップレベルの GET リダイレクトで送られる必要がある // en: must be sent on a top-level GET redirect from the OP
	})

	authURL := a.oauth2.AuthCodeURL(p.state,
		oidc.Nonce(p.nonce), // nonce パラメータを付けるだけ。検証はコールバックでアプリが行う // en: only adds the nonce parameter. The app validates it in the callback
		oauth2.S256ChallengeOption(p.verifier),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// #endregion login

// #region callback
// Callback はリダイレクト URI のハンドラ。
// en: Callback is the handler for the redirect URI.
func (a *App) Callback(w http.ResponseWriter, r *http.Request) {
	// 1. 保留中のログイン試行を取り出し、即座に消す（1 回限り）
	// en: 1. Take out the pending login attempt and delete it immediately (one-time use)
	p, ok := a.takePending(w, r)
	if !ok {
		http.Error(w, "login session expired", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	// 2. iss パラメータを照合する（RFC 9207 §2.4）。OP がメタデータで iss パラメータへの
	//    対応を宣言しているなら、iss のないレスポンスも拒否する（MUST）
	// en: 2. Check the iss parameter (RFC 9207 §2.4). If the OP declares support for the iss parameter
	// en:    in its metadata, also reject a response without iss (MUST)
	if q.Has("iss") || a.issParamSupported {
		if q.Get("iss") != a.cfg.Issuer {
			http.Error(w, "issuer mismatch", http.StatusBadRequest)
			return
		}
	}
	// 3. state を照合する
	// en: 3. Check state
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(p.state)) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	// 4. エラーレスポンス（ユーザーがログインや同意を拒否した場合など）
	// en: 4. Error response (for example, when the user denied login or consent)
	if e := q.Get("error"); e != "" {
		slog.Info("authentication failed", "error", e, "description", q.Get("error_description"))
		http.Error(w, "login failed", http.StatusForbidden)
		return
	}

	ctx, cancel := context.WithTimeout(withClient(r.Context(), a.cfg.HTTPClient), 10*time.Second)
	defer cancel()

	// 5. 認可コードをトークンに交換する（PKCE の code_verifier を付ける）
	// en: 5. Exchange the authorization code for tokens (with the PKCE code_verifier)
	tok, err := a.oauth2.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(p.verifier))
	if err != nil {
		slog.Warn("token request failed", "err", err)
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}

	// 6. ID トークンを検証する（署名・iss・aud・exp は go-oidc、nonce と aud の追加確認はアプリ）
	// en: 6. Validate the ID token (signature, iss, aud, and exp by go-oidc; the nonce and the additional aud check by the app)
	idToken, rawIDToken, err := a.verifyIDToken(ctx, tok, p.nonce)
	if err != nil {
		slog.Warn("invalid ID token", "err", err)
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}

	// 7. プロフィールを UserInfo エンドポイントから取得する（sub の一致を確認する）
	// en: 7. Fetch the profile from the UserInfo endpoint (confirm that sub matches)
	profile, err := a.fetchProfile(ctx, tok, idToken.Subject)
	if err != nil {
		slog.Warn("userinfo failed", "err", err)
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}

	// 8. (iss, sub) でユーザーを特定し、アプリのセッションを作る
	// en: 8. Identify the user by (iss, sub) and create the app's session
	user := a.Users.FindOrCreate(a.cfg.Issuer, idToken.Subject, profile)
	a.startSession(w, user, rawIDToken)
	http.Redirect(w, r, "/", http.StatusFound)
}

// #endregion callback

// #region verify
// verifyIDToken はトークンレスポンスの ID トークンを検証する（OIDC Core §3.1.3.5, §3.1.3.7）。
// en: verifyIDToken validates the ID token in the token response (OIDC Core §3.1.3.5, §3.1.3.7).
func (a *App) verifyIDToken(ctx context.Context, tok *oauth2.Token, wantNonce string) (*oidc.IDToken, string, error) {
	// ID トークンはトークンレスポンスの id_token パラメータ（OIDC Core §3.1.3.3）
	// en: The ID token is the id_token parameter of the token response (OIDC Core §3.1.3.3)
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, "", errors.New("token response has no id_token")
	}
	// go-oidc が確認するもの: 署名（Discovery の jwks_uri の鍵、許可したアルゴリズム）、
	// iss の完全一致、aud に client_id が含まれること、exp（と nbf）。
	// en: What go-oidc checks: the signature (the keys at jwks_uri in Discovery, the allowed algorithms),
	// en: exact match of iss, that aud contains the client_id, and exp (and nbf).
	idToken, err := a.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, "", err
	}
	// go-oidc は aud に client_id が「含まれる」ことだけを確認する。信頼していない受け取り手が
	// 含まれていれば拒否しなければならない（MUST、OIDC Core §3.1.3.7 の手順 3）。
	// このアプリは自分以外の受け取り手を信頼しないので、aud はすべて自分の client_id であることを要求する。
	// en: go-oidc only checks that aud "contains" the client_id. If an untrusted audience
	// en: is included, the token MUST be rejected (OIDC Core §3.1.3.7, step 3).
	// en: This app does not trust any audience other than itself, so it requires that aud be only its own client_id.
	for _, aud := range idToken.Audience {
		if aud != a.cfg.ClientID {
			return nil, "", fmt.Errorf("untrusted audience %q", aud)
		}
	}
	// go-oidc は nonce を検証しない（Verify のドキュメントに明記されている）。
	// 送った nonce と一致することをアプリが確認する（MUST、OIDC Core §3.1.3.7 の手順 11）。
	// en: go-oidc does not validate the nonce (this is stated in the documentation of Verify).
	// en: The app MUST confirm that it matches the nonce that was sent (OIDC Core §3.1.3.7, step 11).
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(wantNonce)) != 1 {
		return nil, "", errors.New("nonce mismatch")
	}
	// at_hash があれば、受け取ったアクセストークンと対応しているか確認できる（MAY、§3.1.3.8）
	// en: If there is at_hash, you can check that it corresponds to the received access token (MAY, §3.1.3.8)
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(tok.AccessToken); err != nil {
			return nil, "", err
		}
	}
	return idToken, rawIDToken, nil
}

// #endregion verify

// Profile はアプリが表示に使うユーザー情報。識別には使わない。
// en: Profile is the user information the app uses for display. It is not used for identification.
type Profile struct {
	Name          string `json:"name"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

// #region userinfo
// fetchProfile は UserInfo エンドポイントからプロフィールを取得する（OIDC Core §5.3）。
//
// 認可コードフローでは、profile・email スコープで要求したクレームは
// UserInfo エンドポイントから返る（OIDC Core §5.4）。
// en: fetchProfile fetches the profile from the UserInfo endpoint (OIDC Core §5.3).
// en:
// en: In the authorization code flow, the claims requested with the profile and email scopes
// en: are returned from the UserInfo endpoint (OIDC Core §5.4).
func (a *App) fetchProfile(ctx context.Context, tok *oauth2.Token, idTokenSubject string) (Profile, error) {
	ui, err := a.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil {
		return Profile{}, err
	}
	// UserInfo レスポンスの sub は、ID トークンの sub と完全一致しなければならない。
	// 一致しなければ、レスポンスの値を使ってはいけない（MUST、OIDC Core §5.3.2）。
	// go-oidc はこの確認をしないので、アプリ側で行う。
	// en: The sub in the UserInfo response MUST exactly match the sub in the ID token.
	// en: If they do not match, the values in the response MUST NOT be used (OIDC Core §5.3.2).
	// en: go-oidc does not perform this check, so the app does it.
	if ui.Subject != idTokenSubject {
		return Profile{}, fmt.Errorf("userinfo sub %q does not match ID token sub", ui.Subject)
	}
	var p Profile
	if err := ui.Claims(&p); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// #endregion userinfo

func (a *App) takePending(w http.ResponseWriter, r *http.Request) (pendingLogin, bool) {
	c, err := r.Cookie(a.cookieName("oidc_tx"))
	if err != nil {
		return pendingLogin{}, false
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookieName("oidc_tx"), Path: "/", MaxAge: -1, Secure: a.cfg.SecureCookie, HttpOnly: true})
	a.mu.Lock()
	p, ok := a.pending[c.Value]
	delete(a.pending, c.Value)
	a.mu.Unlock()
	if !ok || a.clock().After(p.expiresAt) {
		return pendingLogin{}, false
	}
	return p, true
}

// cookieName は本番（HTTPS）では __Host- 接頭辞を付ける。
// __Host- は Secure 属性と Path=/ を強制するので、HTTP の開発環境では使えない。
// en: cookieName adds the __Host- prefix in production (HTTPS).
// en: __Host- enforces the Secure attribute and Path=/, so it cannot be used in an HTTP development environment.
func (a *App) cookieName(base string) string {
	if a.cfg.SecureCookie {
		return "__Host-" + base
	}
	return base
}

func randomString() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// logoutURL は RP-Initiated Logout 1.0 のログアウトリクエストの URL を組み立てる。
// en: logoutURL builds the URL of the logout request of RP-Initiated Logout 1.0.
func (a *App) logoutURL(rawIDToken string) (string, error) {
	u, err := url.Parse(a.endSessionEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("id_token_hint", rawIDToken) // 推奨（RECOMMENDED）。どのユーザーのログアウトかを OP に伝える // en: RECOMMENDED. Tells the OP which user is logging out
	q.Set("client_id", a.cfg.ClientID)
	if a.cfg.PostLogoutRedirectURL != "" {
		q.Set("post_logout_redirect_uri", a.cfg.PostLogoutRedirectURL) // OP に事前登録した値と完全一致が必要 // en: must exactly match a value registered with the OP in advance
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
