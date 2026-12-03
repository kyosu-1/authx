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
type Config struct {
	// Issuer は使う OP の issuer 識別子（例: "https://accounts.example.com"）。
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL は OP に登録したリダイレクト URI（例: "https://app.example/callback"）。
	RedirectURL string
	// PostLogoutRedirectURL は OP でのログアウト後に戻る先。OP に登録しておく。
	PostLogoutRedirectURL string
	// HTTPClient は OP との通信に使う。nil なら http.DefaultClient。
	HTTPClient *http.Client
	// SecureCookie は本番（HTTPS）では必ず true にする。
	SecureCookie bool
}

// App は OpenID Connect の RP として動く Web アプリ。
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
func New(ctx context.Context, cfg Config) (*App, error) {
	ctx = withClient(ctx, cfg.HTTPClient)

	// Discovery（/.well-known/openid-configuration）を取得する。
	// go-oidc は、メタデータの issuer が cfg.Issuer と完全一致しなければ
	// *oidc.IssuerMismatchError を返す（OIDC Discovery §4.3）。
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	// go-oidc が直接は公開していないメタデータは Claims で読む
	var md struct {
		EndSessionEndpoint string `json:"end_session_endpoint"` // RP-Initiated Logout 1.0
		// OP が認可レスポンスに iss パラメータを付けるか（RFC 9207 §3）
		IssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
	}
	if err := provider.Claims(&md); err != nil {
		return nil, err
	}

	endpoint := provider.Endpoint()
	// クライアント認証方式は OP に登録したものに合わせて明示する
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
			Scopes: []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail},
		},
		// ClientID を指定すると、aud に client_id が含まれるかを確認する。
		// 署名アルゴリズムは Discovery の id_token_signing_alg_values_supported から決まる。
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
type pendingLogin struct {
	state     string // CSRF 対策（RFC 6749 §10.12）
	nonce     string // ID トークンをこのログイン試行に結びつける（OIDC Core §3.1.2.1）
	verifier  string // PKCE の code_verifier（RFC 7636）
	expiresAt time.Time
}

// #endregion pending

// #region login
// Login はログインを開始し、ブラウザを OP の認可エンドポイントへリダイレクトする。
func (a *App) Login(w http.ResponseWriter, r *http.Request) {
	p := pendingLogin{
		state:     randomString(),
		nonce:     randomString(), // 32 バイトの暗号論的乱数。ログイン試行ごとに作り直す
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
		SameSite: http.SameSiteLaxMode, // OP からのトップレベルの GET リダイレクトで送られる必要がある
	})

	authURL := a.oauth2.AuthCodeURL(p.state,
		oidc.Nonce(p.nonce), // nonce パラメータを付けるだけ。検証はコールバックでアプリが行う
		oauth2.S256ChallengeOption(p.verifier),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// #endregion login

// #region callback
// Callback はリダイレクト URI のハンドラ。
func (a *App) Callback(w http.ResponseWriter, r *http.Request) {
	// 1. 保留中のログイン試行を取り出し、即座に消す（1 回限り）
	p, ok := a.takePending(w, r)
	if !ok {
		http.Error(w, "login session expired", http.StatusBadRequest)
		return
	}
	q := r.URL.Query()
	// 2. iss パラメータを照合する（RFC 9207 §2.4）。OP がメタデータで iss パラメータへの
	//    対応を宣言しているなら、iss のないレスポンスも拒否する（MUST）
	if q.Has("iss") || a.issParamSupported {
		if q.Get("iss") != a.cfg.Issuer {
			http.Error(w, "issuer mismatch", http.StatusBadRequest)
			return
		}
	}
	// 3. state を照合する
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(p.state)) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	// 4. エラーレスポンス（ユーザーがログインや同意を拒否した場合など）
	if e := q.Get("error"); e != "" {
		slog.Info("authentication failed", "error", e, "description", q.Get("error_description"))
		http.Error(w, "login failed", http.StatusForbidden)
		return
	}

	ctx, cancel := context.WithTimeout(withClient(r.Context(), a.cfg.HTTPClient), 10*time.Second)
	defer cancel()

	// 5. 認可コードをトークンに交換する（PKCE の code_verifier を付ける）
	tok, err := a.oauth2.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(p.verifier))
	if err != nil {
		slog.Warn("token request failed", "err", err)
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}

	// 6. ID トークンを検証する（署名・iss・aud・exp は go-oidc、nonce と aud の追加確認はアプリ）
	idToken, rawIDToken, err := a.verifyIDToken(ctx, tok, p.nonce)
	if err != nil {
		slog.Warn("invalid ID token", "err", err)
		http.Error(w, "login failed", http.StatusUnauthorized)
		return
	}

	// 7. プロフィールを UserInfo エンドポイントから取得する（sub の一致を確認する）
	profile, err := a.fetchProfile(ctx, tok, idToken.Subject)
	if err != nil {
		slog.Warn("userinfo failed", "err", err)
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}

	// 8. (iss, sub) でユーザーを特定し、アプリのセッションを作る
	user := a.Users.FindOrCreate(a.cfg.Issuer, idToken.Subject, profile)
	a.startSession(w, user, rawIDToken)
	http.Redirect(w, r, "/", http.StatusFound)
}

// #endregion callback

// #region verify
// verifyIDToken はトークンレスポンスの ID トークンを検証する（OIDC Core §3.1.3.5, §3.1.3.7）。
func (a *App) verifyIDToken(ctx context.Context, tok *oauth2.Token, wantNonce string) (*oidc.IDToken, string, error) {
	// ID トークンはトークンレスポンスの id_token パラメータ（OIDC Core §3.1.3.3）
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, "", errors.New("token response has no id_token")
	}
	// go-oidc が確認するもの: 署名（Discovery の jwks_uri の鍵、許可したアルゴリズム）、
	// iss の完全一致、aud に client_id が含まれること、exp（と nbf）。
	idToken, err := a.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, "", err
	}
	// go-oidc は aud に client_id が「含まれる」ことだけを確認する。信頼していない受け取り手が
	// 含まれていれば拒否しなければならない（MUST、OIDC Core §3.1.3.7 の手順 3）。
	// このアプリは自分以外の受け取り手を信頼しないので、aud はすべて自分の client_id であることを要求する。
	for _, aud := range idToken.Audience {
		if aud != a.cfg.ClientID {
			return nil, "", fmt.Errorf("untrusted audience %q", aud)
		}
	}
	// go-oidc は nonce を検証しない（Verify のドキュメントに明記されている）。
	// 送った nonce と一致することをアプリが確認する（MUST、OIDC Core §3.1.3.7 の手順 11）。
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(wantNonce)) != 1 {
		return nil, "", errors.New("nonce mismatch")
	}
	// at_hash があれば、受け取ったアクセストークンと対応しているか確認できる（MAY、§3.1.3.8）
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(tok.AccessToken); err != nil {
			return nil, "", err
		}
	}
	return idToken, rawIDToken, nil
}

// #endregion verify

// Profile はアプリが表示に使うユーザー情報。識別には使わない。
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
func (a *App) fetchProfile(ctx context.Context, tok *oauth2.Token, idTokenSubject string) (Profile, error) {
	ui, err := a.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil {
		return Profile{}, err
	}
	// UserInfo レスポンスの sub は、ID トークンの sub と完全一致しなければならない。
	// 一致しなければ、レスポンスの値を使ってはいけない（MUST、OIDC Core §5.3.2）。
	// go-oidc はこの確認をしないので、アプリ側で行う。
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
func (a *App) logoutURL(rawIDToken string) (string, error) {
	u, err := url.Parse(a.endSessionEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("id_token_hint", rawIDToken) // 推奨（RECOMMENDED）。どのユーザーのログアウトかを OP に伝える
	q.Set("client_id", a.cfg.ClientID)
	if a.cfg.PostLogoutRedirectURL != "" {
		q.Set("post_logout_redirect_uri", a.cfg.PostLogoutRedirectURL) // OP に事前登録した値と完全一致が必要
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
