// Package webapp は、golang.org/x/oauth2 を使ってサーバーサイドの Web アプリに
// 認可コードフロー + PKCE を組み込む例です。
//
// ライブラリが PKCE やトークンリクエストを肩代わりしてくれる一方で、
// 次の点はアプリ側の責任として残ります。この例はそこを中心に示します。
//
//   - state と code_verifier を「ログインを始めたブラウザ」に紐づけて保存する
//   - コールバックで state と iss を検証する
//   - 1 回使った値を確実に捨てる
//   - 取得したトークンをブラウザに渡さない
//
// en: Package webapp is an example of building the authorization code flow + PKCE into a server-side
// en: web app using golang.org/x/oauth2.
// en:
// en: While the library takes care of PKCE and the token request, the following points
// en: remain the application's responsibility. This example focuses on them.
// en:
// en:   - store state and code_verifier bound to "the browser that started the login"
// en:   - validate state and iss in the callback
// en:   - reliably discard a value after it has been used once
// en:   - do not hand the obtained tokens to the browser
package webapp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// #region config
// NewOAuth2Config は x/oauth2 の設定を作る。
// en: NewOAuth2Config creates the x/oauth2 configuration.
func NewOAuth2Config(authURL, tokenURL, clientID, clientSecret, redirectURL string, scopes []string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
		Scopes:       scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:  authURL,
			TokenURL: tokenURL,
			// 認可サーバーが登録時に指定した方式に合わせて明示する。
			// AutoDetect だと失敗時に別方式で再送するため、挙動が読みにくくなる。
			// en: Set this explicitly to match the method the authorization server specified at registration.
			// en: With AutoDetect, a failure causes a retry with a different method, which makes the behavior hard to follow.
			AuthStyle: oauth2.AuthStyleInHeader,
		},
	}
}

// #endregion config

// #region pending
// pendingLogin はログイン開始〜コールバックの間だけサーバー側に保持する値。
// ブラウザには推測不能なランダム ID だけを Cookie で渡す。
// en: pendingLogin is the value the server holds only between the start of the login and the callback.
// en: Only an unguessable random ID is passed to the browser, in a cookie.
type pendingLogin struct {
	state     string
	verifier  string
	expiresAt time.Time
}

// #endregion pending

// App は OAuth クライアントとして動く Web アプリ。
// en: App is a web app that acts as an OAuth client.
type App struct {
	OAuth2 *oauth2.Config
	// Issuer は認可サーバーの issuer 識別子。認可サーバーが RFC 9207 の iss
	// パラメータを返す場合に照合する。空なら照合しない。
	// en: Issuer is the issuer identifier of the authorization server. It is checked when the authorization
	// en: server returns the iss parameter of RFC 9207. If empty, it is not checked.
	Issuer string
	// OnLogin はトークン取得後に呼ばれる。アプリのセッションを作る処理を書く。
	// en: OnLogin is called after the tokens are obtained. Write the code that creates the app's session here.
	OnLogin func(w http.ResponseWriter, r *http.Request, tok *oauth2.Token)
	// SecureCookie は本番（HTTPS）では必ず true にする。
	// en: SecureCookie MUST be true in production (HTTPS).
	SecureCookie bool

	mu      sync.Mutex
	pending map[string]pendingLogin
	now     func() time.Time
}

const pendingCookie = "__Host-oauth_tx"

func (a *App) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *App) cookieName() string {
	// __Host- 接頭辞は Secure 属性と Path=/ を強制するので、HTTP の開発環境では使えない
	// en: The __Host- prefix enforces the Secure attribute and Path=/, so it cannot be used in an HTTP development environment
	if a.SecureCookie {
		return pendingCookie
	}
	return "oauth_tx"
}

// #region login
// Login はログインを開始し、ブラウザを認可エンドポイントへリダイレクトする。
// en: Login starts the login and redirects the browser to the authorization endpoint.
func (a *App) Login(w http.ResponseWriter, r *http.Request) {
	state := oauth2.GenerateVerifier() // 32 バイトの乱数を base64url 化した値。state にも流用できる // en: a base64url-encoded 32-byte random value. It can also be reused as the state
	verifier := oauth2.GenerateVerifier()
	id := randomID()

	a.mu.Lock()
	if a.pending == nil {
		a.pending = map[string]pendingLogin{}
	}
	a.pending[id] = pendingLogin{state: state, verifier: verifier, expiresAt: a.clock().Add(10 * time.Minute)}
	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(),
		Value:    id,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   a.SecureCookie,
		// 認可サーバーからのトップレベルのリダイレクト（GET）で Cookie が送られる必要があるので Lax
		// en: Lax, because the cookie must be sent on a top-level redirect (GET) from the authorization server
		SameSite: http.SameSiteLaxMode,
	})

	url := a.OAuth2.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, url, http.StatusFound)
}

// #endregion login

// #region callback
// Callback はリダイレクト URI のハンドラ。
// en: Callback is the handler for the redirect URI.
func (a *App) Callback(w http.ResponseWriter, r *http.Request) {
	// 1. ログインを始めたブラウザの保留中トランザクションを取り出し、即座に消す（1 回限り）
	// en: 1. Take out the pending transaction of the browser that started the login, and delete it immediately (one-time use)
	c, err := r.Cookie(a.cookieName())
	if err != nil {
		http.Error(w, "login session not found", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(), Path: "/", MaxAge: -1, Secure: a.SecureCookie, HttpOnly: true})
	a.mu.Lock()
	p, ok := a.pending[c.Value]
	delete(a.pending, c.Value)
	a.mu.Unlock()
	if !ok || a.clock().After(p.expiresAt) {
		http.Error(w, "login session expired", http.StatusBadRequest)
		return
	}

	q := r.URL.Query()
	// 2. iss の検証（RFC 9207）。x/oauth2 はこれを行わないのでアプリ側で確認する
	// iss が複数付いていたら、どれを信じるべきか分からないので拒否する
	// en: 2. Validate iss (RFC 9207). x/oauth2 does not do this, so the app checks it
	// en: If multiple iss values are present, reject, because it is not clear which one to trust
	if a.Issuer != "" && (len(q["iss"]) != 1 || q.Get("iss") != a.Issuer) {
		http.Error(w, "issuer mismatch", http.StatusBadRequest)
		return
	}
	// 3. state の検証
	// en: 3. Validate state
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(p.state)) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	// 4. エラーレスポンス（ユーザーが同意を拒否した場合など）
	// en: 4. Error response (for example, when the user denied consent)
	if e := q.Get("error"); e != "" {
		slog.Info("authorization failed", "error", e, "description", q.Get("error_description"))
		http.Error(w, "authorization failed", http.StatusForbidden)
		return
	}

	// 5. コードをトークンに交換。code_verifier は VerifierOption で渡す
	// en: 5. Exchange the code for tokens. code_verifier is passed with VerifierOption
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	tok, err := a.OAuth2.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(p.verifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			slog.Warn("token request failed", "error", re.ErrorCode, "status", re.Response.StatusCode)
		}
		http.Error(w, "token request failed", http.StatusBadGateway)
		return
	}

	// 6. トークンはサーバー側で保持し、ブラウザにはアプリ自身のセッションだけを渡す
	// en: 6. Keep the tokens on the server side, and give the browser only the app's own session
	a.OnLogin(w, r, tok)
}

// #endregion callback

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
