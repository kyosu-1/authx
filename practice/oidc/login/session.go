package login

import (
	"fmt"
	"html"
	"net/http"
	"sync"
	"time"
)

// #region users
// User はアプリ側のユーザー。
// en: User is a user on the app side.
type User struct {
	ID      string // アプリ内の ID // en: ID within the app
	Issuer  string // どの OP のユーザーか // en: which OP the user belongs to
	Subject string // その OP 内での識別子（sub） // en: identifier within that OP (sub)
	Profile Profile
}

// userKey はユーザーを識別するキー。
// iss と sub の組だけが、ユーザーの安定した一意な識別子として使える（OIDC Core §5.7）。
// email・preferred_username・name などを識別子にしてはいけない（MUST NOT）。
// en: userKey is the key that identifies a user.
// en: Only the pair of iss and sub can be used as a stable, unique identifier of the user (OIDC Core §5.7).
// en: email, preferred_username, name, and the like MUST NOT be used as identifiers.
type userKey struct{ issuer, subject string }

// UserStore は (iss, sub) → User の対応を保持する。本番ではデータベースに置き換える
// （(iss, sub) の組に UNIQUE 制約を付ける）。
// en: UserStore holds the mapping (iss, sub) -> User. In production, replace it with a database
// en: (with a UNIQUE constraint on the pair (iss, sub)).
type UserStore struct {
	mu     sync.Mutex
	byKey  map[userKey]*User
	nextID int
}

func NewUserStore() *UserStore { return &UserStore{byKey: map[userKey]*User{}} }

// FindOrCreate は (iss, sub) でユーザーを探し、いなければ作る。
// プロフィール（メールアドレスなど）は変わりうるので、ログインのたびに更新する。
// en: FindOrCreate looks up the user by (iss, sub) and creates one if absent.
// en: The profile (email address, etc.) can change, so it is updated at every login.
func (s *UserStore) FindOrCreate(issuer, subject string, p Profile) *User {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := userKey{issuer, subject}
	u, ok := s.byKey[k]
	if !ok {
		s.nextID++
		u = &User{ID: fmt.Sprintf("user-%d", s.nextID), Issuer: issuer, Subject: subject}
		s.byKey[k] = u
	}
	u.Profile = p
	return u
}

// #endregion users

// Session はアプリ自身のログインセッション。
// en: Session is the app's own login session.
type Session struct {
	User      *User
	IDToken   string // ログアウト時の id_token_hint に使う // en: used as id_token_hint at logout
	ExpiresAt time.Time
}

// #region session
// startSession はログインに成功したブラウザに、新しいセッション ID を発行する。
// ログイン前の Cookie を使い回さない（セッション固定攻撃の対策）。
// en: startSession issues a new session ID to the browser that logged in successfully.
// en: Do not reuse the cookie from before login (a defense against session fixation).
func (a *App) startSession(w http.ResponseWriter, u *User, rawIDToken string) {
	id := randomString()
	a.mu.Lock()
	a.sessions[id] = &Session{User: u, IDToken: rawIDToken, ExpiresAt: a.clock().Add(8 * time.Hour)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName("session"),
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.cfg.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// #endregion session

func (a *App) currentSession(r *http.Request) (string, *Session) {
	c, err := r.Cookie(a.cookieName("session"))
	if err != nil {
		return "", nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok || a.clock().After(s.ExpiresAt) {
		delete(a.sessions, c.Value)
		return "", nil
	}
	return c.Value, s
}

// Home はログイン中のユーザーを表示する。
// en: Home shows the logged-in user.
func (a *App) Home(w http.ResponseWriter, r *http.Request) {
	_, s := a.currentSession(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if s == nil {
		fmt.Fprint(w, `<a href="/login">Log in</a>`)
		return
	}
	fmt.Fprintf(w, `<p>Logged in as %s (%s)</p>
<form method="post" action="/logout"><button>Log out</button></form>`,
		html.EscapeString(s.User.Profile.Name), html.EscapeString(s.User.ID))
}

// #region logout
// Logout はアプリのセッションを消し、OP にもログアウトを依頼する（RP-Initiated Logout 1.0）。
//
// GET で受け付けると、他サイトに埋め込まれた画像などから勝手にログアウトさせられるので POST に限る。
// en: Logout deletes the app's session and also asks the OP to log out (RP-Initiated Logout 1.0).
// en:
// en: Accepting GET would let an image embedded on another site log the user out, so it is limited to POST.
func (a *App) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// 1. まずアプリ自身のセッションを消す。OP からの通知が届かなくても、この RP からは確実にログアウトする
	// en: 1. First delete the app's own session. Even if the notification from the OP does not arrive, the user is reliably logged out of this RP
	id, s := a.currentSession(r)
	if s == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	a.mu.Lock()
	delete(a.sessions, id)
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: a.cookieName("session"), Path: "/", MaxAge: -1, Secure: a.cfg.SecureCookie, HttpOnly: true})

	// 2. OP が RP-Initiated Logout に対応していれば、ブラウザを OP のログアウトエンドポイントへ送る
	// en: 2. If the OP supports RP-Initiated Logout, send the browser to the OP's logout endpoint
	if a.endSessionEndpoint == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	u, err := a.logoutURL(s.IDToken)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
}

// #endregion logout

// Handler はアプリのルーティングを返す。
// en: Handler returns the routing of the app.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.Home)
	mux.HandleFunc("GET /login", a.Login)
	mux.HandleFunc("GET /callback", a.Callback)
	mux.HandleFunc("/logout", a.Logout)
	return mux
}
