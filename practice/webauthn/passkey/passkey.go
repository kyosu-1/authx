// Package passkey は、github.com/go-webauthn/webauthn を使って Go の Web アプリに
// パスキー（discoverable credential）でのサインアップ・ログインを組み込む例です。
//
// ライブラリは WebAuthn §7.1 / §7.2 の検証手順の大部分を引き受けてくれますが、
// 次の点はアプリ側の責任として残ります。この例はそこを中心に示します。
//
//   - ユーザーハンドル（user.id）を個人情報を含まないランダムな値にする
//   - challenge を含むセッションデータをサーバー側に保存し、1 回だけ使う
//   - 同じ credential ID が別のユーザーにすでに登録されていないか確かめる（§7.1 手順 26）
//   - 認証のたびに署名カウンタやバックアップ状態をデータベースに書き戻す（§7.2 手順 24）
//   - 署名カウンタの異常（クローンの兆候）をどう扱うか決める（§7.2 手順 22）
//
// en: Package passkey is an example of building sign-up and login with passkeys (discoverable credentials)
// en: into a Go web app using github.com/go-webauthn/webauthn.
// en:
// en: The library takes care of most of the verification procedures of WebAuthn §7.1 / §7.2,
// en: but the following points remain the application's responsibility. This example focuses on them.
// en:
// en:   - make the user handle (user.id) a random value that contains no personal information
// en:   - store the session data that contains the challenge on the server side, and use it only once
// en:   - check that the same credential ID is not already registered to another user (§7.1 step 26)
// en:   - write the signature counter and backup state back to the database on every authentication (§7.2 step 24)
// en:   - decide how to handle a signature counter anomaly (a sign of a cloned authenticator) (§7.2 step 22)
package passkey

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// #region config
// NewWebAuthn は go-webauthn の設定を作る。
//
//   - rpID: RP ID。通常はサイトのドメイン（例: "example.com"）。スキームやポートは含めない
//   - origins: 受け入れるオリジンの完全なリスト（例: "https://example.com"）
//
// en: NewWebAuthn creates the go-webauthn configuration.
// en:
// en:   - rpID: the RP ID. Normally the site's domain (example: "example.com"). Do not include the scheme or port
// en:   - origins: the complete list of accepted origins (example: "https://example.com")
func NewWebAuthn(rpID, rpDisplayName string, origins []string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpDisplayName, // rp.name。§5.4 で非推奨だが必須のメンバーなので設定する // en: rp.name. It is deprecated in §5.4 but is a required member, so it is set
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			// パスキーとして使うので discoverable credential を必須にする（§5.4.6）
			// en: Because passkeys are used, make a discoverable credential required (§5.4.6)
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			// "preferred" は仕様の既定値。UV を必須にするとユーザー検証に対応しない認証器が使えなくなる
			// en: "preferred" is the default in the specification. Requiring UV would make authenticators that do not support user verification unusable
			UserVerification: protocol.VerificationPreferred,
		},
		// timeout はブラウザへのヒント。§15.1 の推奨範囲は 5〜10 分。
		// §13.4.3: challenge の有効期間はこの推奨範囲の上限（10 分）程度にすべき（SHOULD）。
		// Enforce を true にすると、go-webauthn がサーバー側でも期限切れを拒否する
		// （false のままだと SessionData.Expires が設定されない）
		// en: timeout is a hint to the browser. The recommended range in §15.1 is 5 to 10 minutes.
		// en: §13.4.3: the lifetime of the challenge SHOULD be about the upper end of this recommended range (10 minutes).
		// en: If Enforce is true, go-webauthn also rejects expired sessions on the server side
		// en: (if it stays false, SessionData.Expires is not set)
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL},
		},
	})
}

// #endregion config

// #region user
// User はアプリのユーザー。webauthn.User インターフェースを満たす。
// en: User is a user of the app. It satisfies the webauthn.User interface.
type User struct {
	// ID はユーザーハンドル（§5.4.3 の user.id）。認証器に保存され、パスキーでのログイン時に返ってくる。
	// 個人情報（メールアドレスやユーザー名）を含めてはならない（MUST NOT）。
	// §14.6.1 は 64 バイトのランダム値を推奨（RECOMMENDED）している
	// en: ID is the user handle (user.id in §5.4.3). It is stored in the authenticator and returned when logging in with a passkey.
	// en: It MUST NOT contain personal information (such as an email address or user name).
	// en: §14.6.1 RECOMMENDS a random value of 64 bytes
	ID          []byte
	Name        string // user.name。パスキーの選択画面に表示される // en: user.name. Shown in the passkey selection screen
	DisplayName string // user.displayName
	Credentials []webauthn.Credential
}

func (u *User) WebAuthnID() []byte                         { return u.ID }
func (u *User) WebAuthnName() string                       { return u.Name }
func (u *User) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// newUser は新しいユーザーを作る。ユーザーハンドルは 64 バイトの乱数。
// en: newUser creates a new user. The user handle is 64 random bytes.
func newUser(name string) *User {
	id := make([]byte, 64)
	_, _ = rand.Read(id) // crypto/rand.Read はエラーを返さない（Go 1.24 以降） // en: crypto/rand.Read does not return an error (Go 1.24 and later)
	return &User{ID: id, Name: name, DisplayName: name}
}

// #endregion user

// #region store
// ErrCredentialExists は、その credential ID がすでに登録されていることを表す。
// en: ErrCredentialExists indicates that the credential ID is already registered.
var ErrCredentialExists = errors.New("passkey: credential ID already registered")

// ErrUsernameTaken は、そのユーザー名がすでに使われていることを表す。
// en: ErrUsernameTaken indicates that the user name is already in use.
var ErrUsernameTaken = errors.New("passkey: username already taken")

// Store はユーザーとクレデンシャルを保存する。例なのでメモリ上に置く。
// 本番ではデータベースに置き換え、credential ID に一意制約を付ける。
// en: Store stores users and credentials. As this is an example, it keeps them in memory.
// en: In production, replace it with a database and put a unique constraint on the credential ID.
type Store struct {
	mu        sync.Mutex
	users     map[string]*User  // ユーザーハンドル → ユーザー // en: user handle -> user
	byName    map[string]*User  // ユーザー名 → ユーザー // en: user name -> user
	credOwner map[string]string // credential ID → ユーザーハンドル // en: credential ID -> user handle
}

func NewStore() *Store {
	return &Store{users: map[string]*User{}, byName: map[string]*User{}, credOwner: map[string]string{}}
}

// AddCredential はクレデンシャルを user に追加する。isNew なら user 自体も作る。
// §7.1 手順 26: credential ID がどのユーザーにもまだ登録されていないことを確かめる。
// go-webauthn はこの確認をしないので、アプリ側で行う（本番ではデータベースの一意制約で保証する）。
// en: AddCredential adds a credential to user. If isNew, it also creates the user itself.
// en: §7.1 step 26: check that the credential ID is not yet registered to any user.
// en: go-webauthn does not do this check, so the app does it (in production, guarantee it with a database unique constraint).
func (s *Store) AddCredential(user *User, isNew bool, cred webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.credOwner[string(cred.ID)]; ok {
		return ErrCredentialExists
	}
	if isNew {
		if _, ok := s.byName[user.Name]; ok {
			return ErrUsernameTaken
		}
		u := *user
		s.users[string(u.ID)] = &u
		s.byName[u.Name] = &u
	}
	u, ok := s.users[string(user.ID)]
	if !ok {
		return errors.New("passkey: unknown user")
	}
	u.Credentials = append(u.Credentials, cred)
	s.credOwner[string(cred.ID)] = string(u.ID)
	return nil
}

// UpdateCredential は認証後のクレデンシャル（署名カウンタ、フラグなど）を書き戻す（§7.2 手順 24）。
// en: UpdateCredential writes back the credential after authentication (signature counter, flags, etc.) (§7.2 step 24).
func (s *Store) UpdateCredential(userHandle []byte, cred webauthn.Credential) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[string(userHandle)]
	if !ok {
		return
	}
	for i := range u.Credentials {
		if string(u.Credentials[i].ID) == string(cred.ID) {
			u.Credentials[i] = cred
		}
	}
}

// UserByHandle はユーザーハンドルからユーザーのコピーを返す。
// en: UserByHandle returns a copy of the user for the user handle.
func (s *Store) UserByHandle(handle []byte) (*User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[string(handle)]
	if !ok {
		return nil, false
	}
	c := *u
	c.Credentials = append([]webauthn.Credential(nil), u.Credentials...)
	return &c, true
}

// NameTaken はユーザー名が使われているかを返す。
// en: NameTaken reports whether the user name is in use.
func (s *Store) NameTaken(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.byName[name]
	return ok
}

// #endregion store

// #region ceremony
// ceremony は Begin〜Finish の間だけサーバー側に保持する値。
// ブラウザには推測できないランダムな ID だけを Cookie で渡す。
// en: ceremony is the value the server holds only between Begin and Finish.
// en: Only a random ID that cannot be guessed is passed to the browser, in a cookie.
type ceremony struct {
	kind      string               // "register" か "login"。取り違えを防ぐ // en: "register" or "login". Prevents mixing them up
	data      webauthn.SessionData // challenge などを含む。クライアントに渡してはならない // en: contains the challenge and more. It MUST NOT be passed to the client
	user      *User                // 登録の対象（新規ユーザーならまだ Store にない） // en: the target of registration (for a new user, not yet in the Store)
	isNewUser bool
	expiresAt time.Time
}

const (
	ceremonyCookie = "__Host-webauthn_ceremony"
	sessionCookie  = "__Host-session"
	ceremonyTTL    = 10 * time.Minute // §13.4.3, §15.1
)

// #endregion ceremony

//go:embed static
var staticFiles embed.FS

// Server はパスキーでサインアップ・ログインする Web アプリ。
// en: Server is a web app that signs up and logs in with passkeys.
type Server struct {
	WebAuthn *webauthn.WebAuthn
	Store    *Store
	Logger   *slog.Logger

	mu         sync.Mutex
	ceremonies map[string]ceremony
	sessions   map[string]string // アプリのセッション ID → ユーザーハンドル // en: app session ID -> user handle
	now        func() time.Time  // mu で保護する（テストで差し替えるため） // en: protected by mu (so that tests can replace it)
}

func NewServer(wa *webauthn.WebAuthn, store *Store) *Server {
	return &Server{
		WebAuthn:   wa,
		Store:      store,
		Logger:     slog.Default(),
		ceremonies: map[string]ceremony{},
		sessions:   map[string]string{},
		now:        time.Now,
	}
}

// Handler はルーティングを返す。
// en: Handler returns the routing.
func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(staticFiles, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("POST /passkey/register/begin", s.registerBegin)
	mux.HandleFunc("POST /passkey/register/finish", s.registerFinish)
	mux.HandleFunc("POST /passkey/login/begin", s.loginBegin)
	mux.HandleFunc("POST /passkey/login/finish", s.loginFinish)
	mux.HandleFunc("GET /me", s.me)
	mux.HandleFunc("POST /logout", s.logout)
	return mux
}

// #region register-begin
// registerBegin は登録を始める。
//   - ログインしていなければ、ユーザー名を受け取って新しいアカウントを作る（サインアップ）
//   - ログインしていれば、そのアカウントにパスキーを追加する（機種変更やバックアップ用）
//
// en: registerBegin starts registration.
// en:   - If not logged in, it receives a user name and creates a new account (sign-up)
// en:   - If logged in, it adds a passkey to that account (for changing devices or for backup)
func (s *Server) registerBegin(w http.ResponseWriter, r *http.Request) {
	user, loggedIn := s.currentUser(r)
	if !loggedIn {
		var req struct {
			Username string `json:"username"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil ||
			req.Username == "" || utf8.RuneCountInString(req.Username) > 64 {
			http.Error(w, "invalid username", http.StatusBadRequest)
			return
		}
		if s.Store.NameTaken(req.Username) {
			http.Error(w, "username already taken", http.StatusConflict)
			return
		}
		user = newUser(req.Username)
	}

	creation, data, err := s.WebAuthn.BeginRegistration(user,
		// 同じ認証器に同じアカウントのパスキーを二重に作らせない（§5.4 excludeCredentials）
		// en: Do not let the same authenticator create a second passkey for the same account (§5.4 excludeCredentials)
		webauthn.WithExclusions(webauthn.Credentials(user.Credentials).CredentialDescriptors()),
		// §5.4: 幅広い認証器に対応するなら pubKeyCredParams に少なくとも -8, -7, -257 を含めるべき（SHOULD）
		// en: §5.4: to support a wide range of authenticators, pubKeyCredParams SHOULD include at least -8, -7, and -257
		webauthn.WithCredentialParameters(webauthn.CredentialParametersRecommendedL3()),
	)
	if err != nil {
		s.fail(w, "begin registration", err, http.StatusInternalServerError)
		return
	}
	s.startCeremony(w, ceremony{kind: "register", data: *data, user: user, isNewUser: !loggedIn})
	writeJSON(w, creation) // {"publicKey": {...}} の形。ブラウザ側で parseCreationOptionsFromJSON に渡す // en: the shape {"publicKey": {...}}. The browser side passes it to parseCreationOptionsFromJSON
}

// #endregion register-begin

// #region register-finish
func (s *Server) registerFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := s.takeCeremony(w, r, "register")
	if !ok {
		http.Error(w, "no registration in progress", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	// §7.1 の検証（challenge, origin, rpIdHash, UP/UV, BE/BS, alg, アテステーション）はライブラリが行う
	// en: The §7.1 verification (challenge, origin, rpIdHash, UP/UV, BE/BS, alg, attestation) is done by the library
	cred, err := s.WebAuthn.FinishRegistration(c.user, c.data, r)
	if err != nil {
		s.fail(w, "finish registration", err, http.StatusBadRequest)
		return
	}
	// §7.1 手順 26 と、レコードの保存（手順 29）はアプリの責任
	// en: §7.1 step 26 and storing the record (step 29) are the app's responsibility
	switch err := s.Store.AddCredential(c.user, c.isNewUser, *cred); {
	case errors.Is(err, ErrCredentialExists), errors.Is(err, ErrUsernameTaken):
		s.fail(w, "store credential", err, http.StatusConflict)
		return
	case err != nil:
		s.fail(w, "store credential", err, http.StatusInternalServerError)
		return
	}
	s.startSession(w, c.user.ID)
	writeJSON(w, map[string]any{"ok": true, "backupEligible": cred.Flags.BackupEligible})
}

// #endregion register-finish

// #region login-begin
// loginBegin はパスキーでのログインを始める。ユーザー名は聞かない（allowCredentials は空）。
// ?mediation=conditional なら、ユーザー名欄の自動入力候補にパスキーを出す（conditional mediation）。
// en: loginBegin starts login with a passkey. It does not ask for a user name (allowCredentials is empty).
// en: With ?mediation=conditional, it offers the passkey as an autofill candidate in the user name field (conditional mediation).
func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	mediation := protocol.MediationDefault
	if r.URL.Query().Get("mediation") == "conditional" {
		mediation = protocol.MediationConditional
	}
	assertion, data, err := s.WebAuthn.BeginDiscoverableMediatedLogin(mediation)
	if err != nil {
		s.fail(w, "begin login", err, http.StatusInternalServerError)
		return
	}
	s.startCeremony(w, ceremony{kind: "login", data: *data})
	writeJSON(w, assertion) // {"publicKey": {...}, "mediation": "conditional"}
}

// #endregion login-begin

// #region login-finish
func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	c, ok := s.takeCeremony(w, r, "login")
	if !ok {
		http.Error(w, "no login in progress", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	// §7.2 手順 6: ユーザーを事前に特定していないので、userHandle からアカウントを探す。
	// そのアカウントが rawID のクレデンシャルを持っているかは、ライブラリが確かめる
	// en: §7.2 step 6: the user is not identified in advance, so look up the account from the userHandle.
	// en: Whether that account has the credential with rawID is checked by the library
	lookup := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, ok := s.Store.UserByHandle(userHandle)
		if !ok {
			return nil, errors.New("unknown user handle")
		}
		return u, nil
	}
	user, cred, err := s.WebAuthn.FinishPasskeyLogin(lookup, c.data, r)
	if err != nil {
		s.fail(w, "finish login", err, http.StatusUnauthorized)
		return
	}

	// §7.2 手順 24: 署名カウンタ・BS フラグなどの新しい値を書き戻す
	// en: §7.2 step 24: write back the new values such as the signature counter and the BS flag
	s.Store.UpdateCredential(user.WebAuthnID(), *cred)

	// §7.2 手順 22: カウンタが増えていない（どちらかが 0 以外のとき）。クローンの兆候であって証明ではない。
	// どう扱うかは RP 次第。この例ではログインを拒否し、別のパスキーかアカウント復旧を使ってもらう
	// en: §7.2 step 22: the counter did not increase (when either one is non-zero). This is a sign of cloning, not proof.
	// en: How to handle it is up to the RP. This example rejects the login and has the user use another passkey or account recovery
	if cred.Authenticator.CloneWarning {
		s.Logger.Warn("signature counter did not increase", "credential", base64.RawURLEncoding.EncodeToString(cred.ID))
		http.Error(w, "this passkey cannot be used; please use another sign-in method", http.StatusForbidden)
		return
	}

	s.startSession(w, user.WebAuthnID())
	writeJSON(w, map[string]any{"ok": true, "name": user.WebAuthnName()})
}

// #endregion login-finish

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	u, ok := s.currentUser(r)
	if !ok {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}
	type passkeyInfo struct {
		BackupEligible bool `json:"backupEligible"`
		BackupState    bool `json:"backupState"`
	}
	var pks []passkeyInfo
	for _, c := range u.Credentials {
		pks = append(pks, passkeyInfo{c.Flags.BackupEligible, c.Flags.BackupState})
	}
	writeJSON(w, map[string]any{"name": u.Name, "passkeys": pks})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, ck.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	w.WriteHeader(http.StatusNoContent)
}

// #region ceremony-store
// startCeremony はセッションデータをサーバー側に保存し、その ID を Cookie で渡す。
// SessionData には challenge が入っている。ブラウザに渡すと、改ざんや使い回しの余地が生まれる。
// en: startCeremony stores the session data on the server side and passes its ID in a cookie.
// en: SessionData contains the challenge. Passing it to the browser would leave room for tampering and reuse.
func (s *Server) startCeremony(w http.ResponseWriter, c ceremony) {
	id := rand.Text()
	s.mu.Lock()
	c.expiresAt = s.now().Add(ceremonyTTL)
	s.ceremonies[id] = c
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: ceremonyCookie, Value: id, Path: "/",
		MaxAge: int(ceremonyTTL.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// takeCeremony は保存したセッションデータを取り出し、同時に削除する（1 回だけ使える）。
// en: takeCeremony takes out the stored session data and deletes it at the same time (it can be used only once).
func (s *Server) takeCeremony(w http.ResponseWriter, r *http.Request, kind string) (ceremony, bool) {
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return ceremony{}, false
	}
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
	s.mu.Lock()
	c, ok := s.ceremonies[ck.Value]
	delete(s.ceremonies, ck.Value) // 成功しても失敗しても消す。同じ challenge は二度と受け付けない // en: delete whether it succeeds or fails. The same challenge is never accepted again
	expired := s.now().After(c.expiresAt)
	s.mu.Unlock()
	if !ok || c.kind != kind || expired {
		return ceremony{}, false
	}
	return c, true
}

// #endregion ceremony-store

// startSession はログイン済みのセッションを作る。ログインのたびに新しい ID にする（セッション固定攻撃の対策）。
// en: startSession creates a logged-in session. Use a new ID at every login (a defense against session fixation).
func (s *Server) startSession(w http.ResponseWriter, userHandle []byte) {
	id := rand.Text()
	s.mu.Lock()
	s.sessions[id] = string(userHandle)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) currentUser(r *http.Request) (*User, bool) {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, false
	}
	s.mu.Lock()
	handle, ok := s.sessions[ck.Value]
	s.mu.Unlock()
	if !ok {
		return nil, false
	}
	return s.Store.UserByHandle([]byte(handle))
}

// fail は詳細をログに残し、クライアントには一般的なメッセージだけを返す。
// en: fail records the details in the log and returns only a generic message to the client.
func (s *Server) fail(w http.ResponseWriter, op string, err error, status int) {
	s.Logger.Warn("passkey ceremony failed", "op", op, "err", err)
	http.Error(w, http.StatusText(status), status)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
