package passkey

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kyosu-1/authx/learn/webauthn/webauthntest"
)

const (
	testRPID   = "localhost"
	testOrigin = "https://localhost"
)

type testEnv struct {
	t      *testing.T
	srv    *Server
	ts     *httptest.Server
	client *http.Client
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	wa, err := NewWebAuthn(testRPID, "Passkey Example", []string{testOrigin})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(wa, NewStore())
	srv.Logger = slog.New(slog.DiscardHandler)
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{t: t, srv: srv, ts: ts, client: newBrowser(ts)}
}

// newBrowser は Cookie を保持する HTTP クライアント（別のブラウザを表す）。
// en: newBrowser is an HTTP client that keeps cookies (it represents a separate browser).
func newBrowser(ts *httptest.Server) *http.Client {
	jar, _ := cookiejar.New(nil)
	c := ts.Client()
	c.Jar = jar
	return c
}

func (e *testEnv) post(c *http.Client, path string, body []byte) (int, []byte) {
	e.t.Helper()
	res, err := c.Post(e.ts.URL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// options はサーバーが返した {"publicKey": {...}, "mediation": ...} の必要な部分。
// en: options is the needed part of {"publicKey": {...}, "mediation": ...} returned by the server.
type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
		AllowCredentials []json.RawMessage `json:"allowCredentials"`
	} `json:"publicKey"`
	Mediation string `json:"mediation"`
}

func decodeOptions(t *testing.T, b []byte) options {
	t.Helper()
	var o options
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatalf("decode options: %v: %s", err, b)
	}
	return o
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ceremonyFor(challenge []byte) webauthntest.Ceremony {
	return webauthntest.Ceremony{
		RPID: testRPID, Origin: testOrigin, Challenge: challenge,
		UserPresent: true, UserVerified: true,
	}
}

// signUp はユーザー名 name でパスキーを作って登録する。
// en: signUp creates and registers a passkey with the user name name.
func (e *testEnv) signUp(c *http.Client, a *webauthntest.Authenticator, name string) *webauthntest.Registration {
	e.t.Helper()
	status, body := e.post(c, "/passkey/register/begin", []byte(`{"username":"`+name+`"}`))
	if status != http.StatusOK {
		e.t.Fatalf("register begin: %d %s", status, body)
	}
	o := decodeOptions(e.t, body)
	reg, err := a.Create(ceremonyFor(b64(e.t, o.PublicKey.Challenge)), b64(e.t, o.PublicKey.User.ID))
	if err != nil {
		e.t.Fatal(err)
	}
	js, _ := reg.JSON()
	if status, body := e.post(c, "/passkey/register/finish", js); status != http.StatusOK {
		e.t.Fatalf("register finish: %d %s", status, body)
	}
	return reg
}

// login はパスキーでログインし、ステータスコードと送った応答を返す。
// en: login logs in with a passkey and returns the status code and the response that was sent.
func (e *testEnv) login(c *http.Client, a *webauthntest.Authenticator, credID []byte, modify func(*webauthntest.Ceremony)) (int, []byte) {
	e.t.Helper()
	status, body := e.post(c, "/passkey/login/begin?mediation=conditional", nil)
	if status != http.StatusOK {
		e.t.Fatalf("login begin: %d %s", status, body)
	}
	o := decodeOptions(e.t, body)
	cer := ceremonyFor(b64(e.t, o.PublicKey.Challenge))
	if modify != nil {
		modify(&cer)
	}
	as, err := a.Get(cer, credID)
	if err != nil {
		e.t.Fatal(err)
	}
	js, _ := as.JSON()
	status, _ = e.post(c, "/passkey/login/finish", js)
	return status, js
}

func (e *testEnv) whoami(c *http.Client) string {
	e.t.Helper()
	res, err := c.Get(e.ts.URL + "/me")
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ""
	}
	var me struct{ Name string }
	_ = json.NewDecoder(res.Body).Decode(&me)
	return me.Name
}

// #region test-flow
func TestSignUpAndConditionalLogin(t *testing.T) {
	e := newEnv(t)
	a := &webauthntest.Authenticator{BackupEligible: true, BackupState: true} // 同期パスキーを模倣 // en: imitates a synced passkey
	reg := e.signUp(e.client, a, "alice")
	if got := e.whoami(e.client); got != "alice" {
		t.Fatalf("after sign-up: whoami = %q", got)
	}

	// 別のブラウザから、ユーザー名を入力せずにパスキーでログイン
	// en: Log in from another browser with a passkey, without entering a user name
	b := newBrowser(e.ts)
	status, body := e.post(b, "/passkey/login/begin?mediation=conditional", nil)
	if status != http.StatusOK {
		t.Fatalf("login begin: %d", status)
	}
	o := decodeOptions(t, body)
	if o.Mediation != "conditional" || len(o.PublicKey.AllowCredentials) != 0 {
		t.Errorf("unexpected login options: %s", body)
	}
	as, err := a.Get(ceremonyFor(b64(t, o.PublicKey.Challenge)), reg.CredentialID)
	if err != nil {
		t.Fatal(err)
	}
	js, _ := as.JSON()
	if status, body := e.post(b, "/passkey/login/finish", js); status != http.StatusOK {
		t.Fatalf("login finish: %d %s", status, body)
	}
	if got := e.whoami(b); got != "alice" {
		t.Errorf("after login: whoami = %q", got)
	}

	// 同じ応答をもう一度送っても受け付けない（challenge は 1 回限り）
	// en: Sending the same response again is not accepted (the challenge is one-time)
	if status, _ := e.post(b, "/passkey/login/finish", js); status == http.StatusOK {
		t.Error("replayed assertion was accepted")
	}
}

// #endregion test-flow

func TestUserHandleIsRandom(t *testing.T) {
	e := newEnv(t)
	status, body := e.post(e.client, "/passkey/register/begin", []byte(`{"username":"alice@example.com"}`))
	if status != http.StatusOK {
		t.Fatal(status)
	}
	id := b64(t, decodeOptions(t, body).PublicKey.User.ID)
	// §5.4.3: user.id に個人情報を含めてはならない。§14.6.1: 64 バイトのランダム値を推奨
	// en: §5.4.3: user.id MUST NOT contain personal information. §14.6.1: a random value of 64 bytes is RECOMMENDED
	if len(id) != 64 || bytes.Contains(id, []byte("alice")) {
		t.Errorf("user.id = %x", id)
	}
}

func TestLoginRejects(t *testing.T) {
	e := newEnv(t)
	a := &webauthntest.Authenticator{}
	reg := e.signUp(e.client, a, "alice")

	tests := []struct {
		name   string
		modify func(*webauthntest.Ceremony)
	}{
		{"phishing origin", func(c *webauthntest.Ceremony) { c.Origin = "https://login.examp1e.test" }},
		{"wrong RP ID", func(c *webauthntest.Ceremony) { c.RPID = "examp1e.test" }},
		{"stale challenge", func(c *webauthntest.Ceremony) { c.Challenge = []byte("an-old-challenge-from-yesterday!") }},
		{"no user presence", func(c *webauthntest.Ceremony) { c.UserPresent = false }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newBrowser(e.ts)
			if status, _ := e.login(b, a, reg.CredentialID, tt.modify); status != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", status)
			}
			if e.whoami(b) != "" {
				t.Error("logged in despite failure")
			}
		})
	}
}

func TestLoginWithoutCeremonyCookie(t *testing.T) {
	e := newEnv(t)
	a := &webauthntest.Authenticator{}
	reg := e.signUp(e.client, a, "alice")
	// 攻撃者のブラウザで begin し、その challenge で作った応答を、begin していない別のブラウザから送る
	// en: Begin in the attacker's browser, and send the response made with that challenge from another browser that has not begun
	_, js := e.login(newBrowser(e.ts), a, reg.CredentialID, nil)
	if status, _ := e.post(newBrowser(e.ts), "/passkey/login/finish", js); status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", status)
	}
}

func TestCeremonyExpires(t *testing.T) {
	e := newEnv(t)
	a := &webauthntest.Authenticator{}
	reg := e.signUp(e.client, a, "alice")
	b := newBrowser(e.ts)
	// begin の後、finish の前に時計を進める
	// en: Advance the clock after begin and before finish
	status, _ := e.login(b, a, reg.CredentialID, func(*webauthntest.Ceremony) {
		e.srv.mu.Lock()
		e.srv.now = func() time.Time { return time.Now().Add(ceremonyTTL + time.Second) }
		e.srv.mu.Unlock()
	})
	if status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", status)
	}
}

// #region test-duplicate
// §7.1 手順 26: 他人のクレデンシャル ID を自分のアカウントに登録させない。
// en: §7.1 step 26: do not let someone register another user's credential ID to their own account.
func TestDuplicateCredentialIDRejected(t *testing.T) {
	e := newEnv(t)
	victim := e.signUp(e.client, &webauthntest.Authenticator{}, "alice")

	attacker := newBrowser(e.ts)
	status, body := e.post(attacker, "/passkey/register/begin", []byte(`{"username":"mallory"}`))
	if status != http.StatusOK {
		t.Fatal(status)
	}
	o := decodeOptions(t, body)
	a := &webauthntest.Authenticator{NextCredentialID: victim.CredentialID}
	reg, err := a.Create(ceremonyFor(b64(t, o.PublicKey.Challenge)), b64(t, o.PublicKey.User.ID))
	if err != nil {
		t.Fatal(err)
	}
	js, _ := reg.JSON()
	if status, _ := e.post(attacker, "/passkey/register/finish", js); status != http.StatusConflict {
		t.Errorf("status = %d, want 409", status)
	}
}

// #endregion test-duplicate

func TestCloneWarning(t *testing.T) {
	e := newEnv(t)
	a := &webauthntest.Authenticator{UseCounter: true}
	reg := e.signUp(e.client, a, "alice")
	if status, _ := e.login(newBrowser(e.ts), a, reg.CredentialID, nil); status != http.StatusOK {
		t.Fatalf("first login: %d", status)
	}
	if status, _ := e.login(newBrowser(e.ts), a, reg.CredentialID, nil); status != http.StatusOK {
		t.Fatalf("second login: %d", status)
	}
	// クローンを模倣: カウンタを巻き戻す（次は 1 になり、記録済みの 2 以下）
	// en: Imitate a clone: roll the counter back (the next one will be 1, which is at or below the recorded 2)
	a.SetSignCount(reg.CredentialID, 0)
	if status, _ := e.login(newBrowser(e.ts), a, reg.CredentialID, nil); status != http.StatusForbidden {
		t.Errorf("status = %d, want 403", status)
	}
}

func TestSyncedPasskeyZeroCounter(t *testing.T) {
	// カウンタが常に 0 の認証器（同期パスキーに多い）では、何度ログインしても警告にならない
	// en: With an authenticator whose counter is always 0 (common with synced passkeys), logging in many times never raises a warning
	e := newEnv(t)
	a := &webauthntest.Authenticator{BackupEligible: true, BackupState: true}
	reg := e.signUp(e.client, a, "alice")
	for range 3 {
		if status, _ := e.login(newBrowser(e.ts), a, reg.CredentialID, nil); status != http.StatusOK {
			t.Fatalf("login: %d", status)
		}
	}
}

func TestAddSecondPasskeyUsesExcludeCredentials(t *testing.T) {
	e := newEnv(t)
	reg := e.signUp(e.client, &webauthntest.Authenticator{}, "alice")
	// ログイン済みのブラウザで begin すると、既存のパスキーが excludeCredentials に入る
	// en: When begin is called in a logged-in browser, the existing passkeys go into excludeCredentials
	status, body := e.post(e.client, "/passkey/register/begin", []byte(`{}`))
	if status != http.StatusOK {
		t.Fatalf("status = %d %s", status, body)
	}
	o := decodeOptions(t, body)
	if len(o.PublicKey.ExcludeCredentials) != 1 ||
		!bytes.Equal(b64(t, o.PublicKey.ExcludeCredentials[0].ID), reg.CredentialID) {
		t.Errorf("excludeCredentials = %+v", o.PublicKey.ExcludeCredentials)
	}
	// 2 つ目のパスキー（別の認証器）を登録して、どちらでもログインできる
	// en: Register a second passkey (another authenticator), and log in with either
	second := &webauthntest.Authenticator{}
	r2, err := second.Create(ceremonyFor(b64(t, o.PublicKey.Challenge)), b64(t, o.PublicKey.User.ID))
	if err != nil {
		t.Fatal(err)
	}
	js, _ := r2.JSON()
	if status, body := e.post(e.client, "/passkey/register/finish", js); status != http.StatusOK {
		t.Fatalf("add passkey: %d %s", status, body)
	}
	if status, _ := e.login(newBrowser(e.ts), second, r2.CredentialID, nil); status != http.StatusOK {
		t.Errorf("login with second passkey: %d", status)
	}
}

func TestStaticFiles(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/", "/passkey.js"} {
		res, err := e.client.Get(e.ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.Contains(string(b), "Passkey") {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}
