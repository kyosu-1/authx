package login

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/kyosu-1/authx/learn/oidc/fakeop"
)

const (
	clientID     = "photo-printer"
	clientSecret = "se:cret"
)

var (
	keyOnce sync.Once
	opKey   *fakeop.Key
)

// testEnv は偽の OP と、それを使うアプリと、ブラウザ役の HTTP クライアント。
// en: testEnv is a fake OP, the app that uses it, and an HTTP client acting as the browser.
type testEnv struct {
	op      *fakeop.OP
	app     *App
	appURL  string
	browser *http.Client
}

func setup(t *testing.T) *testEnv {
	t.Helper()
	keyOnce.Do(func() { opKey = fakeop.NewKey("key-1", "RS256") })
	op := fakeop.New(clientID, clientSecret, opKey)
	t.Cleanup(op.Close)
	op.ExtraClaims = map[string]any{"name": "Jane Doe", "email": "janedoe@example.com", "email_verified": true}

	appMux := http.NewServeMux()
	appSrv := httptest.NewServer(appMux)
	t.Cleanup(appSrv.Close)
	app, err := New(context.Background(), Config{
		Issuer:                op.Issuer,
		ClientID:              clientID,
		ClientSecret:          clientSecret,
		RedirectURL:           appSrv.URL + "/callback",
		PostLogoutRedirectURL: appSrv.URL + "/",
		HTTPClient:            op.Client(), // テスト用の OP の TLS 証明書を信頼するクライアント // en: a client that trusts the TLS certificate of the test OP
	})
	if err != nil {
		t.Fatal(err)
	}
	appMux.Handle("/", app.Handler())

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Transport: op.Client().Transport}
	return &testEnv{op: op, app: app, appURL: appSrv.URL, browser: browser}
}

// login はブラウザで /login を開き、OP を経由してアプリに戻ってくるまでリダイレクトをたどる。
// en: login opens /login in the browser and follows the redirects through the OP until it returns to the app.
func (e *testEnv) login(t *testing.T) (int, string) {
	t.Helper()
	resp, err := e.browser.Get(e.appURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestLogin(t *testing.T) {
	e := setup(t)
	status, body := e.login(t)
	if status != http.StatusOK || !strings.Contains(body, "Logged in as Jane Doe") {
		t.Fatalf("status = %d, body = %q", status, body)
	}
}

// #region test-identity
// ユーザーは (iss, sub) で識別する。メールアドレスが変わっても同じユーザーのまま。
// en: Users are identified by (iss, sub). Even if the email address changes, it stays the same user.
func TestUserIsIdentifiedByIssuerAndSubject(t *testing.T) {
	e := setup(t)
	e.login(t)
	e.op.ExtraClaims["email"] = "jane.new@example.com" // OP 側でメールアドレスを変更した // en: the email address was changed at the OP
	_, body := e.login(t)
	if !strings.Contains(body, "user-1") {
		t.Fatalf("a new user was created: %q", body)
	}

	// 別の OP で同じ sub を持つユーザーは、別人として扱う
	// en: A user with the same sub at a different OP is treated as a different person
	s := NewUserStore()
	a := s.FindOrCreate("https://op-a.example", "12345", Profile{Email: "same@example.com"})
	b := s.FindOrCreate("https://op-b.example", "12345", Profile{Email: "same@example.com"})
	if a.ID == b.ID {
		t.Fatal("users from different issuers must not be merged")
	}
}

// #endregion test-identity

// #region test-attacks
// ID トークンや UserInfo レスポンスに問題があれば、ログインさせない。
// en: If there is a problem with the ID token or the UserInfo response, the user is not logged in.
func TestRejectInvalidLogin(t *testing.T) {
	tests := []struct {
		name  string
		setup func(op *fakeop.OP)
	}{
		{"wrong nonce (ID token from another login attempt)", func(op *fakeop.OP) {
			op.TamperIDToken = func(c map[string]any) { c["nonce"] = "nonce-of-another-login" }
		}},
		{"missing nonce", func(op *fakeop.OP) {
			op.TamperIDToken = func(c map[string]any) { delete(c, "nonce") }
		}},
		{"ID token for a different client", func(op *fakeop.OP) {
			op.TamperIDToken = func(c map[string]any) { c["aud"] = "evil-app" }
		}},
		{"ID token with an untrusted audience", func(op *fakeop.OP) {
			op.TamperIDToken = func(c map[string]any) { c["aud"] = []string{clientID, "unknown-api"} }
		}},
		{"ID token issued by a different OP", func(op *fakeop.OP) {
			op.TamperIDToken = func(c map[string]any) { c["iss"] = "https://evil.example" }
		}},
		{"expired ID token", func(op *fakeop.OP) {
			op.TamperIDToken = func(c map[string]any) { c["exp"] = c["iat"].(int64) - 600 }
		}},
		{"UserInfo sub differs from the ID token", func(op *fakeop.OP) {
			op.UserInfoSubject = "someone-else"
		}},
		{"missing iss parameter (the OP declares support in its metadata)", func(op *fakeop.OP) {
			op.OmitIssParam = true
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := setup(t)
			tt.setup(e.op)
			status, body := e.login(t)
			if status == http.StatusOK || strings.Contains(body, "Logged in as") {
				t.Fatalf("login succeeded: status = %d, body = %q", status, body)
			}
		})
	}
}

// #endregion test-attacks

// コールバックの再送（同じ認可レスポンスをもう一度送る）は受け付けない。
// en: Resending the callback (sending the same authorization response again) is not accepted.
func TestRejectReplayedCallback(t *testing.T) {
	e := setup(t)
	var callbackURL string
	e.browser.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Path == "/callback" {
			callbackURL = req.URL.String()
		}
		return nil
	}
	if status, _ := e.login(t); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	resp, err := e.browser.Get(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback: status = %d", resp.StatusCode)
	}
}

// OP が署名鍵をローテーションしても、go-oidc が jwks_uri から鍵を取り直してログインできる。
// en: Even if the OP rotates its signing key, go-oidc re-fetches the keys from jwks_uri and login works.
func TestKeyRotation(t *testing.T) {
	e := setup(t)
	if status, _ := e.login(t); status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	e.op.RotateKey(fakeop.NewKey("key-2", "RS256"), true)
	if status, body := e.login(t); status != http.StatusOK {
		t.Fatalf("after rotation: status = %d, body = %q", status, body)
	}
	if n := e.op.JWKSFetches(); n != 2 {
		t.Fatalf("JWKS fetches = %d, want 2", n)
	}
}

// Discovery の issuer が設定した issuer と違えば、アプリを起動しない（OIDC Discovery §4.3）。
// en: If the issuer in Discovery differs from the configured issuer, the app does not start (OIDC Discovery §4.3).
func TestDiscoveryIssuerMismatch(t *testing.T) {
	keyOnce.Do(func() { opKey = fakeop.NewKey("key-1", "RS256") })
	op := fakeop.New(clientID, clientSecret, opKey)
	defer op.Close()
	op.MetadataIssuer = "https://accounts.example.com"

	_, err := New(context.Background(), Config{Issuer: op.Issuer, ClientID: clientID, HTTPClient: op.Client()})
	var mismatch *oidc.IssuerMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("err = %v, want *oidc.IssuerMismatchError", err)
	}
}

// #region test-logout
// ログアウトでアプリのセッションを消し、OP のログアウトエンドポイントへリダイレクトする。
// en: Logout deletes the app's session and redirects to the OP's logout endpoint.
func TestLogout(t *testing.T) {
	e := setup(t)
	e.login(t)

	e.browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := e.browser.PostForm(e.appURL+"/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc.String(), e.op.Issuer+"/logout?") ||
		q.Get("id_token_hint") == "" || q.Get("client_id") != clientID || q.Get("post_logout_redirect_uri") != e.appURL+"/" {
		t.Fatalf("status = %d, Location = %s", resp.StatusCode, loc)
	}

	// アプリのセッションは消えている
	// en: The app's session is gone
	resp, err = e.browser.Get(e.appURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "Logged in as") {
		t.Fatalf("still logged in: %q", body)
	}
}

// #endregion test-logout

// GET でのログアウトは受け付けない（他サイトから勝手にログアウトさせられないように）。
// en: Logout by GET is not accepted (so that other sites cannot log the user out).
func TestLogoutRequiresPost(t *testing.T) {
	e := setup(t)
	e.login(t)
	resp, err := e.browser.Get(e.appURL + "/logout")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

// #region test-gooidc-nonce
// go-oidc の Verify は nonce を確認しない。どんな nonce の ID トークンでも（nonce がなくても）
// 成功するので、送った nonce との比較はアプリが行う必要がある。
// en: go-oidc's Verify does not check the nonce. It succeeds for an ID token with any nonce (even without one),
// en: so the app needs to compare it with the nonce that was sent.
func TestGoOIDCVerifyDoesNotCheckNonce(t *testing.T) {
	e := setup(t)
	ctx := oidc.ClientContext(context.Background(), e.op.Client())
	for _, nonce := range []string{"nonce-of-another-login", ""} {
		raw := e.op.SigningKey().Sign(e.op.IDTokenClaims(nonce, time.Now()))
		idToken, err := e.app.verifier.Verify(ctx, raw)
		if err != nil {
			t.Fatalf("nonce %q: %v", nonce, err)
		}
		if idToken.Nonce != nonce {
			t.Fatalf("Nonce = %q", idToken.Nonce)
		}
	}
}

// #endregion test-gooidc-nonce
