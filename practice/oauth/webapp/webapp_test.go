package webapp

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/kyosu-1/authx/learn/oauth"
	"golang.org/x/oauth2"
)

// 偽の認可サーバーとアプリを立ててブラウザの動きを再現する。
// en: Set up a fake authorization server and the app, and reproduce the browser's behavior.
func TestLoginFlow(t *testing.T) {
	var (
		gotChallenge string
		issued       = map[string]bool{}
	)
	as := httptest.NewServer(http.NewServeMux())
	defer as.Close()
	asMux := as.Config.Handler.(*http.ServeMux)

	var app *App
	appSrv := httptest.NewServer(http.NewServeMux())
	defer appSrv.Close()
	appMux := appSrv.Config.Handler.(*http.ServeMux)

	asMux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" {
			t.Errorf("method = %q", q.Get("code_challenge_method"))
		}
		gotChallenge = q.Get("code_challenge")
		issued["the-code"] = true
		cb, _ := url.Parse(q.Get("redirect_uri"))
		cb.RawQuery = url.Values{"code": {"the-code"}, "state": {q.Get("state")}, "iss": {as.URL}}.Encode()
		http.Redirect(w, r, cb.String(), http.StatusFound)
	})
	asMux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		user, pass, _ := r.BasicAuth()
		id, _ := url.QueryUnescape(user)
		secret, _ := url.QueryUnescape(pass)
		if id != "client id" || secret != "se:cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !issued[r.PostForm.Get("code")] || !oauth.VerifyS256(r.PostForm.Get("code_verifier"), gotChallenge) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		delete(issued, r.PostForm.Get("code"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 60})
	})

	var loggedIn *oauth2.Token
	app = &App{
		OAuth2: NewOAuth2Config(as.URL+"/authorize", as.URL+"/token", "client id", "se:cret",
			appSrv.URL+"/callback", []string{"openid"}),
		Issuer:  as.URL,
		OnLogin: func(w http.ResponseWriter, r *http.Request, tok *oauth2.Token) { loggedIn = tok },
	}
	appMux.HandleFunc("/login", app.Login)
	appMux.HandleFunc("/callback", app.Callback)

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	resp, err := browser.Get(appSrv.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if loggedIn == nil || loggedIn.AccessToken != "at" {
		t.Fatalf("token = %+v", loggedIn)
	}

	// 同じコールバックの再送（リプレイ）は、保留中トランザクションが消えているので失敗する
	// en: Resending the same callback (replay) fails, because the pending transaction has been deleted
	resp, err = browser.Get(appSrv.URL + "/callback?code=the-code&state=x&iss=" + url.QueryEscape(as.URL))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replay status = %d, want 400", resp.StatusCode)
	}
}

// 別のブラウザ（攻撃者の Cookie なし）にコールバックを踏ませても受け付けない。
// en: A callback made to be visited by another browser (without the attacker's cookie) is not accepted.
func TestCallbackWithoutLoginIsRejected(t *testing.T) {
	app := &App{OAuth2: NewOAuth2Config("https://as/authorize", "https://as/token", "c", "s", "https://app/cb", nil)}
	rec := httptest.NewRecorder()
	app.Callback(rec, httptest.NewRequest("GET", "/cb?code=x&state=y", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
}
