package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeAS は認可サーバーの最小限の偽物。認可エンドポイントでの
// ユーザー認証と同意は省略し、テストから直接コードを発行する。
// en: fakeAS is a minimal fake of an authorization server. It skips user authentication
// en: and consent at the authorization endpoint and issues codes directly from the test.
type fakeAS struct {
	t      *testing.T
	issuer string

	mu    sync.Mutex
	codes map[string]issuedCode // code -> 発行時の情報 // en: code -> information at issuance
}

type issuedCode struct {
	clientID      string
	redirectURI   string
	challenge     string
	challengeMeth string
}

const (
	testClientID     = "my client" // スペースを含めて form-urlencode の扱いを確かめる // en: Contains a space to check the form-urlencode handling
	testClientSecret = "s3cr:et"   // ':' を含めて Basic 認証のエンコードを確かめる // en: Contains ':' to check the Basic authentication encoding
	testRedirectURI  = "https://client.example/callback"
)

// authorize は認可リクエストを受け取ったつもりでコードを発行し、
// リダイレクト先（クライアントのコールバック）のクエリを返す。
// en: authorize pretends to receive an authorization request, issues a code, and
// en: returns the query of the redirect target (the client's callback).
func (as *fakeAS) authorize(authURL string) url.Values {
	u, err := url.Parse(authURL)
	if err != nil {
		as.t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" {
		as.t.Fatalf("response_type = %q", q.Get("response_type"))
	}
	if q.Get("code_challenge_method") != "S256" {
		as.t.Fatalf("code_challenge_method = %q", q.Get("code_challenge_method"))
	}
	code := "code-" + q.Get("state")[:8]
	as.mu.Lock()
	as.codes[code] = issuedCode{
		clientID:      q.Get("client_id"),
		redirectURI:   q.Get("redirect_uri"),
		challenge:     q.Get("code_challenge"),
		challengeMeth: q.Get("code_challenge_method"),
	}
	as.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {as.issuer}}
}

func (as *fakeAS) tokenHandler(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	if err := r.ParseForm(); err != nil {
		fail(400, "invalid_request")
		return
	}
	// クライアント認証（client_secret_basic）。値は form-urlencode されている
	// en: Client authentication (client_secret_basic). The values are form-urlencoded
	user, pass, ok := r.BasicAuth()
	if !ok {
		fail(401, "invalid_client")
		return
	}
	id, _ := url.QueryUnescape(user)
	secret, _ := url.QueryUnescape(pass)
	if id != testClientID || secret != testClientSecret {
		fail(401, "invalid_client")
		return
	}

	as.mu.Lock()
	ic, found := as.codes[r.PostForm.Get("code")]
	delete(as.codes, r.PostForm.Get("code")) // 認可コードは 1 回限り // en: An authorization code is single-use
	as.mu.Unlock()
	switch {
	case !found, ic.clientID != id, ic.redirectURI != r.PostForm.Get("redirect_uri"):
		fail(400, "invalid_grant")
		return
	case !VerifyS256(r.PostForm.Get("code_verifier"), ic.challenge):
		fail(400, "invalid_grant") // RFC 7636 §4.6
		return
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at-123", "token_type": "Bearer", "expires_in": 3600,
	})
}

func setup(t *testing.T) (*fakeAS, *Config) {
	t.Helper()
	as := &fakeAS{t: t, codes: map[string]issuedCode{}}
	srv := httptest.NewServer(http.HandlerFunc(as.tokenHandler))
	t.Cleanup(srv.Close)
	as.issuer = srv.URL
	cfg := &Config{
		Issuer:                srv.URL,
		IssParameterSupported: true,
		AuthorizationEndpoint: srv.URL + "/authorize?tenant=a",
		TokenEndpoint:         srv.URL + "/token",
		ClientID:              testClientID,
		ClientSecret:          testClientSecret,
		RedirectURI:           testRedirectURI,
		Scopes:                []string{"read", "write"},
		HTTPClient:            srv.Client(),
	}
	return as, cfg
}

func TestFlow_Success(t *testing.T) {
	as, cfg := setup(t)
	tx, err := NewTransaction()
	if err != nil {
		t.Fatal(err)
	}
	authURL, err := cfg.AuthCodeURL(tx)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("tenant") != "a" {
		t.Error("existing query component of the endpoint must be retained")
	}
	if q.Get("scope") != "read write" {
		t.Errorf("scope = %q", q.Get("scope"))
	}
	if q.Has("code_verifier") {
		t.Fatal("code_verifier must never appear in the authorization request")
	}

	code, err := cfg.ParseCallback(as.authorize(authURL), tx)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := cfg.Exchange(context.Background(), code, tx)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "at-123" || !strings.EqualFold(tok.TokenType, "bearer") {
		t.Fatalf("unexpected token: %+v", tok)
	}

	// 同じコードの再利用は拒否される
	// en: Reusing the same code is rejected
	_, err = cfg.Exchange(context.Background(), code, tx)
	var te *TokenError
	if !errors.As(err, &te) || te.Code != "invalid_grant" {
		t.Fatalf("reuse: err = %v, want invalid_grant", err)
	}
}

// #region injection-test
// 攻撃者が被害者の認可コードを盗み、自分で始めたログインのコールバックに注入しても、
// 攻撃者のセッションの code_verifier では交換できない（RFC 9700 §4.5, §4.5.3.1）。
// en: Even if an attacker steals the victim's authorization code and injects it into the callback of a login the attacker started,
// en: it cannot be exchanged with the code_verifier of the attacker's session (RFC 9700 §4.5, §4.5.3.1).
func TestFlow_CodeInjectionIsBlockedByPKCE(t *testing.T) {
	as, cfg := setup(t)
	// 被害者のログインで発行された認可コード（被害者の code_challenge に結び付いている）
	// en: The authorization code issued for the victim's login (bound to the victim's code_challenge)
	victimTx, _ := NewTransaction()
	victimURL, _ := cfg.AuthCodeURL(victimTx)
	stolen := as.authorize(victimURL).Get("code")

	// 攻撃者は自分のブラウザでログインを始め、盗んだコードを送り込む
	// en: The attacker starts a login in their own browser and injects the stolen code
	attackerTx, _ := NewTransaction()
	_, err := cfg.Exchange(context.Background(), stolen, attackerTx)
	var te *TokenError
	if !errors.As(err, &te) || te.Code != "invalid_grant" {
		t.Fatalf("err = %v, want invalid_grant", err)
	}
}

// #endregion injection-test

func TestParseCallback(t *testing.T) {
	_, cfg := setup(t)
	tx, _ := NewTransaction()
	base := func() url.Values {
		return url.Values{"code": {"c"}, "state": {tx.State}, "iss": {cfg.Issuer}}
	}

	t.Run("state mismatch", func(t *testing.T) {
		q := base()
		q.Set("state", "forged")
		if _, err := cfg.ParseCallback(q, tx); !errors.Is(err, ErrStateMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("issuer mismatch", func(t *testing.T) {
		q := base()
		q.Set("iss", "https://attacker.example")
		if _, err := cfg.ParseCallback(q, tx); !errors.Is(err, ErrIssuerMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing iss from a server that supports it", func(t *testing.T) {
		q := base()
		q.Del("iss")
		if _, err := cfg.ParseCallback(q, tx); !errors.Is(err, ErrIssuerMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("error response", func(t *testing.T) {
		q := url.Values{"error": {"access_denied"}, "state": {tx.State}, "iss": {cfg.Issuer}}
		_, err := cfg.ParseCallback(q, tx)
		var ae *AuthorizationError
		if !errors.As(err, &ae) || ae.Code != "access_denied" {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestExchange_PublicClientSendsClientID(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		if _, _, ok := r.BasicAuth(); ok {
			t.Error("public client must not send Basic auth")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"x","token_type":"Bearer"}`))
	}))
	defer srv.Close()
	cfg := &Config{TokenEndpoint: srv.URL, ClientID: "spa", RedirectURI: testRedirectURI, HTTPClient: srv.Client()}
	tx, _ := NewTransaction()
	if _, err := cfg.Exchange(context.Background(), "c", tx); err != nil {
		t.Fatal(err)
	}
	if got.Get("client_id") != "spa" || got.Get("code_verifier") != tx.CodeVerifier {
		t.Fatalf("form = %v", got)
	}
}
