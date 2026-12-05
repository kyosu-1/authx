package oauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Config はクライアントと認可サーバーの静的な設定。
// en: Config holds the static settings of the client and the authorization server.
type Config struct {
	// Issuer は認可サーバーの issuer 識別子（RFC 8414 / RFC 9207）。
	// en: Issuer is the issuer identifier of the authorization server (RFC 8414 / RFC 9207).
	Issuer string
	// IssParameterSupported は認可サーバーが認可レスポンスに iss パラメータを付けるか
	// （メタデータの authorization_response_iss_parameter_supported）。
	// en: IssParameterSupported reports whether the authorization server adds the iss parameter to authorization responses
	// en: (authorization_response_iss_parameter_supported in the metadata).
	IssParameterSupported bool

	AuthorizationEndpoint string
	TokenEndpoint         string

	ClientID string
	// ClientSecret が空なら public client として扱い、client_id をフォームで送る。
	// en: If ClientSecret is empty, treat this as a public client and send client_id in the form.
	ClientSecret string
	RedirectURI  string
	Scopes       []string

	HTTPClient *http.Client
}

// #region transaction
// Transaction は 1 回の認可リクエストに固有の値。
// ユーザーのブラウザセッションに紐づけてサーバー側に保存し、
// コールバックで取り出して照合する（RFC 9700 §2.1.1: PKCE の値は
// トランザクション固有で、開始したユーザーエージェントに安全に紐づける）。
// en: Transaction holds values specific to a single authorization request.
// en: Store it on the server side, bound to the user's browser session,
// en: and retrieve it at the callback to check against (RFC 9700 §2.1.1: the PKCE values are
// en: transaction-specific and are securely bound to the user agent that started the flow).
type Transaction struct {
	State        string
	CodeVerifier string
	CreatedAt    time.Time
}

// NewTransaction は state と code_verifier を新しく生成する。
// en: NewTransaction generates a fresh state and code_verifier.
func NewTransaction() (*Transaction, error) {
	verifier, err := NewCodeVerifier()
	if err != nil {
		return nil, err
	}
	state, err := randomString(32)
	if err != nil {
		return nil, err
	}
	return &Transaction{State: state, CodeVerifier: verifier, CreatedAt: time.Now()}, nil
}

// #endregion transaction

// #region auth-url
// AuthCodeURL は認可リクエストの URL を組み立てる（RFC 6749 §4.1.1, RFC 7636 §4.3）。
// en: AuthCodeURL builds the URL of the authorization request (RFC 6749 §4.1.1, RFC 7636 §4.3).
func (c *Config) AuthCodeURL(tx *Transaction) (string, error) {
	u, err := url.Parse(c.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query() // エンドポイント URL に元からあるクエリは保持する（RFC 6749 §3.1） // en: Keep any query already present in the endpoint URL (RFC 6749 §3.1)
	q.Set("response_type", "code")
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", c.RedirectURI)
	if len(c.Scopes) > 0 {
		q.Set("scope", strings.Join(c.Scopes, " ")) // スペース区切り（RFC 6749 §3.3） // en: Space-separated (RFC 6749 §3.3)
	}
	q.Set("state", tx.State)
	q.Set("code_challenge", S256Challenge(tx.CodeVerifier))
	q.Set("code_challenge_method", "S256") // 省略すると "plain" 扱いになるので必ず付ける // en: Omitting it is treated as "plain", so always set it
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// #endregion auth-url

// AuthorizationError は認可エンドポイントが返したエラー（RFC 6749 §4.1.2.1）。
// en: AuthorizationError is the error returned by the authorization endpoint (RFC 6749 §4.1.2.1).
type AuthorizationError struct {
	Code        string // error
	Description string // error_description
	URI         string // error_uri
}

func (e *AuthorizationError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("authorization error: %s: %s", e.Code, e.Description)
	}
	return "authorization error: " + e.Code
}

// ErrStateMismatch はコールバックの state が保存した値と一致しないことを表す。
// en: ErrStateMismatch means the state in the callback does not match the stored value.
var ErrStateMismatch = errors.New("oauth: state mismatch")

// ErrIssuerMismatch は認可レスポンスの iss が期待する issuer と一致しないことを表す。
// en: ErrIssuerMismatch means the iss in the authorization response does not match the expected issuer.
var ErrIssuerMismatch = errors.New("oauth: issuer mismatch")

// #region callback
// ParseCallback はリダイレクト URI に返ってきた認可レスポンスを検証し、
// 認可コードを取り出す（RFC 6749 §4.1.2, RFC 9207 §2.4）。
// en: ParseCallback validates the authorization response returned to the redirect URI and
// en: extracts the authorization code (RFC 6749 §4.1.2, RFC 9207 §2.4).
func (c *Config) ParseCallback(query url.Values, tx *Transaction) (code string, err error) {
	// 1. iss の検証（ミックスアップ攻撃対策）。エラーレスポンスにも先に適用する。
	//    url.Values はフォームデコード済みなので、そのまま単純な文字列比較でよい。
	// en: 1. Validate iss (defense against mix-up attacks). Apply this to error responses first, too.
	// en:    url.Values is already form-decoded, so a plain string comparison is enough.
	if iss, ok := query["iss"]; ok {
		if len(iss) != 1 || iss[0] != c.Issuer {
			return "", ErrIssuerMismatch
		}
	} else if c.IssParameterSupported {
		// iss を返すと分かっているサーバーからの、iss なしのレスポンスは拒否する
		// en: Reject a response without iss from a server known to return iss
		return "", ErrIssuerMismatch
	}

	// 2. state の検証（CSRF 対策）。保存した値と定数時間で比較する。
	// en: 2. Validate state (CSRF defense). Compare with the stored value in constant time.
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(tx.State)) != 1 {
		return "", ErrStateMismatch
	}

	// 3. エラーレスポンスか確認する
	// en: 3. Check whether this is an error response
	if e := query.Get("error"); e != "" {
		return "", &AuthorizationError{
			Code:        e,
			Description: query.Get("error_description"),
			URI:         query.Get("error_uri"),
		}
	}

	// 4. 認可コードを取り出す
	// en: 4. Extract the authorization code
	code = query.Get("code")
	if code == "" {
		return "", errors.New("oauth: authorization response has no code")
	}
	return code, nil
}

// #endregion callback

// Token はトークンレスポンス（RFC 6749 §5.1）。
// en: Token is the token response (RFC 6749 §5.1).
type Token struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	// IDToken は OpenID Connect の場合に返る（OIDC Core §3.1.3.3）。
	// en: IDToken is returned in the OpenID Connect case (OIDC Core §3.1.3.3).
	IDToken string `json:"id_token,omitempty"`
}

// TokenError はトークンエンドポイントが返したエラー（RFC 6749 §5.2）。
// en: TokenError is the error returned by the token endpoint (RFC 6749 §5.2).
type TokenError struct {
	StatusCode  int
	Code        string `json:"error"`
	Description string `json:"error_description"`
	URI         string `json:"error_uri"`
}

func (e *TokenError) Error() string {
	return fmt.Sprintf("token error (HTTP %d): %s: %s", e.StatusCode, e.Code, e.Description)
}

// #region exchange
// Exchange は認可コードをトークンに交換する（RFC 6749 §4.1.3, RFC 7636 §4.5）。
// en: Exchange exchanges the authorization code for tokens (RFC 6749 §4.1.3, RFC 7636 §4.5).
func (c *Config) Exchange(ctx context.Context, code string, tx *Transaction) (*Token, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.RedirectURI) // 認可リクエストに含めた場合は同一の値が必須 // en: Required to be the same value if it was included in the authorization request
	form.Set("code_verifier", tx.CodeVerifier)
	if c.ClientSecret == "" {
		// public client は client_id を送って自分を識別する（RFC 6749 §4.1.3）
		// en: A public client identifies itself by sending client_id (RFC 6749 §4.1.3)
		form.Set("client_id", c.ClientID)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenEndpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.ClientSecret != "" {
		// client_secret_basic（RFC 6749 §2.3.1）。ID とシークレットは
		// それぞれ form-urlencode してから Basic 認証に載せる点に注意。
		// en: client_secret_basic (RFC 6749 §2.3.1). Note that the ID and the secret are
		// en: each form-urlencoded before being put into Basic authentication.
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	}

	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		te := &TokenError{StatusCode: resp.StatusCode}
		_ = json.Unmarshal(body, te)
		if te.Code == "" {
			te.Code = "unknown_error"
		}
		return nil, te
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return nil, fmt.Errorf("oauth: unexpected token response content type %q", mt)
	}
	var tok Token
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, err
	}
	if tok.AccessToken == "" || tok.TokenType == "" {
		return nil, errors.New("oauth: token response is missing access_token or token_type")
	}
	// 種類を理解できないアクセストークンは使ってはならない（RFC 6749 §7.1）。
	// このクライアントが扱えるのは Bearer だけ。値は大文字小文字を区別しない（RFC 6749 §5.1）
	// en: An access token whose type is not understood MUST NOT be used (RFC 6749 §7.1).
	// en: This client can handle only Bearer. The value is case-insensitive (RFC 6749 §5.1)
	if !strings.EqualFold(tok.TokenType, "Bearer") {
		return nil, fmt.Errorf("oauth: unsupported token_type %q", tok.TokenType)
	}
	return &tok, nil
}

// #endregion exchange

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
