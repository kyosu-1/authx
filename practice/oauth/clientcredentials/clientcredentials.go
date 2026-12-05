// Package clientcredentials は、golang.org/x/oauth2/clientcredentials を使って
// サーバー間（machine-to-machine）で API を呼ぶ例です（RFC 6749 §4.4）。
//
// ライブラリはトークンリクエストの送信と、期限内のトークンの再利用を引き受けてくれます。
// この例では、次の点をアプリ側で正しく扱う方法を示します。
//
//   - トークンを取得する仕組みを 1 回だけ作り、使い回す（リクエストごとに取得しない）
//   - スコープと resource（RFC 8707）を最小限に絞る
//   - シークレットをコードに埋め込まない
//   - トークン取得エラーを「設定の誤り」と「一時的な障害」に分けて扱う
//   - API が 401 invalid_token を返したら、キャッシュを捨てて 1 回だけ取り直す
//
// en: Package clientcredentials is an example of calling an API server-to-server (machine-to-machine)
// en: using golang.org/x/oauth2/clientcredentials (RFC 6749 §4.4).
// en:
// en: The library handles sending the token request and reusing the token while it is valid.
// en: This example shows how to handle the following points correctly in the application.
// en:
// en:   - create the mechanism that obtains tokens only once and reuse it (do not obtain a token for every request)
// en:   - narrow the scope and resource (RFC 8707) to the minimum
// en:   - do not embed the secret in the code
// en:   - handle token acquisition errors separately as "misconfiguration" and "temporary failure"
// en:   - if the API returns 401 invalid_token, discard the cache and re-obtain the token only once
package clientcredentials

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	xcc "golang.org/x/oauth2/clientcredentials"
)

// #region settings
// Settings はトークン取得に必要な設定。
// en: Settings is the configuration needed to obtain tokens.
type Settings struct {
	TokenURL     string
	ClientID     string
	ClientSecret string
	// Scopes は API 呼び出しに必要な最小限のスコープ（RFC 9700 §2.3）。
	// en: Scopes is the minimum scope needed to call the API (RFC 9700 §2.3).
	Scopes []string
	// Resource は呼び出す API の識別子（RFC 8707 の resource パラメータ）。
	// 認可サーバーが対応していれば、この API でしか使えないトークンが発行される。
	// en: Resource is the identifier of the API to call (the resource parameter of RFC 8707).
	// en: If the authorization server supports it, a token that can be used only with this API is issued.
	Resource string
}

// SettingsFromEnv は環境変数から設定を読む。シークレットはソースコードや
// リポジトリに置かず、シークレットマネージャーなどから環境変数で渡す。
// en: SettingsFromEnv reads the configuration from environment variables. Do not put the secret in source code
// en: or the repository; pass it through an environment variable from a secret manager or similar.
func SettingsFromEnv() (Settings, error) {
	s := Settings{
		TokenURL:     os.Getenv("OAUTH_TOKEN_URL"),
		ClientID:     os.Getenv("OAUTH_CLIENT_ID"),
		ClientSecret: os.Getenv("OAUTH_CLIENT_SECRET"),
		Scopes:       strings.Fields(os.Getenv("OAUTH_SCOPES")),
		Resource:     os.Getenv("API_RESOURCE"),
	}
	if s.TokenURL == "" || s.ClientID == "" || s.ClientSecret == "" {
		return Settings{}, errors.New("OAUTH_TOKEN_URL, OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET are required")
	}
	if u, err := url.Parse(s.TokenURL); err != nil || u.Scheme != "https" {
		// トークンエンドポイントへの通信には TLS が必須（RFC 6749 §3.2）
		// en: TLS is REQUIRED for communication with the token endpoint (RFC 6749 §3.2)
		return Settings{}, fmt.Errorf("OAUTH_TOKEN_URL must be an https URL: %q", s.TokenURL)
	}
	return s, nil
}

// #endregion settings

// #region config
// NewConfig は x/oauth2 の client credentials 設定を作る。
// en: NewConfig creates the client credentials configuration of x/oauth2.
func NewConfig(s Settings) *xcc.Config {
	cfg := &xcc.Config{
		ClientID:     s.ClientID,
		ClientSecret: s.ClientSecret,
		TokenURL:     s.TokenURL,
		Scopes:       s.Scopes,
		// 認可サーバーに登録した認証方式に合わせて明示する。
		// 既定の自動判定は、失敗したときに別の方式で再送するため挙動が読みにくい。
		// en: Set this explicitly to match the authentication method registered with the authorization server.
		// en: The default auto-detection retries with a different method on failure, which makes the behavior hard to follow.
		AuthStyle: oauth2.AuthStyleInHeader,
	}
	if s.Resource != "" {
		cfg.EndpointParams = url.Values{"resource": {s.Resource}}
	}
	return cfg
}

// #endregion config

// #region client
// Client は API を呼ぶクライアント。アプリの起動時に 1 つ作り、全リクエストで共有する。
// 並行に使ってよい。
// en: Client is a client that calls the API. Create one at application startup and share it across all requests.
// en: It is safe for concurrent use.
type Client struct {
	cfg  *xcc.Config
	base *http.Client
	// EarlyExpiry は、期限のこの時間前にトークンを取り直す余裕。
	// 時計のずれや通信時間のあいだに期限が切れるのを避ける。
	// en: EarlyExpiry is the margin for re-obtaining the token this long before it expires.
	// en: It avoids the token expiring during clock skew or communication time.
	earlyExpiry time.Duration

	mu  sync.Mutex
	src oauth2.TokenSource
}

// New は Client を作る。base はトークンエンドポイントと API の両方への通信に使う。
// タイムアウトのない http.DefaultClient は避ける。
// en: New creates a Client. base is used for communication with both the token endpoint and the API.
// en: Avoid http.DefaultClient, which has no timeout.
func New(cfg *xcc.Config, base *http.Client) *Client {
	if base == nil {
		base = &http.Client{Timeout: 10 * time.Second}
	}
	c := &Client{cfg: cfg, base: base, earlyExpiry: 30 * time.Second}
	c.src = c.newSource()
	return c
}

func (c *Client) newSource() oauth2.TokenSource {
	// TokenSource に渡す context は、以後のトークン取得すべてで使われる。
	// リクエスト単位の context（r.Context() など）を渡すと、そのリクエストが終わった後に
	// トークンを取り直せなくなるので、長生きする context を渡す。
	// en: The context passed to TokenSource is used for all later token acquisitions.
	// en: If you pass a per-request context (such as r.Context()), the token can no longer be re-obtained
	// en: after that request ends, so pass a long-lived context.
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, c.base)
	// cfg.TokenSource は取得したトークンを期限まで再利用する（ReuseTokenSource）
	// en: cfg.TokenSource reuses the obtained token until it expires (ReuseTokenSource)
	return oauth2.ReuseTokenSourceWithExpiry(nil, c.cfg.TokenSource(ctx), c.earlyExpiry)
}

func (c *Client) source() oauth2.TokenSource {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.src
}

// #endregion client

// #region do
// Do はアクセストークンを付けてリクエストを送る。
// en: Do sends a request with the access token attached.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	src := c.source()
	resp, err := c.send(req, src)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized || !isInvalidToken(resp) || !replayable(req) {
		return resp, nil
	}

	// 401 + error="invalid_token": キャッシュしていたトークンが、期限前に無効になっている
	// （取り消された、認可サーバーの鍵が更新された など）。クライアントは新しいトークンを
	// 取得して再試行してよい（RFC 6750 §3.1 の MAY）。無限ループを避けるため 1 回だけ。
	// en: 401 + error="invalid_token": the cached token became invalid before it expired
	// en: (for example, it was revoked or the authorization server's keys were rotated). The client MAY obtain a new token
	// en: and retry (RFC 6750 §3.1). Only once, to avoid an infinite loop.
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	c.mu.Lock()
	if c.src == src { // 他の goroutine がすでに作り直していなければ作り直す // en: re-create it unless another goroutine has already done so
		c.src = c.newSource()
	}
	src = c.src
	c.mu.Unlock()

	retry := req.Clone(req.Context())
	if req.GetBody != nil {
		if retry.Body, err = req.GetBody(); err != nil {
			return nil, err
		}
	}
	return c.send(retry, src)
}

func (c *Client) send(req *http.Request, src oauth2.TokenSource) (*http.Response, error) {
	tok, err := src.Token()
	if err != nil {
		return nil, fmt.Errorf("get access token: %w", err)
	}
	r := req.Clone(req.Context())
	tok.SetAuthHeader(r) // Authorization: Bearer <token>（RFC 6750 §2.1） // en: Authorization: Bearer <token> (RFC 6750 §2.1)
	return c.base.Do(r)
}

// isInvalidToken は WWW-Authenticate が Bearer の invalid_token エラーか確認する（RFC 6750 §3）。
// 簡易的な判定で、厳密な auth-param の構文解析はしていない。
// en: isInvalidToken checks whether WWW-Authenticate is a Bearer invalid_token error (RFC 6750 §3).
// en: This is a simple check and does not strictly parse the auth-param syntax.
func isInvalidToken(resp *http.Response) bool {
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		scheme, params, _ := strings.Cut(v, " ")
		if strings.EqualFold(scheme, "Bearer") && strings.Contains(params, `error="invalid_token"`) {
			return true
		}
	}
	return false
}

// replayable は、リクエスト本文を作り直して再送できるか確認する。
// en: replayable checks whether the request body can be re-created and the request resent.
func replayable(req *http.Request) bool {
	return req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
}

// #endregion do

// #region errors
// IsRetryable はトークン取得のエラーが一時的なもの（時間を置けば回復しうる）か判定する。
//
//   - invalid_client / invalid_scope / unauthorized_client / invalid_target などの
//     エラーコード付きの応答（RFC 6749 §5.2, RFC 8707 §2）は設定の誤りなので、
//     再試行しても直らない。アラートを上げて人が直す。
//   - 5xx やネットワークエラーは一時的な障害の可能性があるので、間隔を空けて再試行する。
//
// en: IsRetryable reports whether a token acquisition error is temporary (it may recover after some time).
// en:
// en:   - Responses with an error code, such as invalid_client / invalid_scope / unauthorized_client / invalid_target
// en:     (RFC 6749 §5.2, RFC 8707 §2), are misconfigurations,
// en:     so retrying will not fix them. Raise an alert and have a person fix it.
// en:   - 5xx and network errors may be temporary failures, so retry after an interval.
func IsRetryable(err error) bool {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		if re.ErrorCode != "" {
			return false
		}
		return re.Response != nil && re.Response.StatusCode >= 500
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// #endregion errors
