package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// postForm は認可サーバーのエンドポイント（トークン・取り消しなど）に
// application/x-www-form-urlencoded で POST する共通処理。
// クライアント認証は Exchange と同じ規則で付ける（RFC 6749 §2.3.1）。
// en: postForm is the common routine that POSTs application/x-www-form-urlencoded to an
// en: authorization server endpoint (token, revocation, and so on).
// en: Client authentication is attached by the same rules as Exchange (RFC 6749 §2.3.1).
func (c *Config) postForm(ctx context.Context, endpoint string, form url.Values) (*http.Response, []byte, error) {
	if c.ClientSecret == "" {
		// public client は client_id で自分を識別する（RFC 6749 §3.2.1）
		// en: A public client identifies itself with client_id (RFC 6749 §3.2.1)
		form.Set("client_id", c.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.ClientSecret != "" {
		// client_secret_basic。ID とシークレットはそれぞれ form-urlencode してから載せる（RFC 6749 §2.3.1）
		// en: client_secret_basic. The ID and the secret are each form-urlencoded before being put in (RFC 6749 §2.3.1)
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	return resp, body, nil
}

// parseTokenResponse はトークンエンドポイントの応答を解釈する（RFC 6749 §5.1, §5.2）。
// en: parseTokenResponse interprets the response of the token endpoint (RFC 6749 §5.1, §5.2).
func parseTokenResponse(resp *http.Response, body []byte) (*Token, error) {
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
		return nil, fmt.Errorf("oauth: token response is missing access_token or token_type")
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
