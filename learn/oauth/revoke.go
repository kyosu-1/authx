package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// TokenTypeHint は取り消し対象のトークンの種類のヒント（RFC 7009 §2.1）。
// en: TokenTypeHint is a hint about the type of the token to revoke (RFC 7009 §2.1).
type TokenTypeHint string

const (
	HintAccessToken  TokenTypeHint = "access_token"
	HintRefreshToken TokenTypeHint = "refresh_token"
)

// RevocationUnavailableError は取り消しエンドポイントが 503 を返したことを表す。
// このときクライアントはトークンがまだ有効だとみなし、時間を置いて再試行する（RFC 7009 §2.2.1）。
// en: RevocationUnavailableError means the revocation endpoint returned 503.
// en: The client then treats the token as still valid and retries after a while (RFC 7009 §2.2.1).
type RevocationUnavailableError struct {
	RetryAfter time.Duration // Retry-After ヘッダーがあればその値 // en: The value of the Retry-After header, if present
}

func (e *RevocationUnavailableError) Error() string {
	return fmt.Sprintf("oauth: revocation endpoint unavailable (retry after %s)", e.RetryAfter)
}

// #region revoke
// Revoke はトークンの取り消しを要求する（RFC 7009）。
// ログアウトやアプリの連携解除のときに、不要になったトークンを認可サーバー側でも無効にする。
// en: Revoke requests revocation of a token (RFC 7009).
// en: On logout or when disconnecting an app, it also invalidates the no-longer-needed token on the authorization server.
func (c *Config) Revoke(ctx context.Context, revocationEndpoint, token string, hint TokenTypeHint) error {
	// クライアントは取り消しエンドポイントが HTTPS であることを確認しなければならない（RFC 7009 §2）
	// en: The client MUST check that the revocation endpoint is HTTPS (RFC 7009 §2)
	u, err := url.Parse(revocationEndpoint)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("oauth: revocation endpoint must be an https URL: %q", revocationEndpoint)
	}

	form := url.Values{}
	form.Set("token", token)
	if hint != "" {
		form.Set("token_type_hint", string(hint)) // 任意。サーバーの検索を助けるだけ // en: Optional. It only helps the server's lookup
	}
	// クライアント認証は RFC 6749 §2.3 と同じ方法で付ける（RFC 7009 §2.1）
	// en: Attach client authentication the same way as RFC 6749 §2.3 (RFC 7009 §2.1)
	resp, body, err := c.postForm(ctx, revocationEndpoint, form)
	if err != nil {
		return err
	}

	switch resp.StatusCode {
	case http.StatusOK:
		// 取り消せた場合だけでなく、無効なトークンを送った場合も 200 が返る（RFC 7009 §2.2）。
		// 応答の本文は無視する。
		// en: 200 is returned not only when the revocation succeeded but also when an invalid token was sent (RFC 7009 §2.2).
		// en: The response body is ignored.
		return nil
	case http.StatusServiceUnavailable:
		e := &RevocationUnavailableError{}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
			e.RetryAfter = time.Duration(s) * time.Second
		}
		return e
	default:
		// エラー形式は RFC 6749 §5.2 と同じ。unsupported_token_type が追加されている（RFC 7009 §2.2.1）
		// en: The error format is the same as RFC 6749 §5.2. unsupported_token_type is added (RFC 7009 §2.2.1)
		te := &TokenError{StatusCode: resp.StatusCode}
		_ = json.Unmarshal(body, te)
		if te.Code == "" {
			te.Code = "unknown_error"
		}
		return te
	}
}

// #endregion revoke
