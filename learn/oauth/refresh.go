package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrReauthorizationRequired は、リフレッシュトークンが使えなくなったため
// ユーザーにもう一度認可（ログイン・同意）してもらう必要があることを表す。
var ErrReauthorizationRequired = errors.New("oauth: refresh token is no longer valid; start a new authorization")

// #region refresh
// Refresh はリフレッシュトークンを使って新しいアクセストークンを取得する（RFC 6749 §6）。
//
// scopes を省略すると、元の認可と同じスコープを求めたことになる。
// 指定する場合は、元の認可に含まれないスコープを含めてはならない（MUST NOT）。
func (c *Config) Refresh(ctx context.Context, refreshToken string, scopes ...string) (*Token, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}

	// confidential client はクライアント認証が必須（RFC 6749 §6）。postForm が付ける
	resp, body, err := c.postForm(ctx, c.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	tok, err := parseTokenResponse(resp, body)
	if err != nil {
		var te *TokenError
		if errors.As(err, &te) && te.Code == "invalid_grant" {
			// 期限切れ・取り消し済み・ローテーション済みのリフレッシュトークン（RFC 6749 §5.2）。
			// 再試行しても回復しないので、認可フローからやり直す。
			return nil, fmt.Errorf("%w: %w", ErrReauthorizationRequired, err)
		}
		return nil, err
	}
	return tok, nil
}

// #endregion refresh

// #region keep-refresh-token
// NextRefreshToken は、リフレッシュの応答を受けて次に保存すべきリフレッシュトークンを返す。
//
// 認可サーバーが新しいリフレッシュトークンを返した場合、クライアントは古いものを捨てて
// 置き換えなければならない（RFC 6749 §6 の MUST）。ローテーションしている認可サーバーでは、
// 古いものを使い続けると「再利用」とみなされ、認可ごと取り消される（RFC 9700 §4.14.2）。
// 新しいものが返らなかった場合は、手元のものを引き続き使う。
func NextRefreshToken(current string, resp *Token) string {
	if resp.RefreshToken != "" {
		return resp.RefreshToken
	}
	return current
}

// #endregion keep-refresh-token
