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
// en: ErrReauthorizationRequired means the refresh token can no longer be used, so
// en: the user needs to authorize (log in and consent) again.
var ErrReauthorizationRequired = errors.New("oauth: refresh token is no longer valid; start a new authorization")

// #region refresh
// Refresh はリフレッシュトークンを使って新しいアクセストークンを取得する（RFC 6749 §6）。
//
// scopes を省略すると、元の認可と同じスコープを求めたことになる。
// 指定する場合は、元の認可に含まれないスコープを含めてはならない（MUST NOT）。
// en: Refresh obtains a new access token using a refresh token (RFC 6749 §6).
// en:
// en: If scopes is omitted, it is as if the same scope as the original authorization was requested.
// en: If specified, it MUST NOT include scopes not in the original authorization.
func (c *Config) Refresh(ctx context.Context, refreshToken string, scopes ...string) (*Token, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}

	// confidential client はクライアント認証が必須（RFC 6749 §6）。postForm が付ける
	// en: A confidential client MUST authenticate (RFC 6749 §6). postForm attaches it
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
			// en: An expired, revoked, or already-rotated refresh token (RFC 6749 §5.2).
			// en: Retrying will not recover, so start over from the authorization flow.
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
// en: NextRefreshToken returns the refresh token to store next, given the refresh response.
// en:
// en: If the authorization server returns a new refresh token, the client MUST discard the old one and
// en: replace it (MUST in RFC 6749 §6). With an authorization server that rotates,
// en: continuing to use the old one is treated as "reuse", and the whole authorization is revoked (RFC 9700 §4.14.2).
// en: If no new one is returned, keep using the one at hand.
func NextRefreshToken(current string, resp *Token) string {
	if resp.RefreshToken != "" {
		return resp.RefreshToken
	}
	return current
}

// #endregion keep-refresh-token
