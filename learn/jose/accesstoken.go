package jose

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// AccessTokenTyp は JWT アクセストークンのメディアタイプ（RFC 9068 §2.1）。
// typ ヘッダでは "application/" を省いた "at+jwt" を使うことが推奨されている。
const AccessTokenTyp = "application/at+jwt"

// AccessTokenOptions はリソースサーバーが JWT アクセストークンを受け入れる条件。
type AccessTokenOptions struct {
	// Issuer は認可サーバーの issuer 識別子。認可サーバーのメタデータ（RFC 8414）の
	// "issuer" から得た値を設定し、iss クレームと完全一致で比較する（RFC 9068 §4）。
	Issuer string
	// Audience はこのリソースサーバー自身を表す識別子（リソースインジケーター）。
	// aud クレームにこの値が含まれていなければ拒否する（RFC 9068 §4）。
	Audience string
	// AllowedAlgs は受け入れる署名アルゴリズム。"none" は指定できない（RFC 9068 §4）。
	AllowedAlgs []string
	// Leeway は時計のずれの許容幅。RFC 9068 §4 は「通常は数分以内」としている。
	Leeway time.Duration
	// Now は現在時刻（テスト用）。nil なら time.Now。
	Now func() time.Time
}

// AccessTokenClaims は RFC 9068 §2.2 のクレーム。
type AccessTokenClaims struct {
	Claims
	// client_id: トークンを要求したクライアント（RFC 8693 §4.3）
	ClientID string `json:"client_id"`
	// scope: スペース区切りのスコープ（RFC 8693 §4.2）
	Scope string `json:"scope,omitempty"`
	// 認証情報のクレーム（RFC 9068 §2.2.1）。任意。
	AuthTime *NumericDate `json:"auth_time,omitempty"`
	ACR      string       `json:"acr,omitempty"`
	AMR      []string     `json:"amr,omitempty"`
}

// Scopes は scope クレームをスコープの一覧に分解する（RFC 6749 §3.3 の形式）。
func (c *AccessTokenClaims) Scopes() []string {
	return strings.Fields(c.Scope)
}

// HasScope はスコープを持っているかを返す。スコープ値は大文字小文字を区別する（RFC 6749 §3.3）。
func (c *AccessTokenClaims) HasScope(scope string) bool {
	return slices.Contains(c.Scopes(), scope)
}

var (
	// ErrMissingClaim は RFC 9068 §2.2 で REQUIRED のクレームが欠けていることを表す。
	ErrMissingClaim = errors.New("jwt: missing required claim")
	// ErrConfig は検証の設定そのものが不正であることを表す。
	ErrConfig = errors.New("jose: invalid validator configuration")
)

// #region validate-access-token
// ValidateAccessToken は、リソースサーバーが受け取った JWT アクセストークンを
// RFC 9068 §4 の手順で検証する。
func ValidateAccessToken(token string, keys *JWKSet, opts AccessTokenOptions) (*AccessTokenClaims, error) {
	// 期待する iss と aud が決まっていない検証は、何でも通してしまうので設定ミスとして扱う
	if opts.Issuer == "" || opts.Audience == "" || len(opts.AllowedAlgs) == 0 {
		return nil, fmt.Errorf("%w: Issuer, Audience and AllowedAlgs are required", ErrConfig)
	}
	if slices.Contains(opts.AllowedAlgs, "none") {
		return nil, fmt.Errorf("%w: \"none\" must not be allowed", ErrConfig)
	}

	var raw map[string]json.RawMessage
	jws, err := ParseAndValidate(token, keys, ValidateOptions{
		AllowedAlgs: opts.AllowedAlgs, // 署名の検証。none は拒否（§4）
		Typ:         AccessTokenTyp,   // typ が at+jwt か application/at+jwt であること（§4）
		Issuer:      opts.Issuer,      // iss の完全一致（§4）
		Audience:    opts.Audience,    // aud に自分が含まれること（§4）
		RequireExp:  true,             // 現在時刻が exp より前であること（§4）
		Leeway:      opts.Leeway,
		Now:         opts.Now,
	}, &raw)
	if err != nil {
		return nil, err
	}

	var c AccessTokenClaims
	if err := decodeJSONObject(jws.Payload, &c); err != nil {
		return nil, fmt.Errorf("jwt: invalid claims set: %w", err)
	}
	// §2.2 で REQUIRED のクレームがそろっていること。
	// §4 の検証手順には含まれないが、RFC 9701 §8.1 はリソースサーバーに
	// 「アクセストークンとして最低限必要なクレームがすべてあること」の確認を求めている。
	// iss / exp / aud は上の ParseAndValidate で確認済み。
	switch {
	case c.Subject == "":
		return nil, fmt.Errorf("%w: sub", ErrMissingClaim)
	case c.ClientID == "":
		return nil, fmt.Errorf("%w: client_id", ErrMissingClaim)
	case c.IssuedAt == nil:
		return nil, fmt.Errorf("%w: iat", ErrMissingClaim)
	case c.ID == "":
		return nil, fmt.Errorf("%w: jti", ErrMissingClaim)
	}
	return &c, nil
}

// #endregion validate-access-token
