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
// en: AccessTokenTyp is the media type of a JWT access token (RFC 9068 §2.1).
// en: It is RECOMMENDED to use "at+jwt", without "application/", in the typ header.
const AccessTokenTyp = "application/at+jwt"

// AccessTokenOptions はリソースサーバーが JWT アクセストークンを受け入れる条件。
// en: AccessTokenOptions holds the conditions under which a resource server accepts a JWT access token.
type AccessTokenOptions struct {
	// Issuer は認可サーバーの issuer 識別子。認可サーバーのメタデータ（RFC 8414）の
	// "issuer" から得た値を設定し、iss クレームと完全一致で比較する（RFC 9068 §4）。
	// en: Issuer is the issuer identifier of the authorization server. Set it to the value of "issuer" in the
	// en: authorization server metadata (RFC 8414) and compare it to the iss claim by exact match (RFC 9068 §4).
	Issuer string
	// Audience はこのリソースサーバー自身を表す識別子（リソースインジケーター）。
	// aud クレームにこの値が含まれていなければ拒否する（RFC 9068 §4）。
	// en: Audience is an identifier for this resource server itself (a resource indicator).
	// en: Reject the token unless the aud claim contains this value (RFC 9068 §4).
	Audience string
	// AllowedAlgs は受け入れる署名アルゴリズム。"none" は指定できない（RFC 9068 §4）。
	// en: AllowedAlgs lists the signature algorithms to accept. "none" cannot be specified (RFC 9068 §4).
	AllowedAlgs []string
	// Leeway は時計のずれの許容幅。RFC 9068 §4 は「通常は数分以内」としている。
	// en: Leeway is the tolerance for clock skew. RFC 9068 §4 says it is "typically no more than a few minutes".
	Leeway time.Duration
	// Now は現在時刻（テスト用）。nil なら time.Now。
	// en: Now is the current time (for tests). If nil, time.Now is used.
	Now func() time.Time
}

// AccessTokenClaims は RFC 9068 §2.2 のクレーム。
// en: AccessTokenClaims holds the claims of RFC 9068 §2.2.
type AccessTokenClaims struct {
	Claims
	// client_id: トークンを要求したクライアント（RFC 8693 §4.3）
	// en: client_id: the client that requested the token (RFC 8693 §4.3)
	ClientID string `json:"client_id"`
	// scope: スペース区切りのスコープ（RFC 8693 §4.2）
	// en: scope: space-separated scopes (RFC 8693 §4.2)
	Scope string `json:"scope,omitempty"`
	// 認証情報のクレーム（RFC 9068 §2.2.1）。任意。
	// en: Claims about authentication information (RFC 9068 §2.2.1). Optional.
	AuthTime *NumericDate `json:"auth_time,omitempty"`
	ACR      string       `json:"acr,omitempty"`
	AMR      []string     `json:"amr,omitempty"`
}

// Scopes は scope クレームをスコープの一覧に分解する（RFC 6749 §3.3 の形式）。
// en: Scopes splits the scope claim into a list of scopes (the format of RFC 6749 §3.3).
func (c *AccessTokenClaims) Scopes() []string {
	return strings.Fields(c.Scope)
}

// HasScope はスコープを持っているかを返す。スコープ値は大文字小文字を区別する（RFC 6749 §3.3）。
// en: HasScope reports whether the token has the scope. Scope values are case-sensitive (RFC 6749 §3.3).
func (c *AccessTokenClaims) HasScope(scope string) bool {
	return slices.Contains(c.Scopes(), scope)
}

var (
	// ErrMissingClaim は RFC 9068 §2.2 で REQUIRED のクレームが欠けていることを表す。
	// en: ErrMissingClaim means a claim that is REQUIRED by RFC 9068 §2.2 is missing.
	ErrMissingClaim = errors.New("jwt: missing required claim")
	// ErrConfig は検証の設定そのものが不正であることを表す。
	// en: ErrConfig means the validation configuration itself is invalid.
	ErrConfig = errors.New("jose: invalid validator configuration")
)

// #region validate-access-token
// ValidateAccessToken は、リソースサーバーが受け取った JWT アクセストークンを
// RFC 9068 §4 の手順で検証する。
// en: ValidateAccessToken validates a JWT access token received by a resource server
// en: following the steps of RFC 9068 §4.
func ValidateAccessToken(token string, keys *JWKSet, opts AccessTokenOptions) (*AccessTokenClaims, error) {
	// 期待する iss と aud が決まっていない検証は、何でも通してしまうので設定ミスとして扱う
	// en: Validation without a fixed expected iss and aud would accept anything, so treat it as a configuration error
	if opts.Issuer == "" || opts.Audience == "" || len(opts.AllowedAlgs) == 0 {
		return nil, fmt.Errorf("%w: Issuer, Audience and AllowedAlgs are required", ErrConfig)
	}
	if slices.Contains(opts.AllowedAlgs, "none") {
		return nil, fmt.Errorf("%w: \"none\" must not be allowed", ErrConfig)
	}

	var raw map[string]json.RawMessage
	jws, err := ParseAndValidate(token, keys, ValidateOptions{
		AllowedAlgs: opts.AllowedAlgs, // 署名の検証。none は拒否（§4） // en: verify the signature; reject none (§4)
		Typ:         AccessTokenTyp,   // typ が at+jwt か application/at+jwt であること（§4） // en: typ must be at+jwt or application/at+jwt (§4)
		Issuer:      opts.Issuer,      // iss の完全一致（§4） // en: iss must match exactly (§4)
		Audience:    opts.Audience,    // aud に自分が含まれること（§4） // en: aud must include this resource server (§4)
		RequireExp:  true,             // 現在時刻が exp より前であること（§4） // en: the current time must be before exp (§4)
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
	// en: The claims that are REQUIRED by §2.2 must be present.
	// en: They are not part of the validation steps in §4, but RFC 9701 §8.1 asks the resource server to
	// en: confirm that "all the claims that an access token minimally needs" are present.
	// en: iss / exp / aud have already been checked by ParseAndValidate above.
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
