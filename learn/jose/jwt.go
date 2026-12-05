package jose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// NumericDate は 1970-01-01T00:00:00Z からの秒数（RFC 7519 §2）。小数も許される。
// en: NumericDate is the number of seconds since 1970-01-01T00:00:00Z (RFC 7519 §2). Fractions are allowed.
type NumericDate float64

// maxNumericDate は受け入れる NumericDate の絶対値の上限（9999-12-31T23:59:59Z）。
// 巨大な値を int64 に変換するとオーバーフローして遠い過去・未来に化けるので、解析の時点で拒否する。
// en: maxNumericDate is the upper limit of the absolute value of a NumericDate that is accepted (9999-12-31T23:59:59Z).
// en: Converting a huge value to int64 overflows and turns into a time in the distant past or future, so reject it at parsing.
const maxNumericDate = 253402300799

func (d *NumericDate) UnmarshalJSON(b []byte) error {
	var f float64
	if err := json.Unmarshal(b, &f); err != nil {
		return errors.New("NumericDate must be a JSON number")
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > maxNumericDate {
		return fmt.Errorf("NumericDate out of range: %v", f)
	}
	*d = NumericDate(f)
	return nil
}

func (d NumericDate) Time() time.Time {
	sec, frac := math.Modf(float64(d))
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}

// Audience は aud クレーム。文字列 1 つか文字列の配列のどちらでもよい（RFC 7519 §4.1.3）。
// en: Audience is the aud claim. It may be either a single string or an array of strings (RFC 7519 §4.1.3).
type Audience []string

func (a *Audience) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*a = Audience{s}
		return nil
	}
	var ss []string
	if err := json.Unmarshal(b, &ss); err != nil {
		return errors.New(`aud must be a string or an array of strings`)
	}
	*a = ss
	return nil
}

// Claims は JWT の登録済みクレーム（RFC 7519 §4.1）。
// en: Claims holds the registered claims of a JWT (RFC 7519 §4.1).
type Claims struct {
	Issuer    string       `json:"iss,omitempty"`
	Subject   string       `json:"sub,omitempty"`
	Audience  Audience     `json:"aud,omitempty"`
	ExpiresAt *NumericDate `json:"exp,omitempty"`
	NotBefore *NumericDate `json:"nbf,omitempty"`
	IssuedAt  *NumericDate `json:"iat,omitempty"`
	ID        string       `json:"jti,omitempty"`
}

// #region validate-options
// ValidateOptions は、検証側が「何を受け入れるか」をあらかじめ決めておくための設定。
// en: ValidateOptions is the configuration with which the verifier decides in advance "what to accept".
type ValidateOptions struct {
	// AllowedAlgs は受け入れる署名アルゴリズム（RFC 8725 §3.1）。
	// en: AllowedAlgs lists the signature algorithms to accept (RFC 8725 §3.1).
	AllowedAlgs []string
	// Typ が空でなければ、ヘッダの typ がこの値と一致することを要求する（明示的な型付け、RFC 8725 §3.11）。
	// 比較は "application/" 接頭辞を省いた形・大文字小文字を区別せずに行う（RFC 7515 §4.1.9）。
	// en: If Typ is not empty, require the typ in the header to match it (explicit typing, RFC 8725 §3.11).
	// en: The comparison drops the "application/" prefix and is case-insensitive (RFC 7515 §4.1.9).
	Typ string
	// Issuer は期待する iss（RFC 8725 §3.8）。
	// en: Issuer is the expected iss (RFC 8725 §3.8).
	Issuer string
	// Audience は自分自身を表す値。aud にこれが含まれていなければ拒否する（RFC 7519 §4.1.3, RFC 8725 §3.9）。
	// en: Audience is a value that represents the verifier itself. Reject the token unless aud contains it (RFC 7519 §4.1.3, RFC 8725 §3.9).
	Audience string
	// RequireExp が true なら exp のないトークンを拒否する。
	// en: If RequireExp is true, reject a token without exp.
	RequireExp bool
	// Leeway は時計のずれの許容幅（RFC 7519 §4.1.4 の "small leeway"）。数分以内にする。
	// en: Leeway is the tolerance for clock skew (the "small leeway" of RFC 7519 §4.1.4). Keep it within a few minutes.
	Leeway time.Duration
	// Now は現在時刻（テスト用）。nil なら time.Now。
	// en: Now is the current time (for tests). If nil, time.Now is used.
	Now func() time.Time
}

// #endregion validate-options

var (
	ErrTyp      = errors.New("jwt: unexpected typ")
	ErrIssuer   = errors.New("jwt: unexpected issuer")
	ErrAudience = errors.New("jwt: audience does not include this recipient")
	ErrExpired  = errors.New("jwt: token is expired")
	ErrNotYet   = errors.New("jwt: token is not yet valid")
	ErrNoExp    = errors.New("jwt: missing exp")
)

// #region parse-jwt
// ParseAndValidate は JWT を検証し、ペイロードを claims（*Claims を埋め込んだ構造体など）に読み込む。
//
// 検証の順序:
//  1. JWS として解析し、許可したアルゴリズムと鍵で署名を検証する
//  2. typ を確認する（指定がある場合）
//  3. 署名が正しいと分かってから、ペイロードを JSON として解釈する
//  4. iss / aud / exp / nbf を確認する
//  5. 検証を通ったものだけを claims に読み込む
//
// en: ParseAndValidate validates a JWT and reads the payload into claims (such as a struct that embeds *Claims).
// en:
// en: Order of validation:
// en:  1. Parse it as a JWS, and verify the signature with an allowed algorithm and key
// en:  2. Check typ (if specified)
// en:  3. Only after the signature is known to be valid, interpret the payload as JSON
// en:  4. Check iss / aud / exp / nbf
// en:  5. Read into claims only what passed validation
func ParseAndValidate(token string, keys *JWKSet, opts ValidateOptions, claims any) (*JWS, error) {
	jws, err := ParseCompact(token)
	if err != nil {
		return nil, err
	}
	if _, err := jws.VerifyWithSet(keys, opts.AllowedAlgs); err != nil {
		return nil, err
	}
	if opts.Typ != "" && !typEqual(jws.Header.Typ, opts.Typ) {
		return nil, fmt.Errorf("%w: %q", ErrTyp, jws.Header.Typ)
	}
	// 検証に使う登録済みクレームは、メンバー名の完全一致で読む（RFC 7519 §7.3）
	// en: Read the registered claims used for validation by exact match of member names (RFC 7519 §7.3)
	var reg Claims
	if err := decodeJSONObject(jws.Payload, &reg); err != nil {
		return nil, fmt.Errorf("jwt: invalid claims set: %w", err)
	}
	if err := reg.Validate(opts); err != nil {
		return nil, err
	}
	// 呼び出し側の型（独自クレームを含む構造体など）への読み込みは encoding/json に任せる
	// en: Reading into the caller's type (such as a struct with custom claims) is left to encoding/json
	if err := json.Unmarshal(jws.Payload, claims); err != nil {
		return nil, fmt.Errorf("jwt: payload is not a JSON object: %w", err)
	}
	return jws, nil
}

// #endregion parse-jwt

// #region validate
// Validate は登録済みクレームを検証する。
// en: Validate validates the registered claims.
func (c *Claims) Validate(opts ValidateOptions) error {
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	if opts.Issuer != "" && c.Issuer != opts.Issuer { // 完全一致で比較する // en: compare by exact match
		return fmt.Errorf("%w: %q", ErrIssuer, c.Issuer)
	}
	if opts.Audience != "" && !slices.Contains(c.Audience, opts.Audience) {
		return ErrAudience
	}
	if c.ExpiresAt == nil {
		if opts.RequireExp {
			return ErrNoExp
		}
	} else if !now.Before(c.ExpiresAt.Time().Add(opts.Leeway)) {
		// 現在時刻が exp と同じかそれより後なら受け入れてはならない（RFC 7519 §4.1.4）
		// en: If the current time is the same as exp or later, it MUST NOT be accepted (RFC 7519 §4.1.4)
		return ErrExpired
	}
	if c.NotBefore != nil && now.Add(opts.Leeway).Before(c.NotBefore.Time()) {
		// 現在時刻が nbf より前なら受け入れてはならない（RFC 7519 §4.1.5）
		// en: If the current time is before nbf, it MUST NOT be accepted (RFC 7519 §4.1.5)
		return ErrNotYet
	}
	return nil
}

// #endregion validate

func typEqual(got, want string) bool {
	norm := func(s string) string {
		s = strings.ToLower(s)
		if !strings.Contains(s, "/") {
			return s
		}
		return strings.TrimPrefix(s, "application/")
	}
	return norm(got) == norm(want)
}
