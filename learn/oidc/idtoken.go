package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/kyosu-1/authx/learn/jose"
)

// #region claims
// IDTokenClaims は ID トークンのクレーム（OIDC Core §2）。
// en: IDTokenClaims holds the claims of an ID Token (OIDC Core §2).
type IDTokenClaims struct {
	Issuer    string            `json:"iss"`       // 必須。発行した OP の issuer 識別子 // en: REQUIRED. Issuer identifier of the OP that issued the token
	Subject   string            `json:"sub"`       // 必須。OP 内でユーザーを一意に識別する値 // en: REQUIRED. Value that uniquely identifies the user within the OP
	Audience  jose.Audience     `json:"aud"`       // 必須。この ID トークンの受け取り手。RP の client_id を含む // en: REQUIRED. Recipients of this ID Token. Includes the RP's client_id
	ExpiresAt *jose.NumericDate `json:"exp"`       // 必須。有効期限 // en: REQUIRED. Expiration time
	IssuedAt  *jose.NumericDate `json:"iat"`       // 必須。発行時刻 // en: REQUIRED. Issued-at time
	AuthTime  *jose.NumericDate `json:"auth_time"` // ユーザーが実際に認証した時刻 // en: time at which the user actually authenticated
	Nonce     string            `json:"nonce"`     // 認証リクエストの nonce をそのまま返したもの // en: the nonce from the authentication request, returned as is
	ACR       string            `json:"acr"`       // 認証コンテキストクラス（どの強さの認証を満たしたか） // en: authentication context class (which strength of authentication was satisfied)
	AMR       []string          `json:"amr"`       // 認証方式（パスワード、OTP など） // en: authentication methods (password, OTP, etc.)
	AZP       string            `json:"azp"`       // 認可された当事者（拡張仕様で使う） // en: authorized party (used by extension specifications)
	AtHash    string            `json:"at_hash"`   // アクセストークンのハッシュ // en: hash of the access token
	NotBefore *jose.NumericDate `json:"nbf"`       // JWT の nbf（RFC 7519 §4.1.5）。ID トークンでは通常使わない // en: nbf of the JWT (RFC 7519 §4.1.5). Not normally used in ID Tokens
}

// #endregion claims

// #region keyset
// KeySet は ID トークンの署名検証に使う OP の公開鍵を返す。
//
// kid は JWS ヘッダの kid。知らない kid が来たら jwks_uri から取り直す、という
// 鍵のローテーションへの追従（OIDC Core §10.1.1）は実装側が担う
// （NewRemoteKeySet が返す *jose.KeySetCache）。
// en: KeySet returns the OP's public keys used to verify the ID Token signature.
// en:
// en: kid is the kid from the JWS header. Following key rotation (OIDC Core §10.1.1), that is,
// en: re-fetching from jwks_uri when an unknown kid arrives, is the implementation's job
// en: (the *jose.KeySetCache returned by NewRemoteKeySet).
type KeySet interface {
	KeySet(ctx context.Context, kid string) (*jose.JWKSet, error)
}

// #endregion keyset

// StaticKeySet は固定の JWK Set を返す KeySet。テストや、鍵を事前に配布されている場合に使う。
// en: StaticKeySet is a KeySet that returns a fixed JWK Set. Use it in tests or when the keys are distributed in advance.
type StaticKeySet struct{ Set *jose.JWKSet }

func (s StaticKeySet) KeySet(context.Context, string) (*jose.JWKSet, error) { return s.Set, nil }

// #region validator
// Validator は、ある OP が発行し、ある RP（client_id）に宛てた ID トークンを検証する。
// 値は事前に（Discovery とクライアント登録で）決まっているものだけを入れる。
// en: Validator validates ID Tokens issued by a given OP and addressed to a given RP (client_id).
// en: Put in it only values that are decided in advance (through Discovery and client registration).
type Validator struct {
	// Issuer は Discovery で確認済みの OP の issuer 識別子（OIDC Discovery §4.3）。
	// en: Issuer is the OP's issuer identifier, confirmed through Discovery (OIDC Discovery §4.3).
	Issuer string
	// ClientID はこの RP の client_id。
	// en: ClientID is this RP's client_id.
	ClientID string
	// Keys は OP の公開鍵（jwks_uri から取得したもの）。
	// en: Keys holds the OP's public keys (fetched from jwks_uri).
	Keys KeySet
	// AllowedAlgs は受け入れる署名アルゴリズム。空なら RS256 だけを受け入れる
	// （OIDC Core §3.1.3.7 の既定値。"none" は決して入れない）。
	// en: AllowedAlgs is the set of accepted signature algorithms. If empty, only RS256 is accepted
	// en: (the default in OIDC Core §3.1.3.7. Never include "none").
	AllowedAlgs []string
	// TrustedAudiences は、aud に client_id 以外が含まれていても受け入れてよい値。
	// 通常は空のままにする。
	// en: TrustedAudiences are the values that may appear in aud besides client_id and still be accepted.
	// en: Normally leave it empty.
	TrustedAudiences []string
	// CheckAuthorizedParty が true なら、azp があるときに自分の client_id と一致することを要求する
	// （OIDC Core §3.1.3.7 の手順 5）。azp を使う拡張仕様を使わないなら false のままでよい。
	// en: If CheckAuthorizedParty is true, azp, when present, is required to match this RP's client_id
	// en: (step 5 of OIDC Core §3.1.3.7). If you do not use an extension specification that uses azp, leaving it false is fine.
	CheckAuthorizedParty bool
	// Leeway は時計のずれの許容幅。数分以内にする（OIDC Core §2 の exp の説明）。
	// en: Leeway is the tolerance for clock skew. Keep it within a few minutes (the description of exp in OIDC Core §2).
	Leeway time.Duration
	// MaxIssuedAtAge が 0 でなければ、iat が現在時刻からこれ以上離れたトークンを拒否する
	// （OIDC Core §3.1.3.7 の手順 10。許容範囲はクライアントが決める）。
	// en: If MaxIssuedAtAge is not 0, tokens whose iat is further than this from the current time are rejected
	// en: (step 10 of OIDC Core §3.1.3.7. The client decides the acceptable range).
	MaxIssuedAtAge time.Duration
	// Now は現在時刻（テスト用）。nil なら time.Now。
	// en: Now is the current time (for tests). If nil, time.Now is used.
	Now func() time.Time
}

// AuthRequest は、この ID トークンを得るために送った認証リクエストの内容。
// ログイン開始時にサーバー側へ保存しておき、コールバックで取り出して渡す。
// en: AuthRequest is the content of the authentication request that was sent to obtain this ID Token.
// en: Save it on the server when the login starts, and retrieve and pass it in at the callback.
type AuthRequest struct {
	// Nonce は認証リクエストで送った nonce。
	// en: Nonce is the nonce sent in the authentication request.
	Nonce string
	// MaxAge は認証リクエストで送った max_age。送っていなければ nil。
	// en: MaxAge is the max_age sent in the authentication request. nil if it was not sent.
	MaxAge *time.Duration
	// RequireAuthTime は auth_time を Essential Claim として要求したかどうか。
	// en: RequireAuthTime is whether auth_time was requested as an Essential Claim.
	RequireAuthTime bool
	// ACRValues が空でなければ、acr がこのいずれかであることを要求する。
	// en: If ACRValues is not empty, acr is required to be one of these.
	ACRValues []string
}

// #endregion validator

var (
	ErrIssuer             = errors.New("oidc: iss does not match the expected issuer")
	ErrAudience           = errors.New("oidc: aud does not contain the client_id")
	ErrUntrustedAudience  = errors.New("oidc: aud contains an untrusted audience")
	ErrAuthorizedParty    = errors.New("oidc: azp is not the client_id")
	ErrMissingClaim       = errors.New("oidc: required claim is missing")
	ErrExpired            = errors.New("oidc: ID token is expired")
	ErrNotYetValid        = errors.New("oidc: ID token is not yet valid")
	ErrIssuedAt           = errors.New("oidc: iat is too far from the current time")
	ErrNonce              = errors.New("oidc: nonce does not match")
	ErrACR                = errors.New("oidc: acr is not acceptable")
	ErrAuthTimeTooOld     = errors.New("oidc: auth_time is older than max_age; re-authentication is required")
	ErrSignatureInvalid   = errors.New("oidc: ID token signature is invalid")
	ErrUnsupportedIDToken = errors.New("oidc: unsupported ID token format")
)

// #region validate
// Validate はトークンレスポンスで受け取った ID トークンを、OIDC Core §3.1.3.7 の手順で検証する。
// 成功したら、検証済みのクレームを返す。
// en: Validate validates the ID Token received in the token response, following the steps of OIDC Core §3.1.3.7.
// en: On success, it returns the validated claims.
func (v *Validator) Validate(ctx context.Context, rawIDToken string, req AuthRequest) (*IDTokenClaims, error) {
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}

	// #region validate-signature
	// 手順 1: 暗号化された ID トークン（JWE、5 つのパート）はこの実装では扱わない。
	// 手順 6〜8: 署名を検証する。署名を確かめる前のペイロードは誰でも書けるので、
	// クレームを読むのは署名検証が成功してから。
	// en: Step 1: this implementation does not handle encrypted ID Tokens (JWE, 5 parts).
	// en: Steps 6-8: verify the signature. A payload read before the signature is checked could have
	// en: been written by anyone, so the claims are read only after signature verification succeeds.
	jws, err := jose.ParseCompact(rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedIDToken, err)
	}
	keys, err := v.Keys.KeySet(ctx, jws.Header.Kid)
	if err != nil {
		return nil, fmt.Errorf("oidc: fetching keys: %w", err)
	}
	algs := v.AllowedAlgs
	if len(algs) == 0 {
		algs = []string{"RS256"}
	}
	// 許可リストにないアルゴリズム（none や HS256 を含む）、jku/x5u/jwk ヘッダは learn/jose が拒否する
	// en: learn/jose rejects algorithms not on the allow list (including none and HS256) and the jku/x5u/jwk headers
	if _, err := jws.VerifyWithSet(keys, algs); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	var c IDTokenClaims
	if err := decodeClaims(jws.Payload, &c); err != nil {
		return nil, fmt.Errorf("oidc: invalid ID token claims: %w", err)
	}
	// #endregion validate-signature

	// #region validate-iss
	// 手順 2: iss は OP の issuer 識別子と完全一致しなければならない（MUST）。
	// 末尾のスラッシュの有無や大文字小文字の違いも「不一致」として扱う。
	// en: Step 2: iss MUST exactly match the OP's issuer identifier (MUST).
	// en: A difference in a trailing slash or in letter case is also treated as a mismatch.
	if c.Issuer != v.Issuer {
		return nil, fmt.Errorf("%w: got %q", ErrIssuer, c.Issuer)
	}
	// sub は必須クレーム（OIDC Core §2）。
	// en: sub is a REQUIRED claim (OIDC Core §2).
	if c.Subject == "" {
		return nil, fmt.Errorf("%w: sub", ErrMissingClaim)
	}
	// #endregion validate-iss

	// #region validate-aud
	// 手順 3: aud に自分の client_id が含まれていなければ拒否する（MUST）。
	// 信頼していない別の受け取り手が含まれている場合も拒否する（MUST）。
	// en: Step 3: reject if aud does not contain this RP's client_id (MUST).
	// en: Also reject if aud contains another audience that is not trusted (MUST).
	if !slices.Contains(c.Audience, v.ClientID) {
		return nil, ErrAudience
	}
	for _, a := range c.Audience {
		if a != v.ClientID && !slices.Contains(v.TrustedAudiences, a) {
			return nil, fmt.Errorf("%w: %q", ErrUntrustedAudience, a)
		}
	}
	// #endregion validate-aud

	// #region validate-azp
	// 手順 4〜5: azp はこの仕様の範囲外の拡張を使うときにだけ現れる。拡張を使わない
	// 実装は azp を無視してよい（OIDC Core §2）。確認する場合は、azp が自分の
	// client_id であることを確かめる。
	// en: Steps 4-5: azp appears only when an extension outside this specification is used.
	// en: An implementation that does not use such an extension MAY ignore azp (OIDC Core §2).
	// en: If it is checked, confirm that azp is this RP's own client_id.
	if v.CheckAuthorizedParty && c.AZP != "" && c.AZP != v.ClientID {
		return nil, fmt.Errorf("%w: %q", ErrAuthorizedParty, c.AZP)
	}
	// #endregion validate-azp

	// #region validate-exp
	// 手順 9: 現在時刻は exp より前でなければならない（MUST）。exp は必須クレーム。
	// en: Step 9: the current time MUST be before exp (MUST). exp is a REQUIRED claim.
	if c.ExpiresAt == nil {
		return nil, fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	if !now.Before(c.ExpiresAt.Time().Add(v.Leeway)) {
		return nil, ErrExpired
	}
	// nbf があれば、その時刻より前のトークンは受け入れない（RFC 7519 §4.1.5）。
	// en: If nbf is present, tokens are not accepted before that time (RFC 7519 §4.1.5).
	if c.NotBefore != nil && now.Add(v.Leeway).Before(c.NotBefore.Time()) {
		return nil, ErrNotYetValid
	}
	// #endregion validate-exp

	// #region validate-iat
	// 手順 10: iat は必須クレーム。現在時刻から離れすぎたトークンを拒否してよい。
	// こうすると、リプレイ検知のために nonce を覚えておく期間を限定できる。
	// en: Step 10: iat is a REQUIRED claim. Tokens too far from the current time MAY be rejected.
	// en: Doing so limits how long nonces must be remembered for replay detection.
	if c.IssuedAt == nil {
		return nil, fmt.Errorf("%w: iat", ErrMissingClaim)
	}
	if v.MaxIssuedAtAge > 0 {
		iat := c.IssuedAt.Time()
		if now.Sub(iat) > v.MaxIssuedAtAge+v.Leeway || iat.Sub(now) > v.Leeway {
			return nil, ErrIssuedAt
		}
	}
	// #endregion validate-iat

	// #region validate-nonce
	// 手順 11: 認証リクエストで nonce を送ったなら、ID トークンに同じ値の nonce が
	// なければならない（MUST）。逆に、送っていないのに nonce が入っている場合も、
	// 「送った値と等しい」とは言えないので拒否する（OIDC Core §2 の nonce の説明）。
	// en: Step 11: if a nonce was sent in the authentication request, the ID Token MUST contain a nonce
	// en: with the same value (MUST). Conversely, if none was sent but the ID Token contains a nonce,
	// en: it cannot be said to "equal the value that was sent", so it is rejected too
	// en: (the description of nonce in OIDC Core §2).
	if req.Nonce != "" || c.Nonce != "" {
		if subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(req.Nonce)) != 1 {
			return nil, ErrNonce
		}
	}
	// #endregion validate-nonce

	// #region validate-acr
	// 手順 12: acr を要求したなら、返ってきた値が適切か確認すべき（SHOULD）。
	// en: Step 12: if acr was requested, the returned value SHOULD be checked for acceptability.
	if len(req.ACRValues) > 0 && !slices.Contains(req.ACRValues, c.ACR) {
		return nil, fmt.Errorf("%w: %q", ErrACR, c.ACR)
	}
	// #endregion validate-acr

	// #region validate-auth-time
	// 手順 13: max_age を送った（または auth_time を要求した）なら、auth_time を確認し、
	// 時間が経ちすぎていれば再認証を求めるべき（SHOULD）。max_age を送った場合、
	// OP は auth_time を必ず含めることになっている（OIDC Core §3.1.2.1）。
	// en: Step 13: if max_age was sent (or auth_time was requested), check auth_time, and
	// en: re-authentication SHOULD be requested if too much time has passed. When max_age is sent,
	// en: the OP is required to always include auth_time (OIDC Core §3.1.2.1).
	if req.MaxAge != nil || req.RequireAuthTime {
		if c.AuthTime == nil {
			return nil, fmt.Errorf("%w: auth_time", ErrMissingClaim)
		}
		if req.MaxAge != nil && now.Sub(c.AuthTime.Time()) > *req.MaxAge+v.Leeway {
			return nil, ErrAuthTimeTooOld
		}
	}
	// #endregion validate-auth-time

	return &c, nil
}

// #endregion validate

// decodeClaims は JWT のクレームセットを、クレーム名の完全一致で IDTokenClaims に読み込む。
//
// encoding/json の Unmarshal は構造体のフィールド名を大文字小文字を区別せずに照合する
// （"ISS" や "Aud" も iss / aud として読んでしまう）。クレーム名は大文字小文字を区別する
// （RFC 7519 §7.3 の手順で比較する）ので、いったん map に読んでから名前を完全一致で引く。
// 重複したクレーム名は、Go の map への読み込みで最後のものが残る（RFC 7519 §4 が許す扱い）。
// en: decodeClaims reads a JWT claims set into IDTokenClaims, matching claim names exactly.
// en:
// en: encoding/json's Unmarshal matches struct field names case-insensitively
// en: (so "ISS" or "Aud" would also be read as iss / aud). Claim names are case-sensitive
// en: (compared following RFC 7519 §7.3), so the payload is first read into a map and names are looked up exactly.
// en: For duplicate claim names, the last one remains when read into a Go map (a treatment RFC 7519 §4 allows).
func decodeClaims(payload []byte, c *IDTokenClaims) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(payload, &m); err != nil {
		return err
	}
	if m == nil {
		return errors.New("claims set is not a JSON object")
	}
	rv := reflect.ValueOf(c).Elem()
	rt := rv.Type()
	for i := range rt.NumField() {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		raw, ok := m[name]
		if !ok || string(raw) == "null" {
			continue
		}
		if err := json.Unmarshal(raw, rv.Field(i).Addr().Interface()); err != nil {
			return fmt.Errorf("claim %q: %w", name, err)
		}
	}
	return nil
}
