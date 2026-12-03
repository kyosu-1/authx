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
type IDTokenClaims struct {
	Issuer    string            `json:"iss"`       // 必須。発行した OP の issuer 識別子
	Subject   string            `json:"sub"`       // 必須。OP 内でユーザーを一意に識別する値
	Audience  jose.Audience     `json:"aud"`       // 必須。この ID トークンの受け取り手。RP の client_id を含む
	ExpiresAt *jose.NumericDate `json:"exp"`       // 必須。有効期限
	IssuedAt  *jose.NumericDate `json:"iat"`       // 必須。発行時刻
	AuthTime  *jose.NumericDate `json:"auth_time"` // ユーザーが実際に認証した時刻
	Nonce     string            `json:"nonce"`     // 認証リクエストの nonce をそのまま返したもの
	ACR       string            `json:"acr"`       // 認証コンテキストクラス（どの強さの認証を満たしたか）
	AMR       []string          `json:"amr"`       // 認証方式（パスワード、OTP など）
	AZP       string            `json:"azp"`       // 認可された当事者（拡張仕様で使う）
	AtHash    string            `json:"at_hash"`   // アクセストークンのハッシュ
	NotBefore *jose.NumericDate `json:"nbf"`       // JWT の nbf（RFC 7519 §4.1.5）。ID トークンでは通常使わない
}

// #endregion claims

// #region keyset
// KeySet は ID トークンの署名検証に使う OP の公開鍵を返す。
//
// kid は JWS ヘッダの kid。知らない kid が来たら jwks_uri から取り直す、という
// 鍵のローテーションへの追従（OIDC Core §10.1.1）は実装側が担う
// （NewRemoteKeySet が返す *jose.KeySetCache）。
type KeySet interface {
	KeySet(ctx context.Context, kid string) (*jose.JWKSet, error)
}

// #endregion keyset

// StaticKeySet は固定の JWK Set を返す KeySet。テストや、鍵を事前に配布されている場合に使う。
type StaticKeySet struct{ Set *jose.JWKSet }

func (s StaticKeySet) KeySet(context.Context, string) (*jose.JWKSet, error) { return s.Set, nil }

// #region validator
// Validator は、ある OP が発行し、ある RP（client_id）に宛てた ID トークンを検証する。
// 値は事前に（Discovery とクライアント登録で）決まっているものだけを入れる。
type Validator struct {
	// Issuer は Discovery で確認済みの OP の issuer 識別子（OIDC Discovery §4.3）。
	Issuer string
	// ClientID はこの RP の client_id。
	ClientID string
	// Keys は OP の公開鍵（jwks_uri から取得したもの）。
	Keys KeySet
	// AllowedAlgs は受け入れる署名アルゴリズム。空なら RS256 だけを受け入れる
	// （OIDC Core §3.1.3.7 の既定値。"none" は決して入れない）。
	AllowedAlgs []string
	// TrustedAudiences は、aud に client_id 以外が含まれていても受け入れてよい値。
	// 通常は空のままにする。
	TrustedAudiences []string
	// CheckAuthorizedParty が true なら、azp があるときに自分の client_id と一致することを要求する
	// （OIDC Core §3.1.3.7 の手順 5）。azp を使う拡張仕様を使わないなら false のままでよい。
	CheckAuthorizedParty bool
	// Leeway は時計のずれの許容幅。数分以内にする（OIDC Core §2 の exp の説明）。
	Leeway time.Duration
	// MaxIssuedAtAge が 0 でなければ、iat が現在時刻からこれ以上離れたトークンを拒否する
	// （OIDC Core §3.1.3.7 の手順 10。許容範囲はクライアントが決める）。
	MaxIssuedAtAge time.Duration
	// Now は現在時刻（テスト用）。nil なら time.Now。
	Now func() time.Time
}

// AuthRequest は、この ID トークンを得るために送った認証リクエストの内容。
// ログイン開始時にサーバー側へ保存しておき、コールバックで取り出して渡す。
type AuthRequest struct {
	// Nonce は認証リクエストで送った nonce。
	Nonce string
	// MaxAge は認証リクエストで送った max_age。送っていなければ nil。
	MaxAge *time.Duration
	// RequireAuthTime は auth_time を Essential Claim として要求したかどうか。
	RequireAuthTime bool
	// ACRValues が空でなければ、acr がこのいずれかであることを要求する。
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
func (v *Validator) Validate(ctx context.Context, rawIDToken string, req AuthRequest) (*IDTokenClaims, error) {
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}

	// #region validate-signature
	// 手順 1: 暗号化された ID トークン（JWE、5 つのパート）はこの実装では扱わない。
	// 手順 6〜8: 署名を検証する。署名を確かめる前のペイロードは誰でも書けるので、
	// クレームを読むのは署名検証が成功してから。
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
	if c.Issuer != v.Issuer {
		return nil, fmt.Errorf("%w: got %q", ErrIssuer, c.Issuer)
	}
	// sub は必須クレーム（OIDC Core §2）。
	if c.Subject == "" {
		return nil, fmt.Errorf("%w: sub", ErrMissingClaim)
	}
	// #endregion validate-iss

	// #region validate-aud
	// 手順 3: aud に自分の client_id が含まれていなければ拒否する（MUST）。
	// 信頼していない別の受け取り手が含まれている場合も拒否する（MUST）。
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
	if v.CheckAuthorizedParty && c.AZP != "" && c.AZP != v.ClientID {
		return nil, fmt.Errorf("%w: %q", ErrAuthorizedParty, c.AZP)
	}
	// #endregion validate-azp

	// #region validate-exp
	// 手順 9: 現在時刻は exp より前でなければならない（MUST）。exp は必須クレーム。
	if c.ExpiresAt == nil {
		return nil, fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	if !now.Before(c.ExpiresAt.Time().Add(v.Leeway)) {
		return nil, ErrExpired
	}
	// nbf があれば、その時刻より前のトークンは受け入れない（RFC 7519 §4.1.5）。
	if c.NotBefore != nil && now.Add(v.Leeway).Before(c.NotBefore.Time()) {
		return nil, ErrNotYetValid
	}
	// #endregion validate-exp

	// #region validate-iat
	// 手順 10: iat は必須クレーム。現在時刻から離れすぎたトークンを拒否してよい。
	// こうすると、リプレイ検知のために nonce を覚えておく期間を限定できる。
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
	if req.Nonce != "" || c.Nonce != "" {
		if subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(req.Nonce)) != 1 {
			return nil, ErrNonce
		}
	}
	// #endregion validate-nonce

	// #region validate-acr
	// 手順 12: acr を要求したなら、返ってきた値が適切か確認すべき（SHOULD）。
	if len(req.ACRValues) > 0 && !slices.Contains(req.ACRValues, c.ACR) {
		return nil, fmt.Errorf("%w: %q", ErrACR, c.ACR)
	}
	// #endregion validate-acr

	// #region validate-auth-time
	// 手順 13: max_age を送った（または auth_time を要求した）なら、auth_time を確認し、
	// 時間が経ちすぎていれば再認証を求めるべき（SHOULD）。max_age を送った場合、
	// OP は auth_time を必ず含めることになっている（OIDC Core §3.1.2.1）。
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
