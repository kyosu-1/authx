package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

// クライアント認証 JWT（private_key_jwt）の学習用実装。
// 仕様: RFC 7521 §4.2, RFC 7523 §2.2 / §3, RFC 10070 §4, OpenID Connect Core 1.0 §9。
// 署名アルゴリズムは ES256 だけに絞っている。実際のアプリでは検証済みの JOSE ライブラリを使う。
// en: A learning implementation of the client authentication JWT (private_key_jwt).
// en: Specs: RFC 7521 §4.2, RFC 7523 §2.2 / §3, RFC 10070 §4, OpenID Connect Core 1.0 §9.
// en: The signing algorithm is limited to ES256 only. Real applications should use a vetted JOSE library.

// ClientAssertionType は client_assertion_type パラメータの値（RFC 7523 §2.2）。
// en: ClientAssertionType is the value of the client_assertion_type parameter (RFC 7523 §2.2).
const ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// ClientAuthJWTType は RFC 10070 §4 で定義された明示的な型（typ ヘッダー）。
// en: ClientAuthJWTType is the explicit type (typ header) defined in RFC 10070 §4.
const ClientAuthJWTType = "client-authentication+jwt"

type clientAssertionHeader struct {
	Typ string `json:"typ,omitempty"`
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
}

type clientAssertionClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Iat int64           `json:"iat,omitempty"`
	Exp int64           `json:"exp"`
	Jti string          `json:"jti,omitempty"`
}

// #region client-assertion
// NewClientAssertion はクライアント認証用の JWT を作り、ES256 で署名する。
//
// asIssuer には認可サーバーの issuer 識別子（RFC 8414）を渡す。
// トークンエンドポイントの URL を渡してはならない（RFC 10070 §4 の MUST NOT）。
// en: NewClientAssertion creates a JWT for client authentication and signs it with ES256.
// en:
// en: Pass the authorization server's issuer identifier (RFC 8414) as asIssuer.
// en: Do not pass the token endpoint URL (MUST NOT in RFC 10070 §4).
func NewClientAssertion(key *ecdsa.PrivateKey, keyID, clientID, asIssuer string, now time.Time) (string, error) {
	jti, err := randomString(16)
	if err != nil {
		return "", err
	}
	// aud は issuer 識別子を「唯一の値」として持つ（RFC 10070 §4）
	// en: aud has the issuer identifier as its "sole value" (RFC 10070 §4)
	aud, _ := json.Marshal(asIssuer)
	header := clientAssertionHeader{
		Typ: ClientAuthJWTType, // 明示的な型を付ける（RFC 10070 §4 の SHOULD） // en: Set an explicit type (SHOULD in RFC 10070 §4)
		Alg: "ES256",
		Kid: keyID,
	}
	claims := clientAssertionClaims{
		Iss: clientID, // iss と sub はどちらも client_id（RFC 7523 §3 / OIDC Core §9） // en: iss and sub are both the client_id (RFC 7523 §3 / OIDC Core §9)
		Sub: clientID,
		Aud: aud,
		Iat: now.Unix(),
		Exp: now.Add(time.Minute).Unix(), // 使い捨てなので短く // en: Short, since it is single-use
		Jti: jti,                         // 再利用検知用の一意な ID（OIDC Core §9 では REQUIRED） // en: Unique ID for replay detection (REQUIRED in OIDC Core §9)
	}
	return signES256(key, header, claims)
}

// #endregion client-assertion

// #region assertion-form
// SetClientAssertion はトークンリクエストのフォームにクライアント認証 JWT を入れる（RFC 7521 §4.2）。
// client_id は省略できるが、入れるなら JWT の sub と同じクライアントを指していなければならない。
// 同じリクエストで Basic 認証など別の認証方式を併用してはならない（RFC 6749 §2.3 の MUST NOT）。
// en: SetClientAssertion puts the client authentication JWT into the token request form (RFC 7521 §4.2).
// en: client_id may be omitted, but if included it MUST identify the same client as the JWT's sub.
// en: Another authentication method such as Basic MUST NOT be used together in the same request (RFC 6749 §2.3).
func SetClientAssertion(form url.Values, assertion string) {
	form.Set("client_assertion_type", ClientAssertionType)
	form.Set("client_assertion", assertion)
	form.Del("client_secret")
}

// #endregion assertion-form

// クライアント認証 JWT の検証エラー。
// en: Validation error of the client authentication JWT.
var (
	ErrAssertionMalformed = errors.New("client assertion: malformed")
	ErrAssertionSignature = errors.New("client assertion: invalid signature")
	ErrAssertionAudience  = errors.New("client assertion: aud must be exactly the issuer identifier")
	ErrAssertionClaims    = errors.New("client assertion: invalid claims")
	ErrAssertionExpired   = errors.New("client assertion: expired")
)

// #region verify-assertion
// VerifyClientAssertion は認可サーバー側でクライアント認証 JWT を検証する（RFC 7523 §3 / RFC 10070 §4）。
// pub は事前に登録されたクライアントの公開鍵。jti による再利用検知は呼び出し側で行う。
// en: VerifyClientAssertion verifies the client authentication JWT on the authorization server side (RFC 7523 §3 / RFC 10070 §4).
// en: pub is the client's pre-registered public key. Replay detection by jti is done by the caller.
func VerifyClientAssertion(assertion string, pub *ecdsa.PublicKey, clientID, issuer string, now time.Time) error {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return ErrAssertionMalformed
	}
	var h clientAssertionHeader
	if err := decodeSegment(parts[0], &h); err != nil {
		return ErrAssertionMalformed
	}
	// alg はクライアント登録で決めたものだけを受け入れる。JWT の値を信用して切り替えない。
	// en: Accept only the alg decided at client registration. Do not switch based on the value in the JWT.
	if h.Alg != "ES256" {
		return fmt.Errorf("%w: unexpected alg %q", ErrAssertionMalformed, h.Alg)
	}
	// typ が付いていれば値を確認する。付いていない JWT を拒否することは
	// 相互運用性の理由で推奨されない（RFC 10070 §4 の NOT RECOMMENDED）。
	// en: If typ is present, check its value. Rejecting a JWT without typ is
	// en: NOT RECOMMENDED for interoperability reasons (RFC 10070 §4).
	if h.Typ != "" && !strings.EqualFold(h.Typ, ClientAuthJWTType) {
		return fmt.Errorf("%w: unexpected typ %q", ErrAssertionMalformed, h.Typ)
	}
	if !verifyES256(pub, parts[0]+"."+parts[1], parts[2]) {
		return ErrAssertionSignature
	}
	var c clientAssertionClaims
	if err := decodeSegment(parts[1], &c); err != nil {
		return ErrAssertionMalformed
	}
	if c.Iss != clientID || c.Sub != clientID {
		return fmt.Errorf("%w: iss and sub must be the client_id", ErrAssertionClaims)
	}
	if !audIsSoleValue(c.Aud, issuer) {
		return ErrAssertionAudience
	}
	if c.Exp == 0 || !now.Before(time.Unix(c.Exp, 0)) {
		return ErrAssertionExpired
	}
	return nil
}

// audIsSoleValue は aud が issuer だけを含むか確認する。
// 文字列でも 1 要素の配列でもよいが、他の値が混ざっていれば拒否する。
// en: audIsSoleValue checks that aud contains only the issuer.
// en: It may be a string or a one-element array, but reject it if other values are mixed in.
func audIsSoleValue(raw json.RawMessage, issuer string) bool {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s == issuer // 単純な文字列比較（RFC 3986 §6.2.1） // en: Plain string comparison (RFC 3986 §6.2.1)
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return len(arr) == 1 && arr[0] == issuer
	}
	return false
}

// #endregion verify-assertion

func signES256(key *ecdsa.PrivateKey, header, claims any) (string, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return "", errors.New("ES256 requires a P-256 key")
	}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	// JWS の ES256 署名は R と S をそれぞれ 32 バイトで連結した形（RFC 7518 §3.4）
	// en: The ES256 signature of a JWS is R and S concatenated at 32 bytes each (RFC 7518 §3.4)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func verifyES256(pub *ecdsa.PublicKey, input, sigB64 string) bool {
	if pub == nil || pub.Curve != elliptic.P256() {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(input))
	return ecdsa.Verify(pub, digest[:], r, s)
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
