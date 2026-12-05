package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
)

// #region verifier
// NewCodeVerifier は PKCE の code_verifier を生成する（RFC 7636 §4.1）。
//
// 仕様の推奨どおり、暗号論的乱数で 32 オクテットを作り base64url（パディングなし）で
// エンコードする。結果は 43 文字で、仕様が許す 43〜128 文字の範囲に収まる。
// en: NewCodeVerifier generates the PKCE code_verifier (RFC 7636 §4.1).
// en:
// en: As the spec recommends, it creates 32 octets from a cryptographic random source and encodes them
// en: in base64url (without padding). The result is 43 characters, within the 43 to 128 characters the spec allows.
func NewCodeVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// #endregion verifier

// #region challenge
// S256Challenge は code_verifier から code_challenge を計算する（RFC 7636 §4.2）。
//
//	code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))
//
// クライアントは S256 を使える限り S256 を使わなければならない（MUST）。
// "plain" は認可リクエストを盗み見られると verifier がそのまま漏れるので使わない
// （RFC 9700 §2.1.1）。
// en: S256Challenge computes the code_challenge from the code_verifier (RFC 7636 §4.2).
// en:
// en: A client MUST use S256 whenever it can.
// en: "plain" leaks the verifier as is if the authorization request is observed, so do not use it
// en: (RFC 9700 §2.1.1).
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// #endregion challenge

// ValidateCodeVerifier は code_verifier が RFC 7636 §4.1 の文字種・長さの制約を
// 満たすか確認する。
// en: ValidateCodeVerifier checks that the code_verifier satisfies the character set and
// en: length constraints of RFC 7636 §4.1.
func ValidateCodeVerifier(v string) error {
	if len(v) < 43 || len(v) > 128 {
		return errors.New("pkce: code_verifier must be 43-128 characters")
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == '~':
		default:
			return errors.New("pkce: code_verifier contains a character outside [A-Za-z0-9-._~]")
		}
	}
	return nil
}

// #region server-verify
// VerifyS256 は認可サーバー側の検証手順（RFC 7636 §4.6）。
// トークンリクエストで届いた code_verifier から challenge を計算し直し、
// 認可リクエスト時に保存した code_challenge と比較する。
// 一致しなければ認可サーバーは invalid_grant を返す。
// en: VerifyS256 is the verification step on the authorization server side (RFC 7636 §4.6).
// en: It recomputes the challenge from the code_verifier that arrived in the token request, and compares it
// en: with the code_challenge stored at the time of the authorization request.
// en: If they do not match, the authorization server returns invalid_grant.
func VerifyS256(verifier, storedChallenge string) bool {
	got := S256Challenge(verifier)
	return subtle.ConstantTimeCompare([]byte(got), []byte(storedChallenge)) == 1
}

// #endregion server-verify
