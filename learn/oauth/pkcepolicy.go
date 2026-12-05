package oauth

import "errors"

// 認可サーバー側の PKCE の扱い。PKCE ダウングレード攻撃（RFC 9700 §4.8）を防ぐための判定を
// 認可エンドポイントとトークンエンドポイントに分けて実装する。
// en: PKCE handling on the authorization server side. The checks to prevent PKCE downgrade attacks (RFC 9700 §4.8) are
// en: implemented separately for the authorization endpoint and the token endpoint.

// PKCE の検証エラー。どれもトークンエンドポイントでは invalid_grant、
// 認可エンドポイントでは invalid_request として返す。
// en: PKCE validation errors. All of them are returned as invalid_grant at the token endpoint,
// en: and as invalid_request at the authorization endpoint.
var (
	ErrPKCERequired           = errors.New("pkce: code_challenge is required")
	ErrPKCEMethodNotSupported = errors.New("pkce: only S256 is supported")
	ErrPKCEUnexpectedVerifier = errors.New("pkce: code_verifier sent but no code_challenge was in the authorization request")
	ErrPKCEMissingVerifier    = errors.New("pkce: code_verifier is required")
	ErrPKCEMismatch           = errors.New("pkce: code_verifier does not match code_challenge")
)

// #region pkce-authorize
// CheckPKCEAtAuthorization は認可リクエストの code_challenge を確認する。
// require が true なら、code_challenge のないリクエストを拒否する（OAuth 2.1 draft §7.5.1.1）。
// 戻り値の challenge を認可コードに結び付けて保存する。
// en: CheckPKCEAtAuthorization checks the code_challenge of the authorization request.
// en: If require is true, reject a request without code_challenge (OAuth 2.1 draft §7.5.1.1).
// en: Store the returned challenge bound to the authorization code.
func CheckPKCEAtAuthorization(challenge, method string, require bool) (string, error) {
	if challenge == "" {
		if require {
			return "", ErrPKCERequired
		}
		return "", nil
	}
	// code_challenge_method を省略すると plain とみなされる（RFC 7636 §4.3）。
	// plain は認可リクエストを読める攻撃者（RFC 9700 §3 の A4）に無力なので受け付けない
	// （RFC 9700 §2.1.1、OAuth 2.1 draft §7.5.2）。
	// en: If code_challenge_method is omitted it is treated as plain (RFC 7636 §4.3).
	// en: plain is powerless against an attacker who can read the authorization request (A4 in RFC 9700 §3), so it is not accepted
	// en: (RFC 9700 §2.1.1, OAuth 2.1 draft §7.5.2).
	if method != "S256" {
		return "", ErrPKCEMethodNotSupported
	}
	return challenge, nil
}

// #endregion pkce-authorize

// #region pkce-token
// CheckPKCEAtToken はトークンリクエストの code_verifier を、認可コードに結び付けて
// 保存した code_challenge と照合する。
// en: CheckPKCEAtToken compares the code_verifier of the token request with the code_challenge
// en: stored bound to the authorization code.
func CheckPKCEAtToken(storedChallenge, verifier string) error {
	switch {
	case storedChallenge == "" && verifier != "":
		// 認可リクエストに code_challenge がなかったのに code_verifier が届いた。
		// PKCE ダウングレード攻撃の兆候なので拒否する（RFC 9700 §4.8.2 の MUST）。
		// en: A code_verifier arrived although the authorization request had no code_challenge.
		// en: This is a sign of a PKCE downgrade attack, so reject it (MUST in RFC 9700 §4.8.2).
		return ErrPKCEUnexpectedVerifier
	case storedChallenge == "" && verifier == "":
		// PKCE を使っていないフロー。PKCE を必須にしている認可サーバーでは、
		// そもそも CheckPKCEAtAuthorization の段階で止まっている。
		// en: A flow that does not use PKCE. An authorization server that requires PKCE
		// en: would already have stopped it at the CheckPKCEAtAuthorization stage.
		return nil
	case verifier == "":
		return ErrPKCEMissingVerifier
	}
	if err := ValidateCodeVerifier(verifier); err != nil {
		return err
	}
	if !VerifyS256(verifier, storedChallenge) {
		return ErrPKCEMismatch
	}
	return nil
}

// #endregion pkce-token
