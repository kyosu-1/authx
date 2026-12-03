package oauth

import "errors"

// 認可サーバー側の PKCE の扱い。PKCE ダウングレード攻撃（RFC 9700 §4.8）を防ぐための判定を
// 認可エンドポイントとトークンエンドポイントに分けて実装する。

// PKCE の検証エラー。どれもトークンエンドポイントでは invalid_grant、
// 認可エンドポイントでは invalid_request として返す。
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
	if method != "S256" {
		return "", ErrPKCEMethodNotSupported
	}
	return challenge, nil
}

// #endregion pkce-authorize

// #region pkce-token
// CheckPKCEAtToken はトークンリクエストの code_verifier を、認可コードに結び付けて
// 保存した code_challenge と照合する。
func CheckPKCEAtToken(storedChallenge, verifier string) error {
	switch {
	case storedChallenge == "" && verifier != "":
		// 認可リクエストに code_challenge がなかったのに code_verifier が届いた。
		// PKCE ダウングレード攻撃の兆候なので拒否する（RFC 9700 §4.8.2 の MUST）。
		return ErrPKCEUnexpectedVerifier
	case storedChallenge == "" && verifier == "":
		// PKCE を使っていないフロー。PKCE を必須にしている認可サーバーでは、
		// そもそも CheckPKCEAtAuthorization の段階で止まっている。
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
