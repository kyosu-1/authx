package oauth

import (
	"net/http"
	"strings"
)

// リソースサーバー側で Bearer トークンを受け取る処理（RFC 6750）。
// トークンの中身の検証（署名・期限・aud・scope など）はここでは扱わない。
// en: Handling of Bearer tokens received at the resource server (RFC 6750).
// en: Validating the token contents (signature, expiry, aud, scope, and so on) is not covered here.

// #region bearer-error
// BearerError はリソースサーバーが返すエラー（RFC 6750 §3.1）。
// Code が空のときは「認証情報がそもそも無い」ことを表し、エラーコードを付けない。
// en: BearerError is the error returned by the resource server (RFC 6750 §3.1).
// en: When Code is empty it means "there were no credentials at all", and no error code is attached.
type BearerError struct {
	Status      int
	Code        string // invalid_request / invalid_token / insufficient_scope
	Description string // 開発者向けの説明。エンドユーザーに表示するものではない // en: Developer-facing description. Not meant to be shown to end users
	Scope       string // insufficient_scope のとき、必要なスコープ // en: Required scope when the code is insufficient_scope
}

// #endregion bearer-error

func (e *BearerError) Error() string {
	if e.Code == "" {
		return "bearer: no credentials"
	}
	return "bearer: " + e.Code + ": " + e.Description
}

// #region bearer-extract
// BearerToken はリクエストの Authorization ヘッダーからアクセストークンを取り出す（RFC 6750 §2.1）。
//
// クエリパラメータ（?access_token=...）の方法は受け付けない。URL はログや履歴に残りやすく、
// RFC 9700 §4.3.2 はクライアントがクエリでトークンを送ることを禁じている（MUST NOT）。
// フォーム本文の方法（RFC 6750 §2.2）もこの実装では受け付けない（リソースサーバーの対応は MAY）。
// en: BearerToken extracts the access token from the request's Authorization header (RFC 6750 §2.1).
// en:
// en: The query parameter method (?access_token=...) is not accepted. URLs tend to remain in logs and history,
// en: and RFC 9700 §4.3.2 forbids clients from sending tokens in the query (MUST NOT).
// en: The form body method (RFC 6750 §2.2) is also not accepted by this implementation (support on the resource server is MAY).
func BearerToken(r *http.Request) (string, *BearerError) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		// 認証情報がない要求にはエラーコードを含めない（RFC 6750 §3.1 の SHOULD NOT）
		// en: Do not include an error code for a request without credentials (SHOULD NOT in RFC 6750 §3.1)
		return "", &BearerError{Status: http.StatusUnauthorized}
	}
	if len(values) > 1 {
		return "", &BearerError{Status: http.StatusBadRequest, Code: "invalid_request",
			Description: "multiple Authorization header fields"}
	}
	// 認証スキーム名は大文字・小文字を区別しない（RFC 9110 §11.1）
	// en: The authentication scheme name is case-insensitive (RFC 9110 §11.1)
	scheme, rest, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		// Bearer 以外のスキーム（Basic など）は「Bearer の認証情報がない」扱いにする
		// en: Treat schemes other than Bearer (such as Basic) as "no Bearer credentials"
		return "", &BearerError{Status: http.StatusUnauthorized}
	}
	token := strings.TrimLeft(rest, " ") // credentials = "Bearer" 1*SP b64token
	if !isB64Token(token) {
		return "", &BearerError{Status: http.StatusBadRequest, Code: "invalid_request",
			Description: "malformed bearer token"}
	}
	return token, nil
}

// isB64Token は RFC 6750 §2.1 の b64token 構文を満たすか確認する。
// en: isB64Token reports whether s satisfies the b64token syntax of RFC 6750 §2.1.
//
//	b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
func isB64Token(s string) bool {
	i := 0
	for i < len(s) {
		c := s[i]
		if ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/' {
			i++
			continue
		}
		break
	}
	if i == 0 {
		return false
	}
	for ; i < len(s); i++ {
		if s[i] != '=' {
			return false
		}
	}
	return true
}

// #endregion bearer-extract

// #region challenge
// Challenge は WWW-Authenticate ヘッダーの値を組み立てる（RFC 6750 §3）。
// en: Challenge builds the value of the WWW-Authenticate header (RFC 6750 §3).
//
//	WWW-Authenticate: Bearer realm="example", error="invalid_token", error_description="..."
func (e *BearerError) Challenge(realm string) string {
	var params []string
	add := func(name, value string) {
		// 値に使える文字は %x20-21 / %x23-5B / %x5D-7E（RFC 6750 §3）。
		// '"' と '\' を含まないので、そのまま引用符で囲める。
		// en: The characters allowed in a value are %x20-21 / %x23-5B / %x5D-7E (RFC 6750 §3).
		// en: Since it contains neither '"' nor '\', it can be wrapped in quotes as is.
		if value != "" && isChallengeValue(value) {
			params = append(params, name+`="`+value+`"`)
		}
	}
	add("realm", realm)
	if e.Code != "" {
		add("error", e.Code)
		add("error_description", e.Description)
		add("scope", e.Scope)
	}
	if len(params) == 0 {
		// スキームの後には 1 つ以上の auth-param が必要（RFC 6750 §3）。
		// realm が指定されなかった場合の既定値（値はこの実装の選択）。
		// en: At least one auth-param is required after the scheme (RFC 6750 §3).
		// en: The default used when no realm is given (the value is a choice of this implementation).
		return `Bearer realm="api"`
	}
	return "Bearer " + strings.Join(params, ", ")
}

// WriteError は RFC 6750 §3 のエラー応答を書く。認証情報がない要求や、
// アクセスを許可できないトークンへの応答には WWW-Authenticate を含めなければならない（MUST）。
// en: WriteError writes an error response per RFC 6750 §3. Responses to requests without credentials, or
// en: to tokens that cannot be granted access, MUST include WWW-Authenticate.
func WriteError(w http.ResponseWriter, realm string, e *BearerError) {
	w.Header().Set("WWW-Authenticate", e.Challenge(realm))
	w.WriteHeader(e.Status)
}

// #endregion challenge

func isChallengeValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
