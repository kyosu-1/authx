package jwtmiddleware

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
)

type contextKey struct{}

// FromContext は Authenticate が検証したアクセストークンを取り出す。
// en: FromContext returns the access token that Authenticate validated.
func FromContext(ctx context.Context) (*AccessToken, bool) {
	at, ok := ctx.Value(contextKey{}).(*AccessToken)
	return at, ok
}

// #region bearer
// bearerToken は Authorization ヘッダから Bearer トークンを取り出す（RFC 6750 §2.1）。
//
//	found=false: Bearer の認証情報がない（ヘッダがない、別の方式）
//	found=true, ok=false: Bearer だが書式が不正
//
// en: bearerToken extracts the Bearer token from the Authorization header (RFC 6750 §2.1).
// en:
// en: 	found=false: there are no Bearer credentials (no header, or a different scheme)
// en: 	found=true, ok=false: it is Bearer, but the format is invalid
func bearerToken(r *http.Request) (token string, found, ok bool) {
	h := r.Header.Get("Authorization")
	scheme, rest, _ := strings.Cut(h, " ")
	// 認証方式の名前は大文字小文字を区別しない（RFC 9110 §11.1）
	// en: The authentication scheme name is case-insensitive (RFC 9110 §11.1)
	if !strings.EqualFold(scheme, "Bearer") {
		return "", false, false
	}
	token = strings.TrimLeft(rest, " ")
	if token == "" || !isB64Token(token) {
		return "", true, false
	}
	return token, true, true
}

// isB64Token は RFC 6750 §2.1 の b64token の文字だけでできているかを確かめる。
// en: isB64Token checks that s consists only of characters allowed in b64token (RFC 6750 §2.1).
//
//	b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
func isB64Token(s string) bool {
	s = strings.TrimRight(s, "=")
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("-._~+/", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// #endregion bearer

// #region authenticate
// Authenticate は、有効なアクセストークンを持つリクエストだけを next に通すミドルウェア。
// 検証済みのトークンは FromContext で取り出せる。
// en: Authenticate is middleware that passes only requests carrying a valid access token on to next.
// en: The validated token can be retrieved with FromContext.
func (v *Validator) Authenticate(realm string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, found, ok := bearerToken(r)
		switch {
		case !found:
			// 認証情報がない。エラーコードは付けない（RFC 6750 §3.1）
			// en: No credentials. Do not include an error code (RFC 6750 §3.1)
			challenge(w, http.StatusUnauthorized, realm, "", "", "")
			return
		case !ok:
			challenge(w, http.StatusBadRequest, realm, "invalid_request", "malformed Authorization header", "")
			return
		}
		at, err := v.Validate(r.Context(), token)
		if err != nil {
			// 失敗の理由はログにだけ残し、クライアントには細かく教えない
			// en: Record the reason for the failure only in the log, and do not tell the client the details
			slog.InfoContext(r.Context(), "access token rejected", "err", err)
			challenge(w, http.StatusUnauthorized, realm, "invalid_token", "the access token is invalid", "")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, at)))
	})
}

// #endregion authenticate

// #region require-scope
// RequireScope は、アクセストークンが scope を持っているリクエストだけを next に通す。
// Authenticate の内側で使う。
// en: RequireScope is middleware that passes only requests whose access token has scope on to next.
// en: Use it inside Authenticate.
func RequireScope(realm, scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at, ok := FromContext(r.Context())
		if !ok {
			challenge(w, http.StatusUnauthorized, realm, "", "", "")
			return
		}
		if !at.HasScope(scope) {
			// トークン自体は有効だが権限が足りない: 403 + insufficient_scope（RFC 6750 §3.1）
			// en: The token itself is valid but the permission is insufficient: 403 + insufficient_scope (RFC 6750 §3.1)
			challenge(w, http.StatusForbidden, realm, "insufficient_scope", "", scope)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// #endregion require-scope

// #region challenge
// challenge は WWW-Authenticate ヘッダ付きのエラーレスポンスを返す（RFC 6750 §3）。
// 値は固定の文字列だけを使う。トークンの中身や検証エラーの詳細を埋め込むと、
// 引用符などで書式が壊れたり、攻撃者に手がかりを与えたりする。
// en: challenge returns an error response with a WWW-Authenticate header (RFC 6750 §3).
// en: Use only fixed strings for the values. Embedding the token contents or validation error details
// en: can break the format (for example with quotation marks) or give an attacker hints.
func challenge(w http.ResponseWriter, status int, realm, code, description, scope string) {
	params := []string{`realm="` + realm + `"`}
	if code != "" {
		params = append(params, `error="`+code+`"`)
	}
	if description != "" {
		params = append(params, `error_description="`+description+`"`)
	}
	if scope != "" {
		params = append(params, `scope="`+scope+`"`)
	}
	w.Header().Set("WWW-Authenticate", "Bearer "+strings.Join(params, ", "))
	http.Error(w, http.StatusText(status), status)
}

// #endregion challenge
