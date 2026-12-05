package jose

import (
	"errors"
	"maps"
	"testing"
	"time"
)

func accessTokenFixture(t *testing.T) (*testSigner, *JWKSet, AccessTokenOptions, map[string]any) {
	t.Helper()
	s, set := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	opts := AccessTokenOptions{
		Issuer:      "https://as.example",
		Audience:    "https://api.example",
		AllowedAlgs: []string{"ES256"},
		Leeway:      30 * time.Second,
		Now:         func() time.Time { return now },
	}
	// RFC 9068 §2.2 の必須クレームをすべて持つアクセストークン
	// en: An access token that has every REQUIRED claim of RFC 9068 §2.2
	claims := map[string]any{
		"iss":       "https://as.example",
		"sub":       "user-1",
		"aud":       "https://api.example",
		"exp":       now.Unix() + 300,
		"iat":       now.Unix(),
		"jti":       "dbe39bf3a3ba4238a513f51d6e1691c4",
		"client_id": "photo-printer",
		"scope":     "photos.read photos.write",
	}
	return s, set, opts, claims
}

func TestValidateAccessToken(t *testing.T) {
	s, set, opts, claims := accessTokenFixture(t)
	for _, typ := range []string{"at+jwt", "application/at+jwt", "at+JWT"} { // at+JWT は RFC 9068 §3 の例 // en: at+JWT is the example in RFC 9068 §3
		tok := s.sign(t, map[string]any{"alg": "ES256", "kid": "k1", "typ": typ}, claims)
		c, err := ValidateAccessToken(tok, set, opts)
		if err != nil {
			t.Fatalf("typ %q: %v", typ, err)
		}
		if c.ClientID != "photo-printer" || !c.HasScope("photos.read") || c.HasScope("photos") {
			t.Fatalf("claims = %+v", c)
		}
	}
}

// #region id-token-rejected
// 同じ認可サーバー（同じ iss・同じ署名鍵）が発行した ID トークンを、
// クライアントがアクセストークンの代わりに API へ送ってきたケース。
// en: The case where a client sends to the API an ID token issued by the same authorization server
// en: (same iss, same signing key) in place of an access token.
func TestIDTokenIsNotAnAccessToken(t *testing.T) {
	s, set, opts, _ := accessTokenFixture(t)
	now := opts.Now()
	idToken := map[string]any{
		"iss":   "https://as.example",
		"sub":   "user-1",
		"aud":   "photo-printer", // ID トークンの aud はクライアントの client_id // en: the aud of an ID token is the client's client_id
		"exp":   now.Unix() + 300,
		"iat":   now.Unix(),
		"nonce": "n-0S6_WzA2Mj",
	}

	// ID トークンには typ が "JWT" のものも、typ がないものもある。どちらも拒否する（RFC 9068 §4）
	// en: ID tokens may have typ "JWT" or no typ at all. Reject both (RFC 9068 §4)
	for _, hdr := range []map[string]any{
		{"alg": "ES256", "kid": "k1", "typ": "JWT"},
		{"alg": "ES256", "kid": "k1"},
	} {
		_, err := ValidateAccessToken(s.sign(t, hdr, idToken), set, opts)
		if !errors.Is(err, ErrTyp) {
			t.Fatalf("header %v: err = %v, want ErrTyp", hdr, err)
		}
	}

	// たとえ aud が API を指していても、typ で区別できるので受け入れない
	// en: Even if aud points at the API, the token is rejected because typ tells the two apart
	idToken["aud"] = []string{"photo-printer", "https://api.example"}
	_, err := ValidateAccessToken(s.sign(t, map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"}, idToken), set, opts)
	if !errors.Is(err, ErrTyp) {
		t.Fatalf("err = %v, want ErrTyp", err)
	}
}

// #endregion id-token-rejected

func TestValidateAccessTokenRejects(t *testing.T) {
	s, set, opts, claims := accessTokenFixture(t)
	now := opts.Now()
	with := func(k string, v any) map[string]any {
		m := maps.Clone(claims)
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	atHeader := map[string]any{"alg": "ES256", "kid": "k1", "typ": "at+jwt"}
	tests := []struct {
		name   string
		header map[string]any
		claims map[string]any
		want   error
	}{
		{"token introspection response (RFC 9701)",
			map[string]any{"alg": "ES256", "kid": "k1", "typ": "token-introspection+jwt"}, claims, ErrTyp},
		{"token for another resource server", atHeader, with("aud", "https://other-api.example"), ErrAudience},
		{"different issuer", atHeader, with("iss", "https://as.example/"), ErrIssuer}, // 末尾スラッシュも別物 // en: a trailing slash makes it a different issuer
		{"expired", atHeader, with("exp", now.Unix()-60), ErrExpired},
		{"missing sub", atHeader, with("sub", nil), ErrMissingClaim},
		{"missing client_id", atHeader, with("client_id", nil), ErrMissingClaim},
		{"missing iat", atHeader, with("iat", nil), ErrMissingClaim},
		{"missing jti", atHeader, with("jti", nil), ErrMissingClaim},
		{"CLIENT_ID is not client_id", atHeader, func() map[string]any {
			m := with("client_id", nil)
			m["CLIENT_ID"] = "photo-printer"
			return m
		}(), ErrMissingClaim},
		{"alg none", map[string]any{"alg": "none", "typ": "at+jwt"}, claims, ErrAlgNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ValidateAccessToken(s.sign(t, tt.header, tt.claims), set, opts)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestValidateAccessTokenConfig(t *testing.T) {
	s, set, opts, claims := accessTokenFixture(t)
	tok := s.sign(t, nil, claims)
	for name, mutate := range map[string]func(*AccessTokenOptions){
		"no issuer":    func(o *AccessTokenOptions) { o.Issuer = "" },
		"no audience":  func(o *AccessTokenOptions) { o.Audience = "" },
		"no algs":      func(o *AccessTokenOptions) { o.AllowedAlgs = nil },
		"none allowed": func(o *AccessTokenOptions) { o.AllowedAlgs = []string{"ES256", "none"} },
	} {
		o := opts
		mutate(&o)
		if _, err := ValidateAccessToken(tok, set, o); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: err = %v, want ErrConfig", name, err)
		}
	}
}
