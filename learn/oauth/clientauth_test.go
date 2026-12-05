package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	testASIssuer      = "https://authz.example.net"
	testTokenEndpoint = "https://authz.example.net/token.oauth2"
	assertionClientID = "https://client.example"
)

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// forgeAssertion は任意のヘッダーとクレームで署名した JWT を作る（攻撃や旧形式の再現用）。
// en: forgeAssertion builds a JWT signed with arbitrary headers and claims (to reproduce attacks or the old format).
func forgeAssertion(t *testing.T, key *ecdsa.PrivateKey, header map[string]any, claims map[string]any) string {
	t.Helper()
	s, err := signES256(key, header, claims)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewClientAssertion_HeaderAndClaims(t *testing.T) {
	key := newTestKey(t)
	now := time.Unix(1752702206, 0)
	jwt, err := NewClientAssertion(key, "16", assertionClientID, testASIssuer, now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jwt, ".")
	var h map[string]any
	var c map[string]any
	if err := decodeSegment(parts[0], &h); err != nil {
		t.Fatal(err)
	}
	if err := decodeSegment(parts[1], &c); err != nil {
		t.Fatal(err)
	}
	// RFC 10070 §4.1 の例と同じ形
	// en: Same shape as the example in RFC 10070 §4.1
	if h["typ"] != "client-authentication+jwt" || h["alg"] != "ES256" || h["kid"] != "16" {
		t.Errorf("header = %v", h)
	}
	if c["iss"] != assertionClientID || c["sub"] != assertionClientID {
		t.Errorf("iss/sub = %v/%v", c["iss"], c["sub"])
	}
	if c["aud"] != testASIssuer { // 配列ではなく issuer 1 つ // en: A single issuer, not an array
		t.Errorf("aud = %v", c["aud"])
	}
	if c["jti"] == "" || c["jti"] == nil {
		t.Error("jti is missing")
	}
	if err := VerifyClientAssertion(jwt, &key.PublicKey, assertionClientID, testASIssuer, now); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestSetClientAssertion(t *testing.T) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_secret": {"leftover"}}
	SetClientAssertion(form, "a.b.c")
	if form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Errorf("client_assertion_type = %q", form.Get("client_assertion_type"))
	}
	if form.Get("client_assertion") != "a.b.c" {
		t.Errorf("client_assertion = %q", form.Get("client_assertion"))
	}
	if form.Has("client_secret") {
		t.Error("client_secret must not be sent together with client_assertion")
	}
}

// #region audience-test
// RFC 10070 で禁止された aud の値は、署名が正しくても拒否する。
// en: An aud value forbidden by RFC 10070 is rejected even if the signature is valid.
func TestVerifyClientAssertion_RejectsAmbiguousAudience(t *testing.T) {
	key := newTestKey(t)
	now := time.Now()
	header := map[string]any{"alg": "ES256", "typ": "client-authentication+jwt"}
	base := func(aud any) map[string]any {
		return map[string]any{
			"iss": assertionClientID, "sub": assertionClientID, "aud": aud,
			"exp": now.Add(time.Minute).Unix(), "jti": "x",
		}
	}
	cases := map[string]any{
		// RFC 7523 では MAY だったが、RFC 10070 で MUST NOT になった
		// en: This was MAY in RFC 7523, but became MUST NOT in RFC 10070
		"token endpoint URL": testTokenEndpoint,
		// issuer を含んでいても「唯一の値」でなければ拒否
		// en: Reject it unless it is the "sole value", even if it contains the issuer
		"issuer plus another value": []string{testASIssuer, "https://other.example"},
		"different issuer":          "https://attacker.example",
	}
	for name, aud := range cases {
		t.Run(name, func(t *testing.T) {
			jwt := forgeAssertion(t, key, header, base(aud))
			err := VerifyClientAssertion(jwt, &key.PublicKey, assertionClientID, testASIssuer, now)
			if !errors.Is(err, ErrAssertionAudience) {
				t.Fatalf("err = %v, want ErrAssertionAudience", err)
			}
		})
	}

	// issuer 1 つだけなら、文字列でも 1 要素の配列でも受け入れる
	// en: If it is only the issuer, accept it whether as a string or as a one-element array
	for _, aud := range []any{testASIssuer, []string{testASIssuer}} {
		jwt := forgeAssertion(t, key, header, base(aud))
		if err := VerifyClientAssertion(jwt, &key.PublicKey, assertionClientID, testASIssuer, now); err != nil {
			t.Errorf("aud=%v: %v", aud, err)
		}
	}
}

// #endregion audience-test

func TestVerifyClientAssertion_UntypedIsAccepted(t *testing.T) {
	// typ のない JWT を拒否するのは NOT RECOMMENDED（RFC 10070 §4）
	// en: Rejecting a JWT without typ is NOT RECOMMENDED (RFC 10070 §4)
	key := newTestKey(t)
	now := time.Now()
	jwt := forgeAssertion(t, key, map[string]any{"alg": "ES256"}, map[string]any{
		"iss": assertionClientID, "sub": assertionClientID, "aud": testASIssuer, "exp": now.Add(time.Minute).Unix(),
	})
	if err := VerifyClientAssertion(jwt, &key.PublicKey, assertionClientID, testASIssuer, now); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyClientAssertion_Rejections(t *testing.T) {
	key := newTestKey(t)
	other := newTestKey(t)
	now := time.Now()
	valid, err := NewClientAssertion(key, "", assertionClientID, testASIssuer, now)
	if err != nil {
		t.Fatal(err)
	}
	goodHeader := map[string]any{"alg": "ES256", "typ": "client-authentication+jwt"}
	claims := func(mod func(map[string]any)) map[string]any {
		c := map[string]any{"iss": assertionClientID, "sub": assertionClientID, "aud": testASIssuer, "exp": now.Add(time.Minute).Unix()}
		mod(c)
		return c
	}
	parts := strings.Split(valid, ".")
	tamperedClaims, _ := json.Marshal(map[string]any{"iss": assertionClientID, "sub": assertionClientID, "aud": testASIssuer, "exp": now.Add(time.Hour).Unix()})
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedClaims) + "." + parts[2]

	tests := []struct {
		name string
		jwt  string
		pub  *ecdsa.PublicKey
		want error
	}{
		{"signed by another key", valid, &other.PublicKey, ErrAssertionSignature},
		{"tampered claims", tampered, &key.PublicKey, ErrAssertionSignature},
		{"alg none", forgeAssertion(t, key, map[string]any{"alg": "none"}, claims(func(map[string]any) {})), &key.PublicKey, ErrAssertionMalformed},
		{"wrong typ", forgeAssertion(t, key, map[string]any{"alg": "ES256", "typ": "at+jwt"}, claims(func(map[string]any) {})), &key.PublicKey, ErrAssertionMalformed},
		{"sub is not client_id", forgeAssertion(t, key, goodHeader, claims(func(c map[string]any) { c["sub"] = "someone" })), &key.PublicKey, ErrAssertionClaims},
		{"expired", forgeAssertion(t, key, goodHeader, claims(func(c map[string]any) { c["exp"] = now.Add(-time.Second).Unix() })), &key.PublicKey, ErrAssertionExpired},
		{"no exp", forgeAssertion(t, key, goodHeader, claims(func(c map[string]any) { delete(c, "exp") })), &key.PublicKey, ErrAssertionExpired},
		{"not a JWT", "abc", &key.PublicKey, ErrAssertionMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyClientAssertion(tt.jwt, tt.pub, assertionClientID, testASIssuer, now)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}
