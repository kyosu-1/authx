package jose

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// #region decode-a3
// RFC 7515 Appendix A.3 の JWS を、仕様の手順どおりに 1 つずつ分解する。
// en: Take apart the JWS of RFC 7515 Appendix A.3 one step at a time, following the steps of the specification.
func TestDecodeRFC7515A3(t *testing.T) {
	// 1. ピリオドで 3 つに分ける（RFC 7515 §7.1）
	// en: 1. Split into three parts at the periods (RFC 7515 §7.1)
	parts := strings.Split(rfc7515A3Token, ".")
	if len(parts) != 3 {
		t.Fatalf("parts = %d", len(parts))
	}

	// 2. ヘッダを base64url デコードすると、ただの JSON
	// en: 2. Base64url-decoding the header gives plain JSON
	hdr, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(hdr) != `{"alg":"ES256"}` {
		t.Fatalf("header = %s", hdr)
	}

	// 3. ペイロードも、鍵がなくても誰でも読める。改行（CRLF）や空白もそのまま署名対象になる
	// en: 3. Anyone can read the payload too, without a key. Line breaks (CRLF) and spaces are part of what is signed as they are
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	want := "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
	if string(payload) != want {
		t.Fatalf("payload = %q", payload)
	}

	// 4. 署名は R と S を 32 オクテットずつ連結した 64 オクテット（RFC 7518 §3.4）
	// en: 4. The signature is 64 octets: R and S concatenated, 32 octets each (RFC 7518 §3.4)
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if len(sig) != 64 || sig[0] != 14 || sig[32] != 197 { // RFC の表の R[0]=14, S[0]=197 // en: R[0]=14, S[0]=197 from the table in the RFC
		t.Fatalf("signature: len=%d R[0]=%d S[0]=%d", len(sig), sig[0], sig[32])
	}

	// 5. 署名対象は「ヘッダ.ペイロード」の文字列そのもの（デコード後の JSON ではない）
	// en: 5. What is signed is the string "header.payload" itself (not the decoded JSON)
	jws, err := ParseCompact(rfc7515A3Token)
	if err != nil {
		t.Fatal(err)
	}
	if string(jws.signingInput) != parts[0]+"."+parts[1] {
		t.Fatal("signing input mismatch")
	}
	if err := jws.Verify(mustJWK(t, rfc7515A3JWK), []string{"ES256"}); err != nil {
		t.Fatalf("signature should be valid: %v", err)
	}

	// 6. 署名が正しくても、JWT としては期限切れ（exp は 2011-03-22T18:43:00Z）
	// en: 6. Even though the signature is valid, the JWT is expired (exp is 2011-03-22T18:43:00Z)
	set := &JWKSet{Keys: []*JWK{mustJWK(t, rfc7515A3JWK)}}
	var c Claims
	_, err = ParseAndValidate(rfc7515A3Token, set, ValidateOptions{
		AllowedAlgs: []string{"ES256"},
		Issuer:      "joe",
		Now:         func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) },
	}, &c)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("err = %v, want ErrExpired", err)
	}
}

// #endregion decode-a3

// #region header-exact
// JOSE ヘッダのメンバー名は大文字小文字を区別して照合する（RFC 7515 §5.3）。
// Go の encoding/json をそのまま使うと "TYP" が Typ フィールドに入ってしまう。
// en: Member names in the JOSE header are matched case-sensitively (RFC 7515 §5.3).
// en: If Go's encoding/json is used as it is, "TYP" ends up in the Typ field.
func TestHeaderNamesAreCaseSensitive(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT","TYP":"at+jwt"}`))
	jws, err := ParseCompact(hdr + ".e30.AA")
	if err != nil {
		t.Fatal(err)
	}
	if jws.Header.Typ != "JWT" {
		t.Fatalf("typ = %q, want %q", jws.Header.Typ, "JWT")
	}

	// "alg" がなく "Alg" だけあるものは、alg がないものとして拒否する
	// en: A header with "Alg" but no "alg" is rejected as having no alg
	hdr = base64.RawURLEncoding.EncodeToString([]byte(`{"Alg":"ES256"}`))
	if _, err := ParseCompact(hdr + ".e30.AA"); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// #endregion header-exact

func TestRejectInvalidUTF8AndNonObject(t *testing.T) {
	for _, h := range [][]byte{
		{'{', '"', 'a', 'l', 'g', '"', ':', '"', 0xff, '"', '}'}, // 不正な UTF-8 // en: invalid UTF-8
		[]byte(`null`),
		[]byte(`["alg","ES256"]`),
	} {
		tok := base64.RawURLEncoding.EncodeToString(h) + ".e30.AA"
		if _, err := ParseCompact(tok); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: err = %v", h, err)
		}
	}
}
