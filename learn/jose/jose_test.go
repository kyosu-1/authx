package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// ---- RFC のテストベクタ ----
// en: ---- RFC test vectors ----

// RFC 7515 Appendix A.2（RS256）
// en: RFC 7515 Appendix A.2 (RS256)
const (
	rfc7515A2Token = "eyJhbGciOiJSUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
	rfc7515A2JWK = `{"kty":"RSA","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB"}`
)

// RFC 7515 Appendix A.3（ES256）
// en: RFC 7515 Appendix A.3 (ES256)
const (
	rfc7515A3Token = "eyJhbGciOiJFUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
	rfc7515A3JWK = `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
)

// RFC 8037 Appendix A.2 / A.4（EdDSA, Ed25519）
// en: RFC 8037 Appendix A.2 / A.4 (EdDSA, Ed25519)
const (
	rfc8037Token = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc" +
		".hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
	rfc8037JWK = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
)

func mustJWK(t *testing.T, s string) *JWK {
	t.Helper()
	k, err := ParseJWK([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRFCVectors(t *testing.T) {
	tests := []struct {
		name, token, jwk, alg string
	}{
		{"RFC 7515 A.2 RS256", rfc7515A2Token, rfc7515A2JWK, "RS256"},
		{"RFC 7515 A.3 ES256", rfc7515A3Token, rfc7515A3JWK, "ES256"},
		{"RFC 8037 A.4 EdDSA", rfc8037Token, rfc8037JWK, "EdDSA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jws, err := ParseCompact(tt.token)
			if err != nil {
				t.Fatal(err)
			}
			key := mustJWK(t, tt.jwk)
			if err := jws.Verify(key, []string{tt.alg}); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			// 1 ビット改ざんすると失敗する
			// en: Flipping one bit makes verification fail
			tampered := *jws
			tampered.signingInput = append([]byte{}, jws.signingInput...)
			tampered.signingInput[len(tampered.signingInput)-1] ^= 1
			if err := tampered.Verify(key, []string{tt.alg}); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("tampered: err = %v", err)
			}
			// 許可していないアルゴリズムは拒否する
			// en: An algorithm that is not allowed is rejected
			if err := jws.Verify(key, []string{"PS256"}); !errors.Is(err, ErrAlgNotAllowed) {
				t.Fatalf("not allowed: err = %v", err)
			}
		})
	}
}

// ---- 攻撃シナリオ ----
// en: ---- Attack scenarios ----

// #region attack-none
// alg: none のトークンは、許可リストに何を入れていても受け入れない（RFC 8725 §2.1, §3.1）。
// en: A token with alg: none is not accepted, whatever is in the allow list (RFC 8725 §2.1, §3.1).
func TestRejectAlgNone(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	jws, err := ParseCompact(hdr + "." + pl + ".")
	if err != nil {
		t.Fatal(err)
	}
	set := &JWKSet{Keys: []*JWK{mustJWK(t, rfc7515A3JWK)}}
	if _, err := jws.VerifyWithSet(set, []string{"ES256", "none"}); !errors.Is(err, ErrAlgNotAllowed) {
		t.Fatalf("err = %v, want ErrAlgNotAllowed", err)
	}
}

// #endregion attack-none

// #region attack-confusion
// RSA 公開鍵を HMAC の共通鍵として使わせる「アルゴリズム混同攻撃」（RFC 8725 §2.1）。
// 攻撃者は公開鍵（誰でも入手できる）を HS256 の鍵として署名し、alg を HS256 にする。
// 検証側が alg ヘッダを信じて鍵の種類を確かめないと、この署名が通ってしまう。
// en: The "algorithm confusion attack" that makes an RSA public key be used as an HMAC shared key (RFC 8725 §2.1).
// en: The attacker signs with the public key (which anyone can obtain) as the HS256 key, and sets alg to HS256.
// en: If the verifier trusts the alg header and does not check the type of the key, this signature passes.
func TestRejectAlgorithmConfusion(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	token := hdr + "." + pl + ".c2lnbmF0dXJl"
	jws, err := ParseCompact(token)
	if err != nil {
		t.Fatal(err)
	}
	set := &JWKSet{Keys: []*JWK{mustJWK(t, rfc7515A2JWK)}}
	// 検証側は RS256 しか許可していないので、HS256 のトークンはそもそも検証に進まない
	// en: The verifier allows only RS256, so an HS256 token never reaches verification
	if _, err := jws.VerifyWithSet(set, []string{"RS256"}); !errors.Is(err, ErrAlgNotAllowed) {
		t.Fatalf("err = %v, want ErrAlgNotAllowed", err)
	}
}

// #endregion attack-confusion

// #region attack-jku
// トークン自身が「この鍵で検証して」と指定する jku / jwk ヘッダは信用しない（RFC 8725 §3.10）。
// 攻撃者は自分の鍵で署名し、その公開鍵の置き場所（jku）や公開鍵そのもの（jwk）を添えられるからだ。
// en: Do not trust the jku / jwk headers, with which the token itself says "verify with this key" (RFC 8725 §3.10).
// en: This is because an attacker can sign with their own key and attach where that public key is located (jku) or the public key itself (jwk).
func TestRejectEmbeddedKeyHeaders(t *testing.T) {
	for _, h := range []string{
		`{"alg":"ES256","jku":"https://attacker.example/jwks"}`,
		`{"alg":"ES256","jwk":{"kty":"EC"}}`,
	} {
		token := base64.RawURLEncoding.EncodeToString([]byte(h)) + ".e30.AAAA"
		jws, err := ParseCompact(token)
		if err != nil {
			t.Fatal(err)
		}
		set := &JWKSet{Keys: []*JWK{mustJWK(t, rfc7515A3JWK)}}
		if _, err := jws.VerifyWithSet(set, []string{"ES256"}); !errors.Is(err, ErrUnsupportedHdr) {
			t.Fatalf("%s: err = %v", h, err)
		}
	}
}

// #endregion attack-jku

func TestParseCompactMalformed(t *testing.T) {
	for _, tok := range []string{
		"a.b",
		"a.b.c.d.e",                    // JWE
		"eyJhbGciOiJFUzI1NiJ9=.e30.AA", // パディング付き // en: with padding
		"eyJhbGciOiJFUzI1NiJ9.e3+.AA",  // base64url 以外の文字 // en: characters other than base64url
		base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT"}`)) + ".e30.AA", // alg なし // en: no alg
		// 署名の途中に改行や空白を入れたもの。Go の base64 デコーダは \r\n を読み飛ばすので、
		// 文字の確認をしないと「正しい署名」として通ってしまう（RFC 7515 §5.2 手順 7）
		// en: A signature with a line break or a space inserted in the middle. Go's base64 decoder skips \r\n,
		// en: so without checking the characters it would pass as a "valid signature" (RFC 7515 §5.2 step 7)
		rfc7515A3Token[:len(rfc7515A3Token)-10] + "\r\n" + rfc7515A3Token[len(rfc7515A3Token)-10:],
		rfc7515A3Token[:len(rfc7515A3Token)-10] + " " + rfc7515A3Token[len(rfc7515A3Token)-10:],
		rfc7515A3Token + "\n",
	} {
		if _, err := ParseCompact(tok); err == nil {
			t.Errorf("ParseCompact(%q) should fail", tok)
		}
	}
	crit := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","crit":["exp"],"exp":1}`))
	if _, err := ParseCompact(crit + ".e30.AA"); !errors.Is(err, ErrUnsupportedHdr) {
		t.Errorf("crit: err = %v", err)
	}
}

func TestParseJWK(t *testing.T) {
	// 曲線上にない点は拒否する（RFC 8725 §3.4）
	// en: A point that is not on the curve is rejected (RFC 8725 §3.4)
	bad := `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
	if _, err := ParseJWK([]byte(bad)); err == nil {
		t.Error("point not on curve must be rejected")
	}
	// 秘密鍵を含む JWK は検証鍵として受け取らない
	// en: A JWK that contains a private key is not accepted as a verification key
	priv := `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}`
	if _, err := ParseJWK([]byte(priv)); err == nil {
		t.Error("JWK with private parameters must be rejected")
	}
	// 2048 ビット未満の RSA 鍵は拒否する
	// en: An RSA key of fewer than 2048 bits is rejected
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	small, _ := json.Marshal(map[string]string{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
		"e":   "AQAB",
	})
	if _, err := ParseJWK(small); err == nil {
		t.Error("1024-bit RSA key must be rejected")
	}
}

func TestJWKSetSkipsUnknownKeys(t *testing.T) {
	set, err := ParseJWKSet([]byte(`{"keys":[{"kty":"unknown"},` + rfc8037JWK + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("len = %d", len(set.Keys))
	}
}

// ---- JWT のクレーム検証 ----
// en: ---- Claim validation of a JWT ----

type testSigner struct {
	key *ecdsa.PrivateKey
	kid string
}

func newSigner(t *testing.T) (*testSigner, *JWKSet) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := k.PublicKey.Bytes()
	jwk := `{"kty":"EC","crv":"P-256","kid":"k1","use":"sig","x":"` +
		base64.RawURLEncoding.EncodeToString(pub[1:33]) + `","y":"` +
		base64.RawURLEncoding.EncodeToString(pub[33:]) + `"}`
	set, err := ParseJWKSet([]byte(`{"keys":[` + jwk + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return &testSigner{key: k, kid: "k1"}, set
}

func (s *testSigner) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	if header == nil {
		header = map[string]any{"alg": "ES256", "kid": s.kid, "typ": "at+jwt"}
	}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	h := sha256.Sum256([]byte(input))
	r, sg, err := ecdsa.Sign(rand.Reader, s.key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sg.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestParseAndValidate(t *testing.T) {
	s, set := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	opts := ValidateOptions{
		AllowedAlgs: []string{"ES256"},
		Typ:         "application/at+jwt",
		Issuer:      "https://as.example",
		Audience:    "https://api.example",
		RequireExp:  true,
		Leeway:      30 * time.Second,
		Now:         func() time.Time { return now },
	}
	valid := map[string]any{
		"iss": "https://as.example", "aud": []string{"https://api.example", "other"},
		"sub": "user-1", "exp": now.Unix() + 60, "iat": now.Unix(),
	}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range valid {
			m[kk] = vv
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}

	var out struct {
		Claims
		Scope string `json:"scope"`
	}
	if _, err := ParseAndValidate(s.sign(t, nil, valid), set, opts, &out); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if out.Subject != "user-1" {
		t.Fatalf("sub = %q", out.Subject)
	}

	tests := []struct {
		name   string
		header map[string]any
		claims map[string]any
		want   error
	}{
		{"wrong issuer", nil, with("iss", "https://evil.example"), ErrIssuer},
		{"wrong audience", nil, with("aud", "https://other-api.example"), ErrAudience},
		{"aud as string ok", nil, with("aud", "https://api.example"), nil},
		{"expired", nil, with("exp", now.Unix()-31), ErrExpired},
		{"exp within leeway", nil, with("exp", now.Unix()-29), nil},
		{"no exp", nil, with("exp", nil), ErrNoExp},
		{"not yet valid", nil, with("nbf", now.Unix()+31), ErrNotYet},
		{"wrong typ (ID token presented as access token)",
			map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"}, valid, ErrTyp},
		{"unknown kid", map[string]any{"alg": "ES256", "kid": "k2", "typ": "at+jwt"}, valid, ErrNoMatchingKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c Claims
			_, err := ParseAndValidate(s.sign(t, tt.header, tt.claims), set, opts, &c)
			if tt.want == nil {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// 1 つの鍵は 1 つのアルゴリズムだけで使う（RFC 8725 §3.1）。
// alg のない RSA 鍵は、許可リストに RS256 と PS256 の両方があるとどちらの鍵か決められないので使わない。
// en: Each key is used with one algorithm only (RFC 8725 §3.1).
// en: An RSA key without alg cannot be tied to one key when the allow list has both RS256 and PS256, so it is not used.
func TestRSAKeyWithoutAlgIsBoundToOneAlgorithm(t *testing.T) {
	jws, err := ParseCompact(rfc7515A2Token) // RS256
	if err != nil {
		t.Fatal(err)
	}
	noAlg := mustJWK(t, rfc7515A2JWK) // JWK に alg がない // en: the JWK has no alg
	if err := jws.Verify(noAlg, []string{"RS256"}); err != nil {
		t.Fatalf("RS256 only: %v", err)
	}
	if err := jws.Verify(noAlg, []string{"RS256", "PS256"}); !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("RS256+PS256, key without alg: err = %v, want ErrNoMatchingKey", err)
	}
	if _, err := jws.VerifyWithSet(&JWKSet{Keys: []*JWK{noAlg}}, []string{"RS256", "PS256"}); !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("VerifyWithSet: err = %v, want ErrNoMatchingKey", err)
	}
	withAlg := mustJWK(t, strings.Replace(rfc7515A2JWK, `{"kty":"RSA"`, `{"kty":"RSA","alg":"RS256"`, 1))
	if err := jws.Verify(withAlg, []string{"RS256", "PS256"}); err != nil {
		t.Fatalf("RS256+PS256, key with alg RS256: %v", err)
	}
}

func TestPS256AndEd25519(t *testing.T) {
	// PS256
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"PS256"}`)) + ".e30"
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, rk, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}
	jwk, _ := json.Marshal(map[string]string{"kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(rk.N.Bytes()), "e": "AQAB"})
	jws, _ := ParseCompact(input + "." + base64.RawURLEncoding.EncodeToString(sig))
	if err := jws.Verify(mustJWK(t, string(jwk)), []string{"PS256"}); err != nil {
		t.Fatalf("PS256: %v", err)
	}

	// 完全指定アルゴリズム名 Ed25519（RFC 9864）
	// en: Fully-specified algorithm name Ed25519 (RFC 9864)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	input = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"Ed25519"}`)) + ".e30"
	esig := ed25519.Sign(priv, []byte(input))
	okp := `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`
	jws, _ = ParseCompact(input + "." + base64.RawURLEncoding.EncodeToString(esig))
	if err := jws.Verify(mustJWK(t, okp), []string{"Ed25519"}); err != nil {
		t.Fatalf("Ed25519: %v", err)
	}
	if !strings.HasPrefix(okp, `{"kty":"OKP"`) {
		t.Fatal("unreachable")
	}
}

// 巨大な exp・nbf は int64 への変換でオーバーフローし、遠い過去・未来に化けうる。
// 解析の段階で範囲外として拒否されることを確かめる。
// en: A huge exp or nbf overflows when converted to int64 and can turn into a time in the distant past or future.
// en: Check that it is rejected as out of range at the parsing stage.
func TestNumericDateOutOfRange(t *testing.T) {
	for _, in := range []string{`1e19`, `-1e19`, `253402300800`, `"1700000000"`} {
		var d NumericDate
		if err := json.Unmarshal([]byte(in), &d); err == nil {
			t.Errorf("NumericDate %s: accepted, want error", in)
		}
	}
	var d NumericDate
	if err := json.Unmarshal([]byte(`1700000000.5`), &d); err != nil {
		t.Fatalf("valid NumericDate rejected: %v", err)
	}
	if got := d.Time(); got.Unix() != 1700000000 || got.Nanosecond() != 500000000 {
		t.Errorf("Time() = %v", got)
	}
	var c Claims
	if err := decodeJSONObject([]byte(`{"nbf":1e19}`), &c); err == nil {
		t.Error("claims with nbf=1e19 accepted, want error")
	}
}
