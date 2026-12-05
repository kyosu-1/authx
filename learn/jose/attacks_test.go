package jose

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"testing"
)

// #region attack-confusion-hmac
// アルゴリズム混同攻撃を本物の HMAC で再現する（RFC 8725 §2.1）。
// 攻撃者は誰でも入手できる RSA 公開鍵（PEM）を HMAC の共通鍵として HS256 で署名する。
// 検証側が「alg ヘッダの言うとおりに、手元の鍵で検証する」実装だと、
// 公開鍵のバイト列で HMAC を計算し直して一致してしまう。
// en: Reproduce the algorithm confusion attack with a real HMAC (RFC 8725 §2.1).
// en: The attacker signs with HS256, using an RSA public key (PEM) that anyone can obtain as the HMAC shared key.
// en: If the verifier "verifies with the key it has, as the alg header says", it recomputes the HMAC
// en: over the bytes of the public key and the signature matches.
func TestAlgorithmConfusionWithRealHMAC(t *testing.T) {
	victimKey := mustJWK(t, rfc7515A2JWK) // 本来は RS256 の検証用公開鍵 // en: originally the public key for verifying RS256
	der, _ := x509.MarshalPKIXPublicKey(victimKey.PublicKey().(*rsa.PublicKey))
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	mac := hmac.New(sha256.New, publicPEM)
	mac.Write([]byte(input))
	forged := input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	jws, err := ParseCompact(forged)
	if err != nil {
		t.Fatal(err)
	}
	set := &JWKSet{Keys: []*JWK{victimKey}}

	// 防御 1: 許可リストに HS256 がないので、検証に進まない
	// en: Defense 1: HS256 is not in the allow list, so verification is never attempted
	if _, err := jws.VerifyWithSet(set, []string{"RS256"}); !errors.Is(err, ErrAlgNotAllowed) {
		t.Fatalf("err = %v, want ErrAlgNotAllowed", err)
	}
	// 防御 2: 設定ミスで HS256 を許可していても、RSA 鍵は HS256 に使えないので鍵が見つからない
	// （鍵ごとに使えるアルゴリズムは 1 つ、RFC 8725 §3.1）
	// en: Defense 2: even if HS256 is allowed by a misconfiguration, an RSA key cannot be used with HS256, so no key is found
	// en: (each key is used with one algorithm only, RFC 8725 §3.1)
	if _, err := jws.VerifyWithSet(set, []string{"RS256", "HS256"}); !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("err = %v, want ErrNoMatchingKey", err)
	}
}

// #endregion attack-confusion-hmac

// #region attack-kid
// kid は「鍵を探すためのヒント」にすぎず、攻撃者が自由に書ける（RFC 8725 §3.10）。
// 検証側は手元の JWK Set の kid と文字列として比較するだけにし、
// SQL やファイルパスの組み立てには使わない。
// en: kid is only a hint for finding a key, and an attacker can write anything in it (RFC 8725 §3.10).
// en: The verifier should only compare it, as a string, with the kid in its own JWK Set,
// en: and never use it to build SQL or file paths.
func TestKidIsOnlyComparedAsString(t *testing.T) {
	for _, kid := range []string{
		`' OR '1'='1`,         // SQL インジェクションを狙う // en: aims at SQL injection
		`../../dev/null`,      // パストラバーサルを狙う // en: aims at path traversal
		`k1 `, `K1`, "k1\x00", // 見た目が似ているだけの値 // en: values that merely look similar
	} {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"` + kid + `"}`))
		jws, err := ParseCompact(hdr + ".e30.AA")
		if err != nil {
			continue // JSON として不正なものはここで弾かれる // en: anything that is invalid JSON is rejected here
		}
		k := mustJWK(t, rfc7515A3JWK)
		k.Kid = "k1"
		if _, err := jws.VerifyWithSet(&JWKSet{Keys: []*JWK{k}}, []string{"ES256"}); !errors.Is(err, ErrNoMatchingKey) {
			t.Errorf("kid %q: err = %v, want ErrNoMatchingKey", kid, err)
		}
	}
}

// #endregion attack-kid

// #region attack-format
// RFC 8725 の改訂版（策定中）で追加される 2 つの攻撃。
//   - "none" を禁止リストで弾く実装が alg を大文字小文字を区別せずに読むと、"noNE" で素通りする
//   - JWT は Compact Serialization だけ。JSON Serialization の JWS を受け付けてはいけない
//
// en: Two attacks to be added in the revision of RFC 8725 (in progress).
// en:   - If an implementation that blocks "none" with a deny list reads alg case-insensitively, "noNE" slips through
// en:   - A JWT is Compact Serialization only. A JWS in JSON Serialization must not be accepted
func TestRejectCaseVariantsAndJSONSerialization(t *testing.T) {
	set := &JWKSet{Keys: []*JWK{mustJWK(t, rfc7515A3JWK)}}
	for _, alg := range []string{"noNE", "NONE", "es256"} {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + alg + `"}`))
		jws, err := ParseCompact(hdr + ".e30.")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jws.VerifyWithSet(set, []string{"ES256"}); !errors.Is(err, ErrAlgNotAllowed) {
			t.Errorf("alg %q: err = %v, want ErrAlgNotAllowed", alg, err)
		}
	}

	jsonJWS := `{"payload":"e30","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}`
	if _, err := ParseCompact(jsonJWS); !errors.Is(err, ErrMalformed) {
		t.Errorf("JSON serialization: err = %v, want ErrMalformed", err)
	}
}

// #endregion attack-format
