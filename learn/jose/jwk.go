package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// JWK は JSON Web Key（RFC 7517）の公開鍵。
type JWK struct {
	Kty string `json:"kty"`           // 鍵の種類: "RSA" / "EC" / "OKP"（RFC 7517 §4.1）
	Kid string `json:"kid,omitempty"` // 鍵 ID（§4.5）
	Use string `json:"use,omitempty"` // 用途: "sig" / "enc"（§4.2）
	Alg string `json:"alg,omitempty"` // この鍵で使うアルゴリズム（§4.4）

	// RSA（RFC 7518 §6.3.1）
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`
	// EC（RFC 7518 §6.2.1）と OKP（RFC 8037 §2）
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// 秘密鍵のパラメータ。検証側が受け取るべきでないので、含まれていたら拒否する。
	D string `json:"d,omitempty"`

	key crypto.PublicKey
}

// PublicKey は検証に使う Go の公開鍵を返す。
func (k *JWK) PublicKey() crypto.PublicKey { return k.key }

// #region parse-jwk
// ParseJWK は JWK の JSON を解析し、公開鍵として妥当か検証する。
func ParseJWK(data []byte) (*JWK, error) {
	var k JWK
	if err := json.Unmarshal(data, &k); err != nil {
		return nil, fmt.Errorf("jwk: %w", err)
	}
	if err := k.load(); err != nil {
		return nil, err
	}
	return &k, nil
}

func (k *JWK) load() error {
	if k.D != "" {
		return errors.New("jwk: private key parameters must not be present in a verification key")
	}
	switch k.Kty {
	case "RSA":
		n, err := decodeBigInt(k.N)
		if err != nil {
			return fmt.Errorf("jwk: invalid n: %w", err)
		}
		e, err := decodeBigInt(k.E)
		if err != nil || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return errors.New("jwk: invalid e")
		}
		// RS256 / PS256 には 2048 ビット以上の鍵を使わなければならない（RFC 7518 §3.3, §3.5）
		if n.BitLen() < 2048 {
			return fmt.Errorf("jwk: RSA key is too small (%d bits)", n.BitLen())
		}
		k.key = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		if k.Crv != "P-256" {
			return fmt.Errorf("jwk: unsupported curve %q", k.Crv)
		}
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		// x と y はそれぞれ曲線のサイズ（P-256 は 32 オクテット）でなければならない（RFC 7518 §6.2.1.2）
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return errors.New("jwk: invalid EC coordinates")
		}
		// 点が曲線上にあることを確認する（不正な曲線攻撃の対策、RFC 8725 §3.4）
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return fmt.Errorf("jwk: %w", err)
		}
		k.key = pub
	case "OKP":
		if k.Crv != "Ed25519" {
			return fmt.Errorf("jwk: unsupported OKP curve %q", k.Crv)
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return errors.New("jwk: invalid Ed25519 public key")
		}
		k.key = ed25519.PublicKey(x)
	default:
		return fmt.Errorf("jwk: unsupported kty %q", k.Kty)
	}
	return nil
}

// #endregion parse-jwk

// JWKSet は JWK Set（RFC 7517 §5）。
type JWKSet struct {
	Keys []*JWK
}

// ParseJWKSet は JWK Set を解析する。解釈できない鍵（未対応の kty など）は
// 無視すべき（SHOULD、RFC 7517 §5）なので、エラーにせず読み飛ばす。
// こうしておくと、発行者が新しい種類の鍵を JWKS に追加しても検証側が壊れない。
func ParseJWKSet(data []byte) (*JWKSet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if raw.Keys == nil {
		return nil, errors.New(`jwks: missing "keys" member`)
	}
	set := &JWKSet{}
	for _, r := range raw.Keys {
		k, err := ParseJWK(r)
		if err != nil {
			continue
		}
		set.Keys = append(set.Keys, k)
	}
	return set, nil
}

// #region lookup
// Candidates は JWS ヘッダの kid と alg に合う署名検証用の鍵を返す。
// allowedAlgs は検証側の許可リスト（alg のない RSA 鍵の扱いに使う。keyMatchesAlg を参照）。
func (s *JWKSet) Candidates(kid, alg string, allowedAlgs []string) []*JWK {
	var out []*JWK
	for _, k := range s.Keys {
		if kid != "" && k.Kid != kid {
			continue
		}
		if k.Use != "" && k.Use != "sig" { // 暗号化用の鍵で署名を検証しない
			continue
		}
		if !keyMatchesAlg(k, alg, allowedAlgs) {
			continue
		}
		out = append(out, k)
	}
	return out
}

// #endregion lookup

func decodeBigInt(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("empty")
	}
	return new(big.Int).SetBytes(b), nil
}
