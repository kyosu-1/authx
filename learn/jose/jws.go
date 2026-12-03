package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Header は JWS の JOSE ヘッダ（RFC 7515 §4.1）のうち、このパッケージが扱うもの。
type Header struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid,omitempty"`
	Typ  string   `json:"typ,omitempty"`
	Cty  string   `json:"cty,omitempty"`
	Crit []string `json:"crit,omitempty"`
	// 検証側が鍵の取得先として信用してはいけないヘッダ。存在したら拒否する。
	Jku string          `json:"jku,omitempty"`
	X5u string          `json:"x5u,omitempty"`
	Jwk json.RawMessage `json:"jwk,omitempty"`
}

// JWS は解析済みの JWS（Compact Serialization）。
type JWS struct {
	Header       Header
	Payload      []byte
	signingInput []byte
	signature    []byte
}

var (
	ErrMalformed      = errors.New("jws: malformed")
	ErrAlgNotAllowed  = errors.New("jws: algorithm not allowed")
	ErrNoMatchingKey  = errors.New("jws: no matching key")
	ErrBadSignature   = errors.New("jws: signature verification failed")
	ErrUnsupportedHdr = errors.New("jws: unsupported header parameter")
)

// #region parse
// ParseCompact は JWS Compact Serialization を分解する（RFC 7515 §5.2）。
// この時点では署名を検証していないので、ヘッダとペイロードを信用してはいけない。
func ParseCompact(token string) (*JWS, error) {
	// 使える文字は base64url の文字（英数字・"-"・"_"）とピリオドだけ。改行・空白・"=" や、
	// JSON Serialization の "{" などを含むものは拒否する（RFC 7515 §5.2 手順 2・6・7）。
	// Go の base64 デコーダは改行（\r と \n）を読み飛ばすので、デコードの前にここで確かめる。
	if !isCompactChars(token) {
		return nil, fmt.Errorf("%w: invalid character", ErrMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 { // JWE（5 つ）や不正な形式は拒否する
		return nil, ErrMalformed
	}
	hdrBytes, err := b64(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	payload, err := b64(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrMalformed, err)
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	var h Header
	// UTF-8 の JSON オブジェクトとして、メンバー名を完全一致で読む（RFC 7515 §5.2 手順 3）
	if err := decodeJSONObject(hdrBytes, &h); err != nil {
		return nil, fmt.Errorf("%w: header JSON: %v", ErrMalformed, err)
	}
	if h.Alg == "" {
		return nil, fmt.Errorf("%w: missing alg", ErrMalformed)
	}
	// crit に理解できないパラメータがあれば拒否しなければならない（RFC 7515 §4.1.11）。
	// このパッケージは拡張パラメータを一切理解しないので、crit があれば拒否する。
	if len(h.Crit) > 0 {
		return nil, fmt.Errorf("%w: crit %v", ErrUnsupportedHdr, h.Crit)
	}
	return &JWS{
		Header:       h,
		Payload:      payload,
		signingInput: []byte(parts[0] + "." + parts[1]),
		signature:    sig,
	}, nil
}

// b64 は base64url（パディングなし）をデコードする（RFC 7515 §2）。
// 使える文字は isCompactChars で確認済み。Strict は余分なビットが 0 でないものも拒否する。
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// isCompactChars は、s が base64url の文字とピリオドだけでできているかを確かめる。
func isCompactChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// #endregion parse

// #region verify
// Verify は allowedAlgs に含まれるアルゴリズムで、key を使って署名を検証する。
//
// アルゴリズムは「トークンのヘッダが言うもの」ではなく「検証側が許可したもの」から選ぶ
// （RFC 8725 §3.1）。"none" はここに入れてはいけない。
func (j *JWS) Verify(key *JWK, allowedAlgs []string) error {
	alg := j.Header.Alg
	if alg == "none" || !slices.Contains(allowedAlgs, alg) {
		return fmt.Errorf("%w: %q", ErrAlgNotAllowed, alg)
	}
	// 鍵の種類とアルゴリズムが合っているか（例: RSA 鍵で ES256 を検証しない）
	if !keyMatchesAlg(key, alg, allowedAlgs) {
		return fmt.Errorf("%w: key %q cannot be used with %q", ErrNoMatchingKey, key.Kid, alg)
	}
	if err := verifySignature(alg, key.PublicKey(), j.signingInput, j.signature); err != nil {
		return err
	}
	return nil
}

// #endregion verify

// #region verify-with-set
// VerifyWithSet は JWK Set から候補の鍵を選んで署名を検証する。
// jku / x5u / jwk ヘッダで「トークン自身が指定した鍵」は使わない（RFC 8725 §3.10 の趣旨）。
func (j *JWS) VerifyWithSet(set *JWKSet, allowedAlgs []string) (*JWK, error) {
	if j.Header.Jku != "" || j.Header.X5u != "" || len(j.Header.Jwk) > 0 {
		return nil, fmt.Errorf("%w: jku/x5u/jwk are not accepted", ErrUnsupportedHdr)
	}
	if j.Header.Alg == "none" || !slices.Contains(allowedAlgs, j.Header.Alg) {
		return nil, fmt.Errorf("%w: %q", ErrAlgNotAllowed, j.Header.Alg)
	}
	cands := set.Candidates(j.Header.Kid, j.Header.Alg, allowedAlgs)
	if len(cands) == 0 {
		return nil, ErrNoMatchingKey
	}
	for _, k := range cands {
		if err := j.Verify(k, allowedAlgs); err == nil {
			return k, nil
		}
	}
	return nil, ErrBadSignature
}

// #endregion verify-with-set

// keyMatchesAlg は鍵の kty / crv / alg がアルゴリズムと整合するか確認する。
//
// 1 つの鍵は 1 つのアルゴリズムだけで使う（RFC 8725 §3.1）。JWK に alg があれば、それ以外では使わない。
// alg のない RSA 鍵は RS256 にも PS256 にも使えてしまうので、許可リストに両方が入っているときは
// どちらの鍵か決められないとして使わない（許可リストの RSA アルゴリズムが 1 つなら、その鍵とみなす）。
func keyMatchesAlg(k *JWK, alg string, allowedAlgs []string) bool {
	if k.Alg != "" && k.Alg != alg {
		return false
	}
	switch alg {
	case "RS256", "PS256":
		if k.Alg == "" && slices.Contains(allowedAlgs, "RS256") && slices.Contains(allowedAlgs, "PS256") {
			return false
		}
		return k.Kty == "RSA"
	case "ES256":
		return k.Kty == "EC" && k.Crv == "P-256"
	case "EdDSA", "Ed25519":
		return k.Kty == "OKP" && k.Crv == "Ed25519"
	}
	return false
}

// #region algorithms
func verifySignature(alg string, pub crypto.PublicKey, input, sig []byte) error {
	switch alg {
	case "RS256": // RSASSA-PKCS1-v1_5 + SHA-256（RFC 7518 §3.3）
		h := sha256.Sum256(input)
		if rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, h[:], sig) != nil {
			return ErrBadSignature
		}
	case "PS256": // RSASSA-PSS + SHA-256、MGF1 も SHA-256、ソルト長はハッシュ長（RFC 7518 §3.5）
		h := sha256.Sum256(input)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		if rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, h[:], sig, opts) != nil {
			return ErrBadSignature
		}
	case "ES256": // ECDSA P-256 + SHA-256（RFC 7518 §3.4）
		// 署名は DER ではなく、R と S を 32 オクテットずつ連結した 64 オクテット
		if len(sig) != 64 {
			return ErrBadSignature
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		h := sha256.Sum256(input)
		if !ecdsa.Verify(pub.(*ecdsa.PublicKey), h[:], r, s) {
			return ErrBadSignature
		}
	case "EdDSA", "Ed25519": // RFC 8037 §3.1 / RFC 9864 の完全指定アルゴリズム名
		if !ed25519.Verify(pub.(ed25519.PublicKey), input, sig) {
			return ErrBadSignature
		}
	default:
		return fmt.Errorf("%w: %q", ErrAlgNotAllowed, alg)
	}
	return nil
}

// #endregion algorithms
