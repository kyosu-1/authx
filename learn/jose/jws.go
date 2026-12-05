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
// en: Header is the JOSE header of a JWS (RFC 7515 §4.1), limited to what this package handles.
type Header struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid,omitempty"`
	Typ  string   `json:"typ,omitempty"`
	Cty  string   `json:"cty,omitempty"`
	Crit []string `json:"crit,omitempty"`
	// 検証側が鍵の取得先として信用してはいけないヘッダ。存在したら拒否する。
	// en: Headers that a verifier must not trust as a source of keys. Reject the token if any is present.
	Jku string          `json:"jku,omitempty"`
	X5u string          `json:"x5u,omitempty"`
	Jwk json.RawMessage `json:"jwk,omitempty"`
}

// JWS は解析済みの JWS（Compact Serialization）。
// en: JWS is a parsed JWS (Compact Serialization).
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
// en: ParseCompact splits a JWS Compact Serialization (RFC 7515 §5.2).
// en: The signature has not been verified at this point, so the header and payload MUST NOT be trusted.
func ParseCompact(token string) (*JWS, error) {
	// 使える文字は base64url の文字（英数字・"-"・"_"）とピリオドだけ。改行・空白・"=" や、
	// JSON Serialization の "{" などを含むものは拒否する（RFC 7515 §5.2 手順 2・6・7）。
	// Go の base64 デコーダは改行（\r と \n）を読み飛ばすので、デコードの前にここで確かめる。
	// en: The only characters allowed are base64url characters (alphanumerics, "-", "_") and periods. Anything containing line breaks, spaces, "=",
	// en: or "{" of JSON Serialization is rejected (RFC 7515 §5.2 steps 2, 6, 7).
	// en: Go's base64 decoder skips line breaks (\r and \n), so check here before decoding.
	if !isCompactChars(token) {
		return nil, fmt.Errorf("%w: invalid character", ErrMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 { // JWE（5 つ）や不正な形式は拒否する // en: reject a JWE (5 parts) and malformed forms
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
	// en: Read it as a UTF-8 JSON object, matching member names exactly (RFC 7515 §5.2 step 3)
	if err := decodeJSONObject(hdrBytes, &h); err != nil {
		return nil, fmt.Errorf("%w: header JSON: %v", ErrMalformed, err)
	}
	if h.Alg == "" {
		return nil, fmt.Errorf("%w: missing alg", ErrMalformed)
	}
	// crit に理解できないパラメータがあれば拒否しなければならない（RFC 7515 §4.1.11）。
	// このパッケージは拡張パラメータを一切理解しないので、crit があれば拒否する。
	// en: A token MUST be rejected if crit has a parameter that is not understood (RFC 7515 §4.1.11).
	// en: This package understands no extension parameters, so reject whenever crit is present.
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
// en: b64 decodes base64url (without padding) (RFC 7515 §2).
// en: The characters have already been checked by isCompactChars. Strict also rejects input whose extra bits are not 0.
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// isCompactChars は、s が base64url の文字とピリオドだけでできているかを確かめる。
// en: isCompactChars checks that s consists only of base64url characters and periods.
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
// en: Verify verifies the signature with key, using an algorithm in allowedAlgs.
// en:
// en: The algorithm is chosen from "what the verifier allows", not from "what the token's header says"
// en: (RFC 8725 §3.1). "none" MUST NOT be put in the list.
func (j *JWS) Verify(key *JWK, allowedAlgs []string) error {
	alg := j.Header.Alg
	if alg == "none" || !slices.Contains(allowedAlgs, alg) {
		return fmt.Errorf("%w: %q", ErrAlgNotAllowed, alg)
	}
	// 鍵の種類とアルゴリズムが合っているか（例: RSA 鍵で ES256 を検証しない）
	// en: Whether the key type matches the algorithm (for example, do not verify ES256 with an RSA key)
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
// en: VerifyWithSet picks candidate keys from a JWK Set and verifies the signature.
// en: It does not use a "key specified by the token itself" through the jku / x5u / jwk headers (in the spirit of RFC 8725 §3.10).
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
// en: keyMatchesAlg checks that the kty / crv / alg of a key are consistent with the algorithm.
// en:
// en: A key is used with one algorithm only (RFC 8725 §3.1). If the JWK has alg, the key is not used with anything else.
// en: An RSA key without alg could be used for both RS256 and PS256, so when the allow list has both,
// en: it is not used because it cannot be decided which one the key is for (if the allow list has only one RSA algorithm, the key is taken to be for it).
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
	case "RS256": // RSASSA-PKCS1-v1_5 + SHA-256（RFC 7518 §3.3） // en: RSASSA-PKCS1-v1_5 + SHA-256 (RFC 7518 §3.3)
		h := sha256.Sum256(input)
		if rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, h[:], sig) != nil {
			return ErrBadSignature
		}
	case "PS256": // RSASSA-PSS + SHA-256、MGF1 も SHA-256、ソルト長はハッシュ長（RFC 7518 §3.5） // en: RSASSA-PSS + SHA-256, MGF1 also uses SHA-256, and the salt length is the hash length (RFC 7518 §3.5)
		h := sha256.Sum256(input)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		if rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, h[:], sig, opts) != nil {
			return ErrBadSignature
		}
	case "ES256": // ECDSA P-256 + SHA-256（RFC 7518 §3.4） // en: ECDSA P-256 + SHA-256 (RFC 7518 §3.4)
		// 署名は DER ではなく、R と S を 32 オクテットずつ連結した 64 オクテット
		// en: The signature is not DER but 64 octets: R and S concatenated, 32 octets each
		if len(sig) != 64 {
			return ErrBadSignature
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		h := sha256.Sum256(input)
		if !ecdsa.Verify(pub.(*ecdsa.PublicKey), h[:], r, s) {
			return ErrBadSignature
		}
	case "EdDSA", "Ed25519": // RFC 8037 §3.1 / RFC 9864 の完全指定アルゴリズム名 // en: RFC 8037 §3.1 / the fully-specified algorithm name of RFC 9864
		if !ed25519.Verify(pub.(ed25519.PublicKey), input, sig) {
			return ErrBadSignature
		}
	default:
		return fmt.Errorf("%w: %q", ErrAlgNotAllowed, alg)
	}
	return nil
}

// #endregion algorithms
