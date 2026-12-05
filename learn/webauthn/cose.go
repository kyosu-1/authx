package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
)

// ErrCOSEKey は COSE_Key が不正、または対応していない形式だったことを表す。
// en: ErrCOSEKey means the COSE_Key is invalid, or is in a form that is not supported.
var ErrCOSEKey = errors.New("webauthn: invalid or unsupported COSE key")

// ErrSignature は署名検証に失敗したことを表す。
// en: ErrSignature means signature verification failed.
var ErrSignature = errors.New("webauthn: signature verification failed")

// #region cose-alg
// COSEAlgorithm は COSE のアルゴリズム識別子（§5.8.5 COSEAlgorithmIdentifier）。
// 値は IANA の COSE Algorithms レジストリで決まっている。
// en: COSEAlgorithm is the COSE algorithm identifier (§5.8.5 COSEAlgorithmIdentifier).
// en: The values are fixed by the IANA COSE Algorithms registry.
type COSEAlgorithm int64

const (
	AlgES256   COSEAlgorithm = -7   // ECDSA w/ SHA-256（RFC 9053 §2.1）。§5.8.5: P-256（crv 1）に限る // en: ECDSA w/ SHA-256 (RFC 9053 §2.1). §5.8.5: limited to P-256 (crv 1)
	AlgES384   COSEAlgorithm = -35  // ECDSA w/ SHA-384。§5.8.5: P-384（crv 2）に限る // en: ECDSA w/ SHA-384. §5.8.5: limited to P-384 (crv 2)
	AlgES512   COSEAlgorithm = -36  // ECDSA w/ SHA-512。§5.8.5: P-521（crv 3）に限る // en: ECDSA w/ SHA-512. §5.8.5: limited to P-521 (crv 3)
	AlgEdDSA   COSEAlgorithm = -8   // EdDSA（RFC 9053 §2.2）。§5.8.5: Ed25519（crv 6）に限る // en: EdDSA (RFC 9053 §2.2). §5.8.5: limited to Ed25519 (crv 6)
	AlgEd25519 COSEAlgorithm = -19  // Ed25519（RFC 9864 §2.2）。WebAuthn では -8 + crv 6 と同等の扱い（§5.8.5） // en: Ed25519 (RFC 9864 §2.2). In WebAuthn it is treated the same as -8 + crv 6 (§5.8.5)
	AlgRS256   COSEAlgorithm = -257 // RSASSA-PKCS1-v1_5 w/ SHA-256（RFC 8812 §2） // en: RSASSA-PKCS1-v1_5 w/ SHA-256 (RFC 8812 §2)
)

// #endregion cose-alg

// COSE_Key のラベル（RFC 9052 §7.1, RFC 9053 §7.1, RFC 8230 §4）。
// en: Labels of COSE_Key (RFC 9052 §7.1, RFC 9053 §7.1, RFC 8230 §4).
const (
	coseKeyKty = 1
	coseKeyAlg = 3
	// 鍵の種類ごとのパラメータ。同じ数値でも kty によって意味が違う
	// en: Parameters for each key type. The same number means something different depending on kty
	coseKeyCrv = -1 // EC2 / OKP: 曲線 // en: EC2 / OKP: curve
	coseKeyX   = -2 // EC2 / OKP: x 座標（OKP では公開鍵そのもの） // en: EC2 / OKP: x coordinate (for OKP, the public key itself)
	coseKeyY   = -3 // EC2: y 座標 // en: EC2: y coordinate
	coseKeyN   = -1 // RSA: modulus n
	coseKeyE   = -2 // RSA: public exponent e
)

// kty の値（RFC 9053 §7, RFC 8230 §4）
// en: Values of kty (RFC 9053 §7, RFC 8230 §4)
const (
	ktyOKP = 1
	ktyEC2 = 2
	ktyRSA = 3
)

// crv の値（RFC 9053 §7.1 Table 18）
// en: Values of crv (RFC 9053 §7.1 Table 18)
const (
	crvP256    = 1
	crvP384    = 2
	crvP521    = 3
	crvEd25519 = 6
)

// #region cose-key
// PublicKey は COSE_Key から取り出した公開鍵と、そのアルゴリズム。
// en: PublicKey is the public key taken from a COSE_Key, and its algorithm.
type PublicKey struct {
	Alg COSEAlgorithm
	Key crypto.PublicKey // *ecdsa.PublicKey / *rsa.PublicKey / ed25519.PublicKey
}

// ParseCOSEKey は COSE_Key（CBOR）を解析して Go の公開鍵にする。
//
// §6.5.1 の credentialPublicKey の要件:
//   - "alg" を必ず含む（MUST）
//   - それ以外の OPTIONAL なパラメータを含まない（MUST NOT）
//   - kty と alg で REQUIRED とされているパラメータを含む（MUST）
//
// ここでは「知らないラベルがあれば拒否する」ことで 2 つ目の要件を確かめる。
// en: ParseCOSEKey parses a COSE_Key (CBOR) into a Go public key.
// en:
// en: Requirements for credentialPublicKey in §6.5.1:
// en:   - It MUST contain "alg"
// en:   - It MUST NOT contain any other OPTIONAL parameters
// en:   - It MUST contain the parameters that are REQUIRED for kty and alg
// en:
// en: Here, the second requirement is checked by "rejecting any label that is not known".
func ParseCOSEKey(data []byte) (*PublicKey, error) {
	v, err := decodeCBOR(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCOSEKey, err)
	}
	m, ok := v.(cborMap)
	if !ok {
		return nil, fmt.Errorf("%w: not a CBOR map", ErrCOSEKey)
	}
	kty, err := intParam(m, coseKeyKty)
	if err != nil {
		return nil, err
	}
	alg, err := intParam(m, coseKeyAlg)
	if err != nil {
		return nil, err
	}
	switch COSEAlgorithm(alg) {
	case AlgES256:
		return parseEC2(m, kty, AlgES256, crvP256, elliptic.P256())
	case AlgES384:
		return parseEC2(m, kty, AlgES384, crvP384, elliptic.P384())
	case AlgES512:
		return parseEC2(m, kty, AlgES512, crvP521, elliptic.P521())
	case AlgEdDSA, AlgEd25519:
		return parseOKP(m, kty, COSEAlgorithm(alg))
	case AlgRS256:
		return parseRSA(m, kty)
	default:
		return nil, fmt.Errorf("%w: unsupported alg %d", ErrCOSEKey, alg)
	}
}

// #endregion cose-key

// #region cose-ec2
func parseEC2(m cborMap, kty int64, alg COSEAlgorithm, wantCrv int64, curve elliptic.Curve) (*PublicKey, error) {
	if kty != ktyEC2 {
		return nil, fmt.Errorf("%w: alg %d requires kty EC2, got %d", ErrCOSEKey, alg, kty)
	}
	if err := onlyLabels(m, coseKeyKty, coseKeyAlg, coseKeyCrv, coseKeyX, coseKeyY); err != nil {
		return nil, err
	}
	// §5.8.5: ES256 は crv 1（P-256）を使わなければならない（MUST）、など。
	// RFC 9053 §7.1 も「鍵の種類と曲線が一致しているか確かめなければならない（MUST）」としている。
	// en: §5.8.5: ES256 MUST use crv 1 (P-256), and so on.
	// en: RFC 9053 §7.1 also says "it MUST be checked that the key type and the curve match".
	crv, err := intParam(m, coseKeyCrv)
	if err != nil {
		return nil, err
	}
	if crv != wantCrv {
		return nil, fmt.Errorf("%w: alg %d requires crv %d, got %d", ErrCOSEKey, alg, wantCrv, crv)
	}
	x, err := bytesParam(m, coseKeyX)
	if err != nil {
		return nil, err
	}
	// §5.8.5: 圧縮形式の点は使ってはならない。y は真偽値（圧縮形式）ではなくバイト列でなければならない
	// en: §5.8.5: compressed points MUST NOT be used. y MUST be a byte string, not a boolean (the compressed form)
	y, err := bytesParam(m, coseKeyY)
	if err != nil {
		return nil, err
	}
	size := (curve.Params().BitSize + 7) / 8
	// RFC 9053 §7.1.1: x と y は先頭のゼロも含めて曲線の座標長ちょうどで符号化される
	// en: RFC 9053 §7.1.1: x and y are encoded at exactly the coordinate length of the curve, including leading zeros
	if len(x) != size || len(y) != size {
		return nil, fmt.Errorf("%w: coordinate length must be %d bytes", ErrCOSEKey, size)
	}
	// ParseUncompressedPublicKey は点が曲線上にあることも確かめる（不正な曲線攻撃の対策）
	// en: ParseUncompressedPublicKey also checks that the point is on the curve (a defense against invalid-curve attacks)
	uncompressed := append(append([]byte{0x04}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCOSEKey, err)
	}
	return &PublicKey{Alg: alg, Key: pub}, nil
}

// #endregion cose-ec2

func parseOKP(m cborMap, kty int64, alg COSEAlgorithm) (*PublicKey, error) {
	if kty != ktyOKP {
		return nil, fmt.Errorf("%w: alg %d requires kty OKP, got %d", ErrCOSEKey, alg, kty)
	}
	if err := onlyLabels(m, coseKeyKty, coseKeyAlg, coseKeyCrv, coseKeyX); err != nil {
		return nil, err
	}
	// §5.8.5: EdDSA（-8）は crv 6（Ed25519）を使わなければならない（MUST）。
	// -19 は定義上 Ed25519 専用（RFC 9864 §2.2）だが、鍵の表現は従来どおり crv を持つ（RFC 9864 §5）。
	// en: §5.8.5: EdDSA (-8) MUST use crv 6 (Ed25519).
	// en: -19 is by definition for Ed25519 only (RFC 9864 §2.2), but the key representation still carries crv as before (RFC 9864 §5).
	crv, err := intParam(m, coseKeyCrv)
	if err != nil {
		return nil, err
	}
	if crv != crvEd25519 {
		return nil, fmt.Errorf("%w: only Ed25519 (crv 6) is supported, got crv %d", ErrCOSEKey, crv)
	}
	x, err := bytesParam(m, coseKeyX)
	if err != nil {
		return nil, err
	}
	if len(x) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 public key must be %d bytes", ErrCOSEKey, ed25519.PublicKeySize)
	}
	return &PublicKey{Alg: alg, Key: ed25519.PublicKey(x)}, nil
}

func parseRSA(m cborMap, kty int64) (*PublicKey, error) {
	if kty != ktyRSA {
		return nil, fmt.Errorf("%w: RS256 requires kty RSA, got %d", ErrCOSEKey, kty)
	}
	if err := onlyLabels(m, coseKeyKty, coseKeyAlg, coseKeyN, coseKeyE); err != nil {
		return nil, err
	}
	n, err := bytesParam(m, coseKeyN)
	if err != nil {
		return nil, err
	}
	e, err := bytesParam(m, coseKeyE)
	if err != nil {
		return nil, err
	}
	if len(e) == 0 || len(e) > 4 {
		return nil, fmt.Errorf("%w: unsupported RSA exponent length %d", ErrCOSEKey, len(e))
	}
	var exp int
	for _, b := range e {
		exp = exp<<8 | int(b)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}
	if pub.N.BitLen() < 2048 {
		// RFC 8812 §2: RS256 では 2048 ビット以上の鍵を使わなければならない（MUST）
		// en: RFC 8812 §2: RS256 MUST use a key of 2048 bits or more
		return nil, fmt.Errorf("%w: RSA modulus too small (%d bits)", ErrCOSEKey, pub.N.BitLen())
	}
	return &PublicKey{Alg: AlgRS256, Key: pub}, nil
}

// #region verify-signature
// Verify は msg に対する署名 sig を検証する。
// 署名の形式は §6.5.5 Signature Formats for Packed Attestation, FIDO U2F Attestation, and Assertion Signatures による。
//   - ECDSA: ASN.1 DER の Ecdsa-Sig-Value（r と s の単純な連結ではない）
//   - RS256: RSASSA-PKCS1-v1_5（RFC 8017 §8.2）。署名値はそのままのバイト列
//   - Ed25519: RFC 8032 の 64 バイトの署名
//
// en: Verify verifies the signature sig over msg.
// en: The signature format follows §6.5.5 Signature Formats for Packed Attestation, FIDO U2F Attestation, and Assertion Signatures.
// en:   - ECDSA: ASN.1 DER Ecdsa-Sig-Value (not a simple concatenation of r and s)
// en:   - RS256: RSASSA-PKCS1-v1_5 (RFC 8017 §8.2). The signature value is the bytes as they are
// en:   - Ed25519: the 64-byte signature of RFC 8032
func (k *PublicKey) Verify(msg, sig []byte) error {
	ok := false
	switch pub := k.Key.(type) {
	case *ecdsa.PublicKey:
		var digest []byte
		switch k.Alg {
		case AlgES256:
			h := sha256.Sum256(msg)
			digest = h[:]
		case AlgES384:
			h := sha512.Sum384(msg)
			digest = h[:]
		case AlgES512:
			h := sha512.Sum512(msg)
			digest = h[:]
		}
		ok = ecdsa.VerifyASN1(pub, digest, sig)
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		ok = rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil
	case ed25519.PublicKey:
		ok = ed25519.Verify(pub, msg, sig)
	}
	if !ok {
		return ErrSignature
	}
	return nil
}

// #endregion verify-signature

func intParam(m cborMap, label int64) (int64, error) {
	v, ok := m.get(label)
	if !ok {
		return 0, fmt.Errorf("%w: missing parameter %d", ErrCOSEKey, label)
	}
	i, ok := v.(int64)
	if !ok {
		return 0, fmt.Errorf("%w: parameter %d must be an integer", ErrCOSEKey, label)
	}
	return i, nil
}

func bytesParam(m cborMap, label int64) ([]byte, error) {
	v, ok := m.get(label)
	if !ok {
		return nil, fmt.Errorf("%w: missing parameter %d", ErrCOSEKey, label)
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("%w: parameter %d must be a byte string", ErrCOSEKey, label)
	}
	return b, nil
}

// onlyLabels は m のキーが allowed のどれかであることを確かめる。
// en: onlyLabels checks that every key of m is one of allowed.
func onlyLabels(m cborMap, allowed ...int64) error {
	for _, k := range m.keys {
		ki, ok := k.(int64)
		if !ok {
			return fmt.Errorf("%w: unexpected label %v", ErrCOSEKey, k)
		}
		found := false
		for _, a := range allowed {
			if ki == a {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: unexpected label %d", ErrCOSEKey, ki)
		}
	}
	return nil
}
