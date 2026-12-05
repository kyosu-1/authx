package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
)

// ErrAttestation はアテステーションステートメントの検証に失敗したことを表す。
// en: ErrAttestation means verification of the attestation statement failed.
var ErrAttestation = errors.New("webauthn: attestation verification failed")

// #region attestation-types
// AttestationType はアテステーションの種類（§6.5.3 Attestation Types）。
// en: AttestationType is the kind of attestation (§6.5.3 Attestation Types).
type AttestationType string

const (
	// AttestationNone: アテステーション情報がない（fmt "none"）
	// en: AttestationNone: there is no attestation information (fmt "none")
	AttestationNone AttestationType = "none"
	// AttestationSelf: クレデンシャル自身の秘密鍵で署名している。
	// 「この公開鍵の持ち主が署名した」ことしか分からず、認証器の機種は証明されない
	// en: AttestationSelf: signed with the credential's own private key.
	// en: All it shows is that "the owner of this public key signed"; it does not prove the model of the authenticator
	AttestationSelf AttestationType = "self"
	// AttestationBasicOrAttCA: 証明書（x5c）付き。Basic か AttCA かは x5c だけでは区別しきれない（§8.2 の手順）
	// en: AttestationBasicOrAttCA: has a certificate (x5c). x5c alone cannot fully tell Basic from AttCA (procedure in §8.2)
	AttestationBasicOrAttCA AttestationType = "basic-or-attca"
)

// attestationResult は §7.1 手順 22 の「検証手順の出力」。
// en: attestationResult is the "output of the verification procedure" of §7.1 step 22.
type attestationResult struct {
	Type      AttestationType
	TrustPath []*x509.Certificate // x5c。Self と None では空 // en: x5c. Empty for Self and None
}

// #endregion attestation-types

// #region verify-attestation
// verifyAttestationStatement は fmt ごとの検証手順（§8）を実行する。§7.1 手順 21〜22。
// en: verifyAttestationStatement runs the per-fmt verification procedure (§8). §7.1 steps 21 to 22.
func verifyAttestationStatement(format string, attStmt cborMap, authData *AuthenticatorData, clientDataHash []byte) (*attestationResult, error) {
	// 手順 21: fmt は大文字小文字を区別して照合する（§8.1: case-sensitive で照合しなければならない）
	// en: Step 21: match fmt case-sensitively (§8.1: it MUST be matched case-sensitively)
	switch format {
	case "none":
		return verifyNoneAttestation(attStmt)
	case "packed":
		return verifyPackedAttestation(attStmt, authData, clientDataHash)
	default:
		return nil, fmt.Errorf("%w: unsupported attestation format %q", ErrAttestation, format)
	}
}

// verifyNoneAttestation は §8.7。attStmt は空の map でなければならない。
// en: verifyNoneAttestation is §8.7. attStmt MUST be an empty map.
func verifyNoneAttestation(attStmt cborMap) (*attestationResult, error) {
	if len(attStmt.keys) != 0 {
		return nil, fmt.Errorf("%w: none attestation must have an empty attStmt", ErrAttestation)
	}
	return &attestationResult{Type: AttestationNone}, nil
}

// #endregion verify-attestation

// #region verify-packed
// verifyPackedAttestation は §8.2 Packed Attestation Statement Format の検証手順。
// en: verifyPackedAttestation is the verification procedure of §8.2 Packed Attestation Statement Format.
func verifyPackedAttestation(attStmt cborMap, authData *AuthenticatorData, clientDataHash []byte) (*attestationResult, error) {
	alg, ok := attStmt.get("alg")
	algNum, isInt := alg.(int64)
	if !ok || !isInt {
		return nil, fmt.Errorf("%w: packed: alg missing", ErrAttestation)
	}
	sigV, ok := attStmt.get("sig")
	sig, isBytes := sigV.([]byte)
	if !ok || !isBytes {
		return nil, fmt.Errorf("%w: packed: sig missing", ErrAttestation)
	}
	// 署名対象は authenticatorData || clientDataHash（認証時の署名と同じ形）
	// en: What is signed is authenticatorData || clientDataHash (the same form as the signature at authentication)
	signed := slices.Concat(authData.Raw, clientDataHash)

	x5cV, hasX5c := attStmt.get("x5c")
	if !hasX5c {
		// x5c がなければ self attestation
		// en: Without x5c, it is self attestation
		if err := onlyKeys(attStmt, "alg", "sig"); err != nil {
			return nil, err
		}
		credKey, err := ParseCOSEKey(authData.AttestedCredential.PublicKey)
		if err != nil {
			return nil, err
		}
		// alg がクレデンシャル公開鍵のアルゴリズムと一致するか
		// en: Check that alg matches the algorithm of the credential public key
		if COSEAlgorithm(algNum) != credKey.Alg {
			return nil, fmt.Errorf("%w: packed self: alg %d does not match credential key alg %d", ErrAttestation, algNum, credKey.Alg)
		}
		// クレデンシャル公開鍵で sig を検証する
		// en: Verify sig with the credential public key
		if err := credKey.Verify(signed, sig); err != nil {
			return nil, fmt.Errorf("%w: packed self: %w", ErrAttestation, err)
		}
		return &attestationResult{Type: AttestationSelf}, nil
	}

	if err := onlyKeys(attStmt, "alg", "sig", "x5c"); err != nil {
		return nil, err
	}
	x5c, ok := x5cV.([]any)
	if !ok || len(x5c) == 0 {
		return nil, fmt.Errorf("%w: packed: x5c must be a non-empty array", ErrAttestation)
	}
	var chain []*x509.Certificate
	for _, c := range x5c {
		der, ok := c.([]byte)
		if !ok {
			return nil, fmt.Errorf("%w: packed: x5c element must be a byte string", ErrAttestation)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: packed: %w", ErrAttestation, err)
		}
		chain = append(chain, cert)
	}
	// x5c の先頭が attestnCert（MUST）
	// en: The first element of x5c is attestnCert (MUST)
	attestnCert := chain[0]

	// attestnCert の公開鍵と alg で sig を検証する
	// en: Verify sig with the public key of attestnCert and alg
	attKey, err := publicKeyFromCert(attestnCert, COSEAlgorithm(algNum))
	if err != nil {
		return nil, err
	}
	if err := attKey.Verify(signed, sig); err != nil {
		return nil, fmt.Errorf("%w: packed: %w", ErrAttestation, err)
	}
	// attestnCert が §8.2.1 の要件を満たすか
	// en: Check that attestnCert satisfies the requirements of §8.2.1
	if err := checkPackedCertRequirements(attestnCert, authData.AttestedCredential.AAGUID); err != nil {
		return nil, err
	}
	return &attestationResult{Type: AttestationBasicOrAttCA, TrustPath: chain}, nil
}

// #endregion verify-packed

// #region packed-cert
// id-fido-gen-ce-aaguid（§8.2.1）
// en: id-fido-gen-ce-aaguid (§8.2.1)
var oidFIDOGenCEAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// checkPackedCertRequirements は §8.2.1 Certificate Requirements for Packed Attestation Statements。
// en: checkPackedCertRequirements is §8.2.1 Certificate Requirements for Packed Attestation Statements.
func checkPackedCertRequirements(cert *x509.Certificate, aaguid [16]byte) error {
	// Version は 3 でなければならない（MUST）
	// en: Version MUST be 3
	if cert.Version != 3 {
		return fmt.Errorf("%w: attestation certificate version must be 3", ErrAttestation)
	}
	// Subject の C / O / OU / CN。OU は "Authenticator Attestation" という固定文字列（MUST）
	// en: Subject C / O / OU / CN. OU MUST be the fixed string "Authenticator Attestation"
	s := cert.Subject
	if len(s.Country) != 1 || len(s.Organization) != 1 || s.CommonName == "" ||
		len(s.OrganizationalUnit) != 1 || s.OrganizationalUnit[0] != "Authenticator Attestation" {
		return fmt.Errorf("%w: attestation certificate subject does not meet §8.2.1", ErrAttestation)
	}
	// Basic Constraints の CA は false でなければならない（MUST）
	// en: CA in Basic Constraints MUST be false
	if !cert.BasicConstraintsValid || cert.IsCA {
		return fmt.Errorf("%w: attestation certificate must have basic constraints CA=false", ErrAttestation)
	}
	// id-fido-gen-ce-aaguid 拡張があれば、authenticator data の aaguid と一致するか（§8.2 の検証手順）。
	// 拡張は critical にしてはならない（MUST NOT）。値は OCTET STRING を OCTET STRING で包んだもの
	// en: If the id-fido-gen-ce-aaguid extension is present, check that it matches the aaguid in authenticator data (verification procedure in §8.2).
	// en: The extension MUST NOT be marked critical. The value is an OCTET STRING wrapped in an OCTET STRING
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidFIDOGenCEAAGUID) {
			continue
		}
		if ext.Critical {
			return fmt.Errorf("%w: id-fido-gen-ce-aaguid must not be critical", ErrAttestation)
		}
		var inner []byte
		if rest, err := asn1.Unmarshal(ext.Value, &inner); err != nil || len(rest) != 0 {
			return fmt.Errorf("%w: malformed id-fido-gen-ce-aaguid", ErrAttestation)
		}
		if !bytes.Equal(inner, aaguid[:]) {
			return fmt.Errorf("%w: AAGUID in certificate does not match authenticator data", ErrAttestation)
		}
	}
	return nil
}

// #endregion packed-cert

// publicKeyFromCert は証明書の公開鍵が alg と整合しているか確かめて PublicKey にする。
// en: publicKeyFromCert checks that the certificate's public key is consistent with alg and turns it into a PublicKey.
func publicKeyFromCert(cert *x509.Certificate, alg COSEAlgorithm) (*PublicKey, error) {
	var ok bool
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch alg {
		case AlgES256:
			ok = pub.Curve == elliptic.P256()
		case AlgES384:
			ok = pub.Curve == elliptic.P384()
		case AlgES512:
			ok = pub.Curve == elliptic.P521()
		}
	case *rsa.PublicKey:
		ok = alg == AlgRS256 && pub.N.BitLen() >= 2048
	case ed25519.PublicKey:
		ok = alg == AlgEdDSA || alg == AlgEd25519
	}
	if !ok {
		return nil, fmt.Errorf("%w: certificate key does not match alg %d", ErrAttestation, alg)
	}
	return &PublicKey{Alg: alg, Key: cert.PublicKey}, nil
}

// onlyKeys は attStmt に想定外のキーがないことを確かめる（CDDL の構文どおりかの確認）。
// en: onlyKeys checks that attStmt has no unexpected keys (a check that it follows the CDDL syntax).
func onlyKeys(m cborMap, allowed ...string) error {
	for _, k := range m.keys {
		s, ok := k.(string)
		if !ok || !slices.Contains(allowed, s) {
			return fmt.Errorf("%w: unexpected attStmt key %v", ErrAttestation, k)
		}
	}
	return nil
}
