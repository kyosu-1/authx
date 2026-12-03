package webauthn

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrAuthenticatorData は authenticator data の構造が不正だったことを表す。
var ErrAuthenticatorData = errors.New("webauthn: invalid authenticator data")

// #region flags
// AuthenticatorFlags は authenticator data の flags バイト（§6.1）。
type AuthenticatorFlags byte

// 各ビットの意味（§6.1 の表）。ビット 1 と 5 は将来のために予約（RFU）。
const (
	FlagUP AuthenticatorFlags = 1 << 0 // User Present: ユーザーの存在確認（タップなど）をした
	FlagUV AuthenticatorFlags = 1 << 2 // User Verified: ユーザー検証（PIN・生体認証など）をした
	FlagBE AuthenticatorFlags = 1 << 3 // Backup Eligibility: このクレデンシャルはバックアップ（同期）されうる
	FlagBS AuthenticatorFlags = 1 << 4 // Backup State: このクレデンシャルは現在バックアップされている
	FlagAT AuthenticatorFlags = 1 << 6 // Attested credential data included
	FlagED AuthenticatorFlags = 1 << 7 // Extension data included
)

// Has は f にビット b が立っているかを返す。
func (f AuthenticatorFlags) Has(b AuthenticatorFlags) bool { return f&b != 0 }

// #endregion flags

// #region authdata-types
// AuthenticatorData は §6.1 の authenticator data を解析した結果。
//
//	rpIdHash (32) | flags (1) | signCount (4, ビッグエンディアン) | attestedCredentialData (可変) | extensions (可変, CBOR)
type AuthenticatorData struct {
	Raw                []byte // 署名検証に使うので、解析前のバイト列をそのまま持っておく
	RPIDHash           [32]byte
	Flags              AuthenticatorFlags
	SignCount          uint32
	AttestedCredential *AttestedCredentialData // AT フラグが立っているときだけ
	Extensions         cborMap                 // ED フラグが立っているときだけ
}

// AttestedCredentialData は §6.5.1 の attested credential data。
//
//	aaguid (16) | credentialIdLength (2, ビッグエンディアン) | credentialId | credentialPublicKey (COSE_Key, CBOR)
type AttestedCredentialData struct {
	AAGUID       [16]byte
	CredentialID []byte
	PublicKey    []byte // COSE_Key の CBOR バイト列そのまま。保存して認証時に使う
}

// #endregion authdata-types

// §6.5.1: credentialIdLength は 1023 以下でなければならない（MUST）。
const maxCredentialIDLength = 1023

// #region parse-authdata
// ParseAuthenticatorData は authenticator data を解析する。
// 末尾に解釈できないバイトが残っている場合はエラーにする。
func ParseAuthenticatorData(raw []byte) (*AuthenticatorData, error) {
	// 最低 37 バイト: rpIdHash 32 + flags 1 + signCount 4（§6.1）
	if len(raw) < 37 {
		return nil, fmt.Errorf("%w: %d bytes is shorter than 37", ErrAuthenticatorData, len(raw))
	}
	ad := &AuthenticatorData{Raw: raw}
	copy(ad.RPIDHash[:], raw[:32])
	ad.Flags = AuthenticatorFlags(raw[32])
	ad.SignCount = binary.BigEndian.Uint32(raw[33:37])
	rest := raw[37:]

	if ad.Flags.Has(FlagAT) {
		acd, n, err := parseAttestedCredentialData(rest)
		if err != nil {
			return nil, err
		}
		ad.AttestedCredential = acd
		rest = rest[n:]
	}
	if ad.Flags.Has(FlagED) {
		// 拡張の出力は CBOR の map（§9）
		v, n, err := decodeCBORPrefix(rest)
		if err != nil {
			return nil, fmt.Errorf("%w: extensions: %w", ErrAuthenticatorData, err)
		}
		m, ok := v.(cborMap)
		if !ok {
			return nil, fmt.Errorf("%w: extensions must be a CBOR map", ErrAuthenticatorData)
		}
		ad.Extensions = m
		rest = rest[n:]
	}
	if len(rest) != 0 {
		// AT/ED フラグと実際の中身が食い違っている（例: ED が立っていないのに拡張データがある）
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrAuthenticatorData, len(rest))
	}
	return ad, nil
}

func parseAttestedCredentialData(b []byte) (*AttestedCredentialData, int, error) {
	if len(b) < 18 { // aaguid 16 + credentialIdLength 2
		return nil, 0, fmt.Errorf("%w: attested credential data too short", ErrAuthenticatorData)
	}
	acd := &AttestedCredentialData{}
	copy(acd.AAGUID[:], b[:16])
	idLen := int(binary.BigEndian.Uint16(b[16:18]))
	// §6.5.1: credentialIdLength は 1023 以下でなければならない（MUST）
	if idLen > maxCredentialIDLength {
		return nil, 0, fmt.Errorf("%w: credential ID length %d exceeds %d", ErrAuthenticatorData, idLen, maxCredentialIDLength)
	}
	if len(b) < 18+idLen {
		return nil, 0, fmt.Errorf("%w: credential ID truncated", ErrAuthenticatorData)
	}
	acd.CredentialID = b[18 : 18+idLen]
	// COSE_Key の長さはどこにも書かれていない。CBOR を 1 項目だけ読んで、消費したバイト数で終わりを知る
	keyStart := 18 + idLen
	v, n, err := decodeCBORPrefix(b[keyStart:])
	if err != nil {
		return nil, 0, fmt.Errorf("%w: credential public key: %w", ErrAuthenticatorData, err)
	}
	if _, ok := v.(cborMap); !ok {
		return nil, 0, fmt.Errorf("%w: credential public key must be a CBOR map", ErrAuthenticatorData)
	}
	acd.PublicKey = b[keyStart : keyStart+n]
	return acd, keyStart + n, nil
}

// #endregion parse-authdata
