// Package webauthntest は、テスト用のソフトウェア認証器（authenticator）とクライアント（ブラウザ）の
// 最小限の模倣です。ES256 のクレデンシャルを作り、アテステーション形式 "none" で登録応答を、
// また認証応答（assertion）を組み立てます。
//
// 本物の認証器と違い、ユーザーの存在確認や検証は行わず、フラグの値をそのまま指定できます。
// これは「UP が立っていない」「origin が違う」といった不正な応答を作って、
// RP 側の検証が正しく拒否するかを確かめるためです。
//
// # 本番で使わないでください
//
// 秘密鍵はメモリ上にそのまま置いています。テスト専用です。
// en: Package webauthntest is a minimal imitation of a software authenticator and a client (browser) for testing.
// en: It creates ES256 credentials, and builds a registration response with the attestation format "none"
// en: and an authentication response (assertion).
// en:
// en: Unlike a real authenticator, it does not perform user presence checks or verification, and the flag values can be specified as they are.
// en: This is so that invalid responses such as "UP is not set" or "the origin is different" can be made,
// en: to check that verification on the RP side rejects them correctly.
// en:
// en: # Do not use this in production
// en:
// en: The private key is kept in memory as it is. This is for testing only.
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
)

// Ceremony は 1 回の登録・認証で、クライアントと認証器に与える値。
// 不正な応答を作るテストでは、ここを書き換える。
// en: Ceremony holds the values given to the client and the authenticator in one registration or authentication.
// en: Tests that make invalid responses rewrite this.
type Ceremony struct {
	RPID      string // 認証器が rpIdHash を計算する RP ID // en: the RP ID with which the authenticator computes rpIdHash
	Origin    string // clientDataJSON の origin // en: the origin in clientDataJSON
	Challenge []byte // RP から渡された challenge // en: the challenge passed from the RP

	UserPresent  bool // UP フラグ // en: UP flag
	UserVerified bool // UV フラグ // en: UV flag

	CrossOrigin bool   // clientDataJSON の crossOrigin // en: crossOrigin in clientDataJSON
	TopOrigin   string // clientDataJSON の topOrigin（空なら含めない） // en: topOrigin in clientDataJSON (not included if empty)

	// Type は clientDataJSON の type を上書きする（空なら "webauthn.create" / "webauthn.get"）。
	// en: Type overrides the type in clientDataJSON (if empty, "webauthn.create" / "webauthn.get").
	Type string
}

// Authenticator はソフトウェア認証器。
// en: Authenticator is a software authenticator.
type Authenticator struct {
	AAGUID [16]byte
	// BackupEligible / BackupState は作るクレデンシャルの BE / BS フラグ。
	// 同期されるパスキーを模倣するなら両方 true にする。
	// en: BackupEligible / BackupState are the BE / BS flags of the credentials it creates.
	// en: To imitate a synced passkey, set both to true.
	BackupEligible bool
	BackupState    bool
	// UseCounter が false なら署名カウンタは常に 0（カウンタ非対応の認証器と同じ）。
	// en: If UseCounter is false, the signature counter is always 0 (the same as an authenticator without counter support).
	UseCounter bool
	// NextCredentialID を設定すると、次に作るクレデンシャルの ID にそれを使う（重複 ID のテスト用）。
	// en: If NextCredentialID is set, it is used as the ID of the next credential created (for testing duplicate IDs).
	NextCredentialID []byte

	creds map[string]*credential
}

type credential struct {
	id         []byte
	key        *ecdsa.PrivateKey
	rpID       string
	userHandle []byte
	signCount  uint32
}

// Registration は navigator.credentials.create() の結果に相当する。
// en: Registration corresponds to the result of navigator.credentials.create().
type Registration struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AttestationObject []byte
	AuthenticatorData []byte
	PublicKey         []byte // COSE_Key
	Transports        []string
}

// Assertion は navigator.credentials.get() の結果に相当する。
// en: Assertion corresponds to the result of navigator.credentials.get().
type Assertion struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
	UserHandle        []byte
}

// Create は新しいクレデンシャルを作り、登録応答を返す。
// en: Create makes a new credential and returns the registration response.
func (a *Authenticator) Create(c Ceremony, userHandle []byte) (*Registration, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	if a.NextCredentialID != nil {
		id, a.NextCredentialID = a.NextCredentialID, nil
	}
	cred := &credential{id: id, key: key, rpID: c.RPID, userHandle: slices.Clone(userHandle)}
	if a.creds == nil {
		a.creds = map[string]*credential{}
	}
	a.creds[string(id)] = cred

	cose, err := coseES256(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	// attested credential data: aaguid | credentialIdLength | credentialId | credentialPublicKey（§6.5.1）
	// en: attested credential data: aaguid | credentialIdLength | credentialId | credentialPublicKey (§6.5.1)
	acd := slices.Concat(a.AAGUID[:], binary.BigEndian.AppendUint16(nil, uint16(len(id))), id, cose)
	authData := a.authData(c, 0, true, acd)

	clientDataJSON, err := clientData(c, "webauthn.create")
	if err != nil {
		return nil, err
	}
	// attestationObject: {"fmt": "none", "attStmt": {}, "authData": ...}（§6.5.4, §8.7）。
	// CTAP2 canonical CBOR のキー順（長さの短い順）で並べる
	// en: attestationObject: {"fmt": "none", "attStmt": {}, "authData": ...} (§6.5.4, §8.7).
	// en: Arrange the keys in CTAP2 canonical CBOR key order (shorter first)
	attObj := encodeMap(
		kv{text("fmt"), text("none")},
		kv{text("attStmt"), encodeMap()},
		kv{text("authData"), byteString(authData)},
	)
	return &Registration{
		CredentialID:      id,
		ClientDataJSON:    clientDataJSON,
		AttestationObject: attObj,
		AuthenticatorData: authData,
		PublicKey:         cose,
		Transports:        []string{"internal"},
	}, nil
}

// Get は credentialID のクレデンシャルで認証応答を作る。
// en: Get makes an authentication response with the credential of credentialID.
func (a *Authenticator) Get(c Ceremony, credentialID []byte) (*Assertion, error) {
	cred, ok := a.creds[string(credentialID)]
	if !ok {
		return nil, errors.New("webauthntest: unknown credential")
	}
	if a.UseCounter {
		cred.signCount++
	}
	authData := a.authData(c, cred.signCount, false, nil)
	clientDataJSON, err := clientData(c, "webauthn.get")
	if err != nil {
		return nil, err
	}
	// 署名対象は authenticatorData || SHA-256(clientDataJSON)（§6.3.3, §7.2 手順 21）
	// en: What is signed is authenticatorData || SHA-256(clientDataJSON) (§6.3.3, §7.2 step 21)
	h := sha256.Sum256(clientDataJSON)
	digest := sha256.Sum256(slices.Concat(authData, h[:]))
	sig, err := ecdsa.SignASN1(rand.Reader, cred.key, digest[:])
	if err != nil {
		return nil, err
	}
	return &Assertion{
		CredentialID:      cred.id,
		ClientDataJSON:    clientDataJSON,
		AuthenticatorData: authData,
		Signature:         sig,
		UserHandle:        slices.Clone(cred.userHandle),
	}, nil
}

// SetSignCount は署名カウンタを書き換える（クローンされた認証器の模倣に使う）。
// en: SetSignCount rewrites the signature counter (used to imitate a cloned authenticator).
func (a *Authenticator) SetSignCount(credentialID []byte, n uint32) {
	if cred, ok := a.creds[string(credentialID)]; ok {
		cred.signCount = n
	}
}

// authData は §6.1 の authenticator data を組み立てる。
// en: authData builds the authenticator data of §6.1.
func (a *Authenticator) authData(c Ceremony, signCount uint32, attested bool, acd []byte) []byte {
	rpIDHash := sha256.Sum256([]byte(c.RPID))
	var flags byte
	if c.UserPresent {
		flags |= 1 << 0
	}
	if c.UserVerified {
		flags |= 1 << 2
	}
	if a.BackupEligible {
		flags |= 1 << 3
	}
	if a.BackupState {
		flags |= 1 << 4
	}
	if attested {
		flags |= 1 << 6
	}
	out := slices.Concat(rpIDHash[:], []byte{flags}, binary.BigEndian.AppendUint32(nil, signCount))
	return append(out, acd...)
}

// clientData は §5.8.1.1 の手順で clientDataJSON を組み立てる（キーの順序が決まっている）。
// en: clientData builds clientDataJSON with the steps of §5.8.1.1 (the order of the keys is fixed).
func clientData(c Ceremony, defaultType string) ([]byte, error) {
	typ := c.Type
	if typ == "" {
		typ = defaultType
	}
	str := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	out := `{"type":` + str(typ) +
		`,"challenge":` + str(base64.RawURLEncoding.EncodeToString(c.Challenge)) +
		`,"origin":` + str(c.Origin)
	if c.CrossOrigin {
		out += `,"crossOrigin":true`
	} else {
		out += `,"crossOrigin":false`
	}
	if c.TopOrigin != "" {
		out += `,"topOrigin":` + str(c.TopOrigin)
	}
	return []byte(out + "}"), nil
}

// coseES256 は P-256 公開鍵を COSE_Key（§6.5.1.1 の EC2 の例と同じ形）にする。
// en: coseES256 turns a P-256 public key into a COSE_Key (the same form as the EC2 example in §6.5.1.1).
func coseES256(pub *ecdsa.PublicKey) ([]byte, error) {
	ecdhKey, err := pub.ECDH()
	if err != nil {
		return nil, err
	}
	raw := ecdhKey.Bytes() // 0x04 || x || y
	x, y := raw[1:33], raw[33:65]
	return encodeMap(
		kv{unsigned(1), unsigned(2)},  // kty: EC2
		kv{unsigned(3), negative(-7)}, // alg: ES256
		kv{negative(-1), unsigned(1)}, // crv: P-256
		kv{negative(-2), byteString(x)},
		kv{negative(-3), byteString(y)},
	), nil
}

// JSON は PublicKeyCredential.toJSON()（§5.1）が返す RegistrationResponseJSON と
// 同じ形の JSON を返す。バイナリはパディングなしの base64url。
// en: JSON returns JSON in the same form as the RegistrationResponseJSON that PublicKeyCredential.toJSON() (§5.1) returns.
// en: Binary values are base64url without padding.
func (r *Registration) JSON() ([]byte, error) {
	b64 := base64.RawURLEncoding.EncodeToString
	return json.Marshal(map[string]any{
		"id":    b64(r.CredentialID),
		"rawId": b64(r.CredentialID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":     b64(r.ClientDataJSON),
			"authenticatorData":  b64(r.AuthenticatorData),
			"transports":         r.Transports,
			"publicKeyAlgorithm": -7,
			"attestationObject":  b64(r.AttestationObject),
		},
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
	})
}

// JSON は AuthenticationResponseJSON と同じ形の JSON を返す。
// en: JSON returns JSON in the same form as AuthenticationResponseJSON.
func (a *Assertion) JSON() ([]byte, error) {
	b64 := base64.RawURLEncoding.EncodeToString
	resp := map[string]any{
		"clientDataJSON":    b64(a.ClientDataJSON),
		"authenticatorData": b64(a.AuthenticatorData),
		"signature":         b64(a.Signature),
	}
	if a.UserHandle != nil {
		resp["userHandle"] = b64(a.UserHandle)
	}
	return json.Marshal(map[string]any{
		"id":                      b64(a.CredentialID),
		"rawId":                   b64(a.CredentialID),
		"type":                    "public-key",
		"response":                resp,
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
	})
}
