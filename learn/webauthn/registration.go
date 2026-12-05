package webauthn

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

// 登録・認証の検証で使うエラー。
// en: Errors used in verifying registration and authentication.
var (
	ErrRPIDHashMismatch        = errors.New("webauthn: rpIdHash does not match the RP ID")
	ErrUserNotPresent          = errors.New("webauthn: user presence (UP) flag not set")
	ErrUserNotVerified         = errors.New("webauthn: user verification (UV) required but flag not set")
	ErrInvalidBackupFlags      = errors.New("webauthn: BS flag set without BE flag")
	ErrAlgorithmNotAllowed     = errors.New("webauthn: credential algorithm not in pubKeyCredParams")
	ErrAttestationNotTrusted   = errors.New("webauthn: attestation not acceptable under RP policy")
	ErrCredentialIDTooLong     = errors.New("webauthn: credential ID longer than 1023 bytes")
	ErrCredentialAlreadyExists = errors.New("webauthn: credential ID already registered")
	ErrMalformedAttestation    = errors.New("webauthn: malformed attestation object")
)

// #region registration-options
// RegistrationOptions は登録セレモニーで RP が期待する値と、RP のポリシー。
// 「navigator.credentials.create() に渡した options（pkOptions）」の中身もここに含める。
// en: RegistrationOptions holds the values the RP expects in the registration ceremony, and the RP's policy.
// en: It also includes the content of the "options passed to navigator.credentials.create() (pkOptions)".
type RegistrationOptions struct {
	RPID             string   // 期待する RP ID（例: "example.org"） // en: the expected RP ID (for example "example.org")
	Origins          []string // 期待するオリジン（例: "https://example.org"） // en: the expected origins (for example "https://example.org")
	AllowCrossOrigin bool     // iframe 埋め込みでの実行を想定するか // en: whether execution embedded in an iframe is expected
	TopOrigins       []string // 埋め込みを許す親ページのオリジン // en: origins of the parent pages that are allowed to embed
	Challenge        []byte   // このセレモニーのためにサーバーが生成・保存した challenge // en: the challenge the server generated and stored for this ceremony

	// ConditionalMediation は options.mediation が "conditional" だったか（§7.1 手順 15）。
	// en: ConditionalMediation is whether options.mediation was "conditional" (§7.1 step 15).
	ConditionalMediation bool
	// RequireUserVerification は RP がこの登録でユーザー検証を必須とするか（§7.1 手順 16）。
	// en: RequireUserVerification is whether the RP requires user verification for this registration (§7.1 step 16).
	RequireUserVerification bool
	// PubKeyCredParams は pkOptions.pubKeyCredParams に並べたアルゴリズム（§7.1 手順 20）。
	// en: PubKeyCredParams are the algorithms listed in pkOptions.pubKeyCredParams (§7.1 step 20).
	PubKeyCredParams []COSEAlgorithm

	// アテステーションのポリシー（§7.1 手順 23〜24）
	// en: Attestation policy (§7.1 steps 23 to 24)
	AllowNoneAttestation bool           // None を受け入れるか // en: whether to accept None
	AllowSelfAttestation bool           // Self を受け入れるか // en: whether to accept Self
	TrustAnchors         *x509.CertPool // x5c 付きのアテステーションを検証するルート証明書。nil なら受け入れない // en: root certificates used to verify attestation with x5c. If nil, it is not accepted
	Now                  time.Time      // 証明書の有効期限の判定に使う時刻。ゼロ値なら現在時刻 // en: the time used to judge certificate validity. If zero, the current time

	// IsCredentialIDRegistered は、その credential ID がすでにどれかのユーザーに登録済みかを返す（§7.1 手順 26）。
	// en: IsCredentialIDRegistered returns whether that credential ID is already registered to any user (§7.1 step 26).
	IsCredentialIDRegistered func(credentialID []byte) bool
}

// RegistrationResponse は navigator.credentials.create() の結果のうち、検証に使う部分。
// en: RegistrationResponse is the part of the result of navigator.credentials.create() that is used for verification.
type RegistrationResponse struct {
	RawID             []byte   // credential.rawId
	ClientDataJSON    []byte   // response.clientDataJSON
	AttestationObject []byte   // response.attestationObject
	Transports        []string // response.getTransports()
}

// #endregion registration-options

// #region credential-record
// CredentialRecord は RP が保存する「クレデンシャルレコード」（§4 credential record, §7.1 手順 27）。
// en: CredentialRecord is the "credential record" that the RP stores (§4 credential record, §7.1 step 27).
type CredentialRecord struct {
	Type           string   // "public-key"
	ID             []byte   // credential ID
	PublicKey      []byte   // COSE_Key のバイト列（認証時に ParseCOSEKey して使う） // en: the bytes of the COSE_Key (used after ParseCOSEKey at authentication)
	SignCount      uint32   // 署名カウンタ // en: signature counter
	UVInitialized  bool     // このクレデンシャルでユーザー検証が行われたことがあるか // en: whether user verification has ever been done with this credential
	Transports     []string // "internal", "hybrid", "usb" など。次回の allowCredentials のヒントになる // en: "internal", "hybrid", "usb", and so on. They become a hint for the next allowCredentials
	BackupEligible bool     // BE。作成時に決まり、以後変わらない // en: BE. Fixed at creation and does not change afterward
	BackupState    bool     // BS。現在の値。認証のたびに更新する // en: BS. The current value. Updated at every authentication

	// 以下は OPTIONAL（§7.1 手順 27）または実装独自の項目
	// en: The following are OPTIONAL (§7.1 step 27) or implementation-specific fields
	AttestationType AttestationType
	AAGUID          [16]byte
}

// #endregion credential-record

// #region verify-registration
// VerifyRegistration は §7.1 Registering a New Credential の手順 5〜28 を実行し、
// 保存すべきクレデンシャルレコードを返す（手順 29 の保存は呼び出し側が行う）。
// 手順 1〜4 はブラウザ側の JavaScript で行う部分。
// en: VerifyRegistration runs steps 5 to 28 of §7.1 Registering a New Credential, and
// en: returns the credential record that should be stored (storing it in step 29 is done by the caller).
// en: Steps 1 to 4 are the part done by JavaScript on the browser side.
func VerifyRegistration(resp RegistrationResponse, opts RegistrationOptions) (*CredentialRecord, error) {
	// 手順 5〜11: clientDataJSON の検証（type, challenge, origin, crossOrigin, topOrigin）
	// en: Steps 5 to 11: verify clientDataJSON (type, challenge, origin, crossOrigin, topOrigin)
	if _, err := verifyClientData(resp.ClientDataJSON, ClientDataExpectations{
		Type:             "webauthn.create",
		Challenge:        opts.Challenge,
		Origins:          opts.Origins,
		AllowCrossOrigin: opts.AllowCrossOrigin,
		TopOrigins:       opts.TopOrigins,
	}); err != nil {
		return nil, err
	}

	// 手順 12: clientDataJSON の SHA-256 ハッシュ。アテステーション署名の検証で使う
	// en: Step 12: the SHA-256 hash of clientDataJSON. Used to verify the attestation signature
	clientDataHash := sha256.Sum256(resp.ClientDataJSON)

	// 手順 13: attestationObject を CBOR デコードして fmt, authData, attStmt を取り出す
	// en: Step 13: CBOR-decode attestationObject and take out fmt, authData, and attStmt
	format, authData, attStmt, err := parseAttestationObject(resp.AttestationObject)
	if err != nil {
		return nil, err
	}
	if authData.AttestedCredential == nil {
		// 登録では AT フラグが立っていなければならない（§6.1: attestation では AT を立てる）
		// en: In registration the AT flag MUST be set (§6.1: AT is set in attestation)
		return nil, fmt.Errorf("%w: attested credential data missing", ErrMalformedAttestation)
	}
	acd := authData.AttestedCredential

	// 手順 14: rpIdHash が「RP ID の SHA-256」と一致するか。
	// 別の RP ID（例: フィッシングサイトのドメイン）用に作られたクレデンシャルをここで弾く
	// en: Step 14: check that rpIdHash matches "the SHA-256 of the RP ID".
	// en: A credential made for a different RP ID (for example, the domain of a phishing site) is rejected here
	rpIDHash := sha256.Sum256([]byte(opts.RPID))
	if authData.RPIDHash != rpIDHash {
		return nil, ErrRPIDHashMismatch
	}

	// 手順 15: mediation が conditional でなければ、UP が立っているか
	// en: Step 15: unless mediation is conditional, check that UP is set
	if !opts.ConditionalMediation && !authData.Flags.Has(FlagUP) {
		return nil, ErrUserNotPresent
	}

	// 手順 16: RP がユーザー検証を必須とするなら、UV が立っているか
	// en: Step 16: if the RP requires user verification, check that UV is set
	if opts.RequireUserVerification && !authData.Flags.Has(FlagUV) {
		return nil, ErrUserNotVerified
	}

	// 手順 17: BE が立っていないのに BS が立っていたら不正（§6.1.3 の表で「許されない組み合わせ」）
	// en: Step 17: BS set while BE is not set is invalid (a "not allowed combination" in the table of §6.1.3)
	if !authData.Flags.Has(FlagBE) && authData.Flags.Has(FlagBS) {
		return nil, ErrInvalidBackupFlags
	}

	// 手順 18〜19: BE・BS を UX やポリシーに使うなら評価する。
	// この実装ではレコードに保存するだけにして、判断は呼び出し側に任せる（手順 27 を参照）
	// en: Steps 18 to 19: if BE and BS are used for UX or policy, evaluate them.
	// en: This implementation only stores them in the record and leaves the decision to the caller (see step 27)

	// 手順 20: クレデンシャル公開鍵の alg が pubKeyCredParams のどれかと一致するか
	// en: Step 20: check that the alg of the credential public key matches one of pubKeyCredParams
	credKey, err := ParseCOSEKey(acd.PublicKey)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(opts.PubKeyCredParams, credKey.Alg) {
		return nil, fmt.Errorf("%w: %d", ErrAlgorithmNotAllowed, credKey.Alg)
	}

	// 手順 21〜22: fmt を決め、その形式の検証手順で attStmt を検証する
	// en: Steps 21 to 22: determine fmt, and verify attStmt with the verification procedure of that format
	att, err := verifyAttestationStatement(format, attStmt, authData, clientDataHash[:])
	if err != nil {
		return nil, err
	}

	// 手順 23〜24: 信頼できるアテステーションか、RP のポリシーで判断する
	// en: Steps 23 to 24: judge by the RP's policy whether the attestation is trustworthy
	if err := assessAttestationTrust(att, opts); err != nil {
		return nil, err
	}

	// 手順 25: credentialId は 1023 バイト以下か（超えていたら失敗させるべき: SHOULD）。
	// parseAttestedCredentialData でも確かめているが、手順として明示しておく
	// en: Step 25: check that credentialId is 1023 bytes or less (it SHOULD fail if it is longer).
	// en: parseAttestedCredentialData also checks this, but it is made explicit here as a step
	if len(acd.CredentialID) > maxCredentialIDLength {
		return nil, ErrCredentialIDTooLong
	}
	// （仕様の番号付き手順ではないが）credential.rawId と authData 中の credentialId は
	// クライアントが同じ値から作るので（§5.1.3）、食い違っていれば応答が壊れている
	// en: (Not a numbered step of the specification) credential.rawId and the credentialId in authData
	// en: are made by the client from the same value (§5.1.3), so if they differ, the response is broken
	if !bytes.Equal(resp.RawID, acd.CredentialID) {
		return nil, fmt.Errorf("%w: rawId does not match credential ID in authData", ErrMalformedAttestation)
	}

	// 手順 26: credentialId がどのユーザーにもまだ登録されていないか（登録済みなら失敗させるべき: SHOULD）。
	// 攻撃者が被害者のクレデンシャル ID と公開鍵を自分のアカウントに登録し、被害者を攻撃者の
	// アカウントにログインさせる攻撃を防ぐ（手順 26 の Note）
	// en: Step 26: check that credentialId is not yet registered to any user (it SHOULD fail if already registered).
	// en: This prevents an attack in which an attacker registers the victim's credential ID and public key to the attacker's own account,
	// en: making the victim log in to the attacker's account (the Note of step 26)
	if opts.IsCredentialIDRegistered == nil {
		return nil, errors.New("webauthn: IsCredentialIDRegistered must be set")
	}
	if opts.IsCredentialIDRegistered(acd.CredentialID) {
		return nil, ErrCredentialAlreadyExists
	}

	// 手順 27: クレデンシャルレコードを作る
	// en: Step 27: create the credential record
	rec := &CredentialRecord{
		Type:            "public-key",
		ID:              bytes.Clone(acd.CredentialID),
		PublicKey:       bytes.Clone(acd.PublicKey),
		SignCount:       authData.SignCount,
		UVInitialized:   authData.Flags.Has(FlagUV),
		Transports:      slices.Clone(resp.Transports),
		BackupEligible:  authData.Flags.Has(FlagBE),
		BackupState:     authData.Flags.Has(FlagBS),
		AttestationType: att.Type,
		AAGUID:          acd.AAGUID,
	}

	// 手順 28: 拡張の出力を処理する。この実装は拡張を要求しないので、
	// 頼んでいない拡張の出力が来ても無視する（RP は無視か拒否のどちらかで備えなければならない: MUST）
	// en: Step 28: process the extension outputs. This implementation does not request extensions, so
	// en: outputs of extensions that were not asked for are ignored (the RP MUST be prepared by either ignoring or rejecting them)

	// 手順 29: rec をユーザーアカウントに保存するのは呼び出し側
	// en: Step 29: storing rec in the user account is done by the caller
	return rec, nil
}

// #endregion verify-registration

// #region assess-trust
// assessAttestationTrust は §7.1 手順 23〜24。
// en: assessAttestationTrust is §7.1 steps 23 to 24.
func assessAttestationTrust(att *attestationResult, opts RegistrationOptions) error {
	switch att.Type {
	case AttestationNone:
		// アテステーションがないことを RP のポリシーが許すか
		// en: Whether the RP's policy allows having no attestation
		if !opts.AllowNoneAttestation {
			return fmt.Errorf("%w: none attestation", ErrAttestationNotTrusted)
		}
		return nil
	case AttestationSelf:
		// self attestation を RP のポリシーが許すか
		// en: Whether the RP's policy allows self attestation
		if !opts.AllowSelfAttestation {
			return fmt.Errorf("%w: self attestation", ErrAttestationNotTrusted)
		}
		return nil
	default:
		// x5c が信頼できるルート証明書（手順 23 で得たトラストアンカー）までつながるか。
		// 本番では FIDO Metadata Service などから aaguid ごとのルート証明書を得る
		// en: Check that x5c chains up to a trusted root certificate (the trust anchor obtained in step 23).
		// en: In production, obtain the root certificates for each aaguid from the FIDO Metadata Service or similar
		if opts.TrustAnchors == nil {
			return fmt.Errorf("%w: no trust anchors configured", ErrAttestationNotTrusted)
		}
		intermediates := x509.NewCertPool()
		for _, c := range att.TrustPath[1:] {
			intermediates.AddCert(c)
		}
		now := opts.Now
		if now.IsZero() {
			now = time.Now()
		}
		if _, err := att.TrustPath[0].Verify(x509.VerifyOptions{
			Roots:         opts.TrustAnchors,
			Intermediates: intermediates,
			CurrentTime:   now,
			// アテステーション証明書に特定の EKU は要求されていない
			// en: No specific EKU is required of the attestation certificate
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err != nil {
			// 信頼できないなら失敗させるべき（SHOULD）
			// en: If it is not trusted, it SHOULD fail
			return fmt.Errorf("%w: %w", ErrAttestationNotTrusted, err)
		}
		return nil
	}
}

// #endregion assess-trust

// #region parse-attestation-object
// parseAttestationObject は attestationObject（§6.5.4）を CBOR デコードする。
//
//	{ "fmt": text, "attStmt": map, "authData": bytes }
//
// en: parseAttestationObject CBOR-decodes the attestationObject (§6.5.4).
// en:
// en:  { "fmt": text, "attStmt": map, "authData": bytes }
func parseAttestationObject(raw []byte) (string, *AuthenticatorData, cborMap, error) {
	v, err := decodeCBOR(raw)
	if err != nil {
		return "", nil, cborMap{}, fmt.Errorf("%w: %w", ErrMalformedAttestation, err)
	}
	m, ok := v.(cborMap)
	if !ok || len(m.keys) != 3 {
		return "", nil, cborMap{}, fmt.Errorf("%w: must be a map with fmt, attStmt, authData", ErrMalformedAttestation)
	}
	fmtV, _ := m.get("fmt")
	format, ok1 := fmtV.(string)
	stmtV, _ := m.get("attStmt")
	attStmt, ok2 := stmtV.(cborMap)
	adV, _ := m.get("authData")
	adRaw, ok3 := adV.([]byte)
	if !ok1 || !ok2 || !ok3 {
		return "", nil, cborMap{}, fmt.Errorf("%w: missing or mistyped fmt/attStmt/authData", ErrMalformedAttestation)
	}
	authData, err := ParseAuthenticatorData(adRaw)
	if err != nil {
		return "", nil, cborMap{}, err
	}
	return format, authData, attStmt, nil
}

// #endregion parse-attestation-object
