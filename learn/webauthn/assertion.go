package webauthn

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

// 認証の検証で使うエラー。
// en: Errors used in verifying an authentication.
var (
	ErrCredentialNotAllowed = errors.New("webauthn: credential not in allowCredentials")
	ErrUnknownCredential    = errors.New("webauthn: credential not registered")
	ErrUserHandleMismatch   = errors.New("webauthn: user handle does not match the credential owner")
	ErrUserHandleMissing    = errors.New("webauthn: user handle required for discoverable login")
	ErrBackupEligibility    = errors.New("webauthn: BE flag differs from the credential record")
	ErrCounterRegression    = errors.New("webauthn: signature counter did not increase")
)

// #region assertion-options
// AssertionOptions は認証セレモニーで RP が期待する値と、RP のポリシー。
// en: AssertionOptions holds the values the RP expects in the authentication ceremony, and the RP's policy.
type AssertionOptions struct {
	RPID             string
	Origins          []string
	AllowCrossOrigin bool
	TopOrigins       []string
	Challenge        []byte

	// UserVerificationRequired は pkOptions.userVerification が "required" だったか（§7.2 手順 17）。
	// en: UserVerificationRequired is whether pkOptions.userVerification was "required" (§7.2 step 17).
	UserVerificationRequired bool
	// AllowCredentials は pkOptions.allowCredentials に並べた credential ID（§7.2 手順 5）。
	// 空なら discoverable credential（パスキー）での認証。
	// en: AllowCredentials is the list of credential IDs placed in pkOptions.allowCredentials (§7.2 step 5).
	// en: If empty, authentication is with a discoverable credential (passkey).
	AllowCredentials [][]byte
	// IdentifiedUser はセレモニー開始前にユーザーを特定していた場合のユーザーハンドル（§7.2 手順 6）。
	// ユーザー名入力やクッキーで特定済みなら設定し、パスキーでいきなりログインする場合は nil。
	// en: IdentifiedUser is the user handle if the user was identified before the ceremony started (§7.2 step 6).
	// en: Set it if the user was already identified by a username entry or a cookie; it is nil when logging in directly with a passkey.
	IdentifiedUser []byte

	// LookupCredential は credential ID からクレデンシャルレコードと、その持ち主のユーザーハンドルを返す。
	// en: LookupCredential returns the credential record for a credential ID, and the user handle of its owner.
	LookupCredential func(credentialID []byte) (rec *CredentialRecord, ownerUserHandle []byte, err error)

	// RejectCounterRegression が true なら、署名カウンタが増えていないときに認証を失敗させる（§7.2 手順 22）。
	// false なら AssertionResult.CounterRegressed で知らせるだけにする。
	// en: If RejectCounterRegression is true, authentication fails when the signature counter has not increased (§7.2 step 22).
	// en: If false, it is only reported through AssertionResult.CounterRegressed.
	RejectCounterRegression bool
	// AuthorizeUVInitialization は、uvInitialized を false → true にしてよいか（§7.2 手順 24.3）。
	// 仕様は「UV と同等の追加の認証要素で認可されるべき（SHOULD）」としている。
	// en: AuthorizeUVInitialization is whether uvInitialized may change from false to true (§7.2 step 24.3).
	// en: The specification says it SHOULD be authorized by an additional authentication factor equivalent to UV.
	AuthorizeUVInitialization bool
}

// AssertionResponse は navigator.credentials.get() の結果のうち、検証に使う部分。
// en: AssertionResponse is the part of the result of navigator.credentials.get() that is used for verification.
type AssertionResponse struct {
	RawID             []byte // credential.rawId
	ClientDataJSON    []byte // response.clientDataJSON
	AuthenticatorData []byte // response.authenticatorData
	Signature         []byte // response.signature
	UserHandle        []byte // response.userHandle（なければ nil） // en: response.userHandle (nil if absent)
}

// AssertionResult は認証の検証結果。
// en: AssertionResult is the result of verifying an authentication.
type AssertionResult struct {
	UserHandle []byte            // 認証されたユーザー // en: the authenticated user
	Record     *CredentialRecord // 手順 24 の更新を反映したレコード。呼び出し側が保存し直す // en: the record with the step 24 updates applied. The caller saves it again
	Flags      AuthenticatorFlags
	// CounterRegressed は署名カウンタが増えていなかったこと（クローンの「兆候」であって証明ではない）。
	// en: CounterRegressed means the signature counter had not increased (an indication of a clone, not proof).
	CounterRegressed bool
}

// #endregion assertion-options

// #region verify-assertion
// VerifyAssertion は §7.2 Verifying an Authentication Assertion の手順 5〜24 を実行する。
// en: VerifyAssertion runs steps 5 to 24 of §7.2 Verifying an Authentication Assertion.
func VerifyAssertion(resp AssertionResponse, opts AssertionOptions) (*AssertionResult, error) {
	// 手順 5: allowCredentials を指定したなら、その中のクレデンシャルが使われたか
	// en: Step 5: if allowCredentials was specified, check that one of those credentials was used
	if len(opts.AllowCredentials) > 0 &&
		!slices.ContainsFunc(opts.AllowCredentials, func(id []byte) bool { return bytes.Equal(id, resp.RawID) }) {
		return nil, ErrCredentialNotAllowed
	}

	// 手順 6: 認証しようとしているユーザーを特定し、クレデンシャルレコードを得る
	// en: Step 6: identify the user who is trying to authenticate, and obtain the credential record
	rec, owner, err := opts.LookupCredential(resp.RawID)
	if err != nil || rec == nil {
		return nil, ErrUnknownCredential
	}
	var user []byte
	if opts.IdentifiedUser != nil {
		// 事前に特定したユーザーのアカウントに、このクレデンシャルが含まれているか
		// en: Check that the account of the user identified beforehand contains this credential
		if !bytes.Equal(owner, opts.IdentifiedUser) {
			return nil, ErrUserHandleMismatch
		}
		// userHandle があるなら、それもアカウントのユーザーハンドルと一致するか
		// en: If there is a userHandle, check that it also matches the account's user handle
		if resp.UserHandle != nil && !bytes.Equal(resp.UserHandle, opts.IdentifiedUser) {
			return nil, ErrUserHandleMismatch
		}
		user = opts.IdentifiedUser
	} else {
		// 事前に特定していないなら userHandle が必須。それが指すアカウントにこのクレデンシャルが含まれているか
		// en: If the user was not identified beforehand, userHandle is required. Check that the account it points to contains this credential
		if len(resp.UserHandle) == 0 {
			return nil, ErrUserHandleMissing
		}
		if !bytes.Equal(owner, resp.UserHandle) {
			return nil, ErrUserHandleMismatch
		}
		user = resp.UserHandle
	}

	// 手順 7〜14: clientDataJSON の検証（type は "webauthn.get"）
	// en: Steps 7 to 14: verify clientDataJSON (type is "webauthn.get")
	if _, err := verifyClientData(resp.ClientDataJSON, ClientDataExpectations{
		Type:             "webauthn.get",
		Challenge:        opts.Challenge,
		Origins:          opts.Origins,
		AllowCrossOrigin: opts.AllowCrossOrigin,
		TopOrigins:       opts.TopOrigins,
	}); err != nil {
		return nil, err
	}

	authData, err := ParseAuthenticatorData(resp.AuthenticatorData)
	if err != nil {
		return nil, err
	}
	if authData.Flags.Has(FlagAT) {
		// §6.1: assertion では AT を立ててはならない（MUST NOT）
		// en: §6.1: the AT flag MUST NOT be set in an assertion
		return nil, fmt.Errorf("%w: AT flag set in assertion", ErrAuthenticatorData)
	}

	// 手順 15: rpIdHash の確認
	// en: Step 15: check rpIdHash
	rpIDHash := sha256.Sum256([]byte(opts.RPID))
	if authData.RPIDHash != rpIDHash {
		return nil, ErrRPIDHashMismatch
	}

	// 手順 16: UP の確認。登録と違い、認証には conditional mediation の例外がない
	// en: Step 16: check UP. Unlike registration, authentication has no conditional mediation exception
	if !authData.Flags.Has(FlagUP) {
		return nil, ErrUserNotPresent
	}

	// 手順 17: UV を必須にしたなら UV の確認。必須でなければ UV の値は無視する
	// en: Step 17: if UV was required, check UV. If not required, the UV value is ignored
	if opts.UserVerificationRequired && !authData.Flags.Has(FlagUV) {
		return nil, ErrUserNotVerified
	}

	// 手順 18: BE=0 なのに BS=1 は不正
	// en: Step 18: BE=0 with BS=1 is invalid
	currentBE, currentBS := authData.Flags.Has(FlagBE), authData.Flags.Has(FlagBS)
	if !currentBE && currentBS {
		return nil, ErrInvalidBackupFlags
	}

	// 手順 19: BE は作成時に決まり変わらないので、記録した値と一致するか（19.1, 19.2）。
	// 仕様では「バックアップ状態をポリシーに使う場合」の手順だが、この実装は常に確かめる
	// en: Step 19: BE is fixed at creation and does not change, so check that it matches the recorded value (19.1, 19.2).
	// en: In the specification this step applies "when backup state is used in policy", but this implementation always checks it
	if currentBE != rec.BackupEligible {
		return nil, ErrBackupEligibility
	}

	// 手順 20〜21: authData || SHA-256(clientDataJSON) に対する署名を、登録時の公開鍵で検証する
	// en: Steps 20 to 21: verify the signature over authData || SHA-256(clientDataJSON) with the public key from registration
	pub, err := ParseCOSEKey(rec.PublicKey)
	if err != nil {
		return nil, err
	}
	clientDataHash := sha256.Sum256(resp.ClientDataJSON)
	if err := pub.Verify(slices.Concat(resp.AuthenticatorData, clientDataHash[:]), resp.Signature); err != nil {
		return nil, err
	}

	// 手順 22: 署名カウンタ。どちらかが 0 以外のときだけ比較する。
	// 両方 0 は「カウンタを実装していない認証器」（同期されるパスキーに多い）なので比較しない（§6.1.1）
	// en: Step 22: signature counter. Compare only when either of them is non-zero.
	// en: If both are 0, the authenticator does not implement a counter (common with synced passkeys), so no comparison is made (§6.1.1)
	regressed := false
	if authData.SignCount != 0 || rec.SignCount != 0 {
		if authData.SignCount <= rec.SignCount {
			// クローンの兆候だが証明ではない。失敗させるかどうかは RP が決める
			// en: An indication of a clone, but not proof. The RP decides whether to fail
			regressed = true
			if opts.RejectCounterRegression {
				return nil, ErrCounterRegression
			}
		}
	}

	// 手順 23: 拡張の出力の処理。この実装は拡張を要求しないので無視する
	// en: Step 23: processing of extension outputs. This implementation does not request extensions, so they are ignored

	// 手順 24: レコードを更新する（呼び出し側で保存し直す）
	// en: Step 24: update the record (the caller saves it again)
	updated := *rec
	if !regressed {
		// 24.1。カウンタが増えていなかったときに更新するかどうかは RP 次第（手順 22）。
		// この実装は、記録済みの大きい方の値を残して次回も比較できるようにする
		// en: 24.1. Whether to update when the counter has not increased is up to the RP (step 22).
		// en: This implementation keeps the larger recorded value so that it can still be compared next time
		updated.SignCount = authData.SignCount
	}
	updated.BackupState = currentBS // 24.2
	if !updated.UVInitialized && authData.Flags.Has(FlagUV) && opts.AuthorizeUVInitialization {
		updated.UVInitialized = true // 24.3
	}

	return &AssertionResult{
		UserHandle:       bytes.Clone(user),
		Record:           &updated,
		Flags:            authData.Flags,
		CounterRegressed: regressed,
	}, nil
}

// #endregion verify-assertion
