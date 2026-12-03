package webauthn

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

// 認証の検証で使うエラー。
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
type AssertionOptions struct {
	RPID             string
	Origins          []string
	AllowCrossOrigin bool
	TopOrigins       []string
	Challenge        []byte

	// UserVerificationRequired は pkOptions.userVerification が "required" だったか（§7.2 手順 17）。
	UserVerificationRequired bool
	// AllowCredentials は pkOptions.allowCredentials に並べた credential ID（§7.2 手順 5）。
	// 空なら discoverable credential（パスキー）での認証。
	AllowCredentials [][]byte
	// IdentifiedUser はセレモニー開始前にユーザーを特定していた場合のユーザーハンドル（§7.2 手順 6）。
	// ユーザー名入力やクッキーで特定済みなら設定し、パスキーでいきなりログインする場合は nil。
	IdentifiedUser []byte

	// LookupCredential は credential ID からクレデンシャルレコードと、その持ち主のユーザーハンドルを返す。
	LookupCredential func(credentialID []byte) (rec *CredentialRecord, ownerUserHandle []byte, err error)

	// RejectCounterRegression が true なら、署名カウンタが増えていないときに認証を失敗させる（§7.2 手順 22）。
	// false なら AssertionResult.CounterRegressed で知らせるだけにする。
	RejectCounterRegression bool
	// AuthorizeUVInitialization は、uvInitialized を false → true にしてよいか（§7.2 手順 24.3）。
	// 仕様は「UV と同等の追加の認証要素で認可されるべき（SHOULD）」としている。
	AuthorizeUVInitialization bool
}

// AssertionResponse は navigator.credentials.get() の結果のうち、検証に使う部分。
type AssertionResponse struct {
	RawID             []byte // credential.rawId
	ClientDataJSON    []byte // response.clientDataJSON
	AuthenticatorData []byte // response.authenticatorData
	Signature         []byte // response.signature
	UserHandle        []byte // response.userHandle（なければ nil）
}

// AssertionResult は認証の検証結果。
type AssertionResult struct {
	UserHandle []byte            // 認証されたユーザー
	Record     *CredentialRecord // 手順 24 の更新を反映したレコード。呼び出し側が保存し直す
	Flags      AuthenticatorFlags
	// CounterRegressed は署名カウンタが増えていなかったこと（クローンの「兆候」であって証明ではない）。
	CounterRegressed bool
}

// #endregion assertion-options

// #region verify-assertion
// VerifyAssertion は §7.2 Verifying an Authentication Assertion の手順 5〜24 を実行する。
func VerifyAssertion(resp AssertionResponse, opts AssertionOptions) (*AssertionResult, error) {
	// 手順 5: allowCredentials を指定したなら、その中のクレデンシャルが使われたか
	if len(opts.AllowCredentials) > 0 &&
		!slices.ContainsFunc(opts.AllowCredentials, func(id []byte) bool { return bytes.Equal(id, resp.RawID) }) {
		return nil, ErrCredentialNotAllowed
	}

	// 手順 6: 認証しようとしているユーザーを特定し、クレデンシャルレコードを得る
	rec, owner, err := opts.LookupCredential(resp.RawID)
	if err != nil || rec == nil {
		return nil, ErrUnknownCredential
	}
	var user []byte
	if opts.IdentifiedUser != nil {
		// 事前に特定したユーザーのアカウントに、このクレデンシャルが含まれているか
		if !bytes.Equal(owner, opts.IdentifiedUser) {
			return nil, ErrUserHandleMismatch
		}
		// userHandle があるなら、それもアカウントのユーザーハンドルと一致するか
		if resp.UserHandle != nil && !bytes.Equal(resp.UserHandle, opts.IdentifiedUser) {
			return nil, ErrUserHandleMismatch
		}
		user = opts.IdentifiedUser
	} else {
		// 事前に特定していないなら userHandle が必須。それが指すアカウントにこのクレデンシャルが含まれているか
		if len(resp.UserHandle) == 0 {
			return nil, ErrUserHandleMissing
		}
		if !bytes.Equal(owner, resp.UserHandle) {
			return nil, ErrUserHandleMismatch
		}
		user = resp.UserHandle
	}

	// 手順 7〜14: clientDataJSON の検証（type は "webauthn.get"）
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
		return nil, fmt.Errorf("%w: AT flag set in assertion", ErrAuthenticatorData)
	}

	// 手順 15: rpIdHash の確認
	rpIDHash := sha256.Sum256([]byte(opts.RPID))
	if authData.RPIDHash != rpIDHash {
		return nil, ErrRPIDHashMismatch
	}

	// 手順 16: UP の確認。登録と違い、認証には conditional mediation の例外がない
	if !authData.Flags.Has(FlagUP) {
		return nil, ErrUserNotPresent
	}

	// 手順 17: UV を必須にしたなら UV の確認。必須でなければ UV の値は無視する
	if opts.UserVerificationRequired && !authData.Flags.Has(FlagUV) {
		return nil, ErrUserNotVerified
	}

	// 手順 18: BE=0 なのに BS=1 は不正
	currentBE, currentBS := authData.Flags.Has(FlagBE), authData.Flags.Has(FlagBS)
	if !currentBE && currentBS {
		return nil, ErrInvalidBackupFlags
	}

	// 手順 19: BE は作成時に決まり変わらないので、記録した値と一致するか（19.1, 19.2）。
	// 仕様では「バックアップ状態をポリシーに使う場合」の手順だが、この実装は常に確かめる
	if currentBE != rec.BackupEligible {
		return nil, ErrBackupEligibility
	}

	// 手順 20〜21: authData || SHA-256(clientDataJSON) に対する署名を、登録時の公開鍵で検証する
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
	regressed := false
	if authData.SignCount != 0 || rec.SignCount != 0 {
		if authData.SignCount <= rec.SignCount {
			// クローンの兆候だが証明ではない。失敗させるかどうかは RP が決める
			regressed = true
			if opts.RejectCounterRegression {
				return nil, ErrCounterRegression
			}
		}
	}

	// 手順 23: 拡張の出力の処理。この実装は拡張を要求しないので無視する

	// 手順 24: レコードを更新する（呼び出し側で保存し直す）
	updated := *rec
	if !regressed {
		// 24.1。カウンタが増えていなかったときに更新するかどうかは RP 次第（手順 22）。
		// この実装は、記録済みの大きい方の値を残して次回も比較できるようにする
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
