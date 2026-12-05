package webauthn

import (
	"bytes"
	"testing"

	"github.com/kyosu-1/authx/learn/webauthn/webauthntest"
)

const (
	testRPID   = "example.org"
	testOrigin = "https://example.org"
)

var testUser = []byte{0x8f, 0x3a, 0x11, 0x42, 0x9c, 0x00, 0x7e, 0x55} // ランダムなユーザーハンドルの代わり // en: in place of a random user handle

func goodCeremony(challenge []byte) webauthntest.Ceremony {
	return webauthntest.Ceremony{
		RPID:         testRPID,
		Origin:       testOrigin,
		Challenge:    challenge,
		UserPresent:  true,
		UserVerified: true,
	}
}

func regOptions(challenge []byte) RegistrationOptions {
	return RegistrationOptions{
		RPID:                     testRPID,
		Origins:                  []string{testOrigin},
		Challenge:                challenge,
		PubKeyCredParams:         []COSEAlgorithm{AlgEdDSA, AlgES256, AlgRS256},
		AllowNoneAttestation:     true,
		IsCredentialIDRegistered: func([]byte) bool { return false },
	}
}

func regResponse(r *webauthntest.Registration) RegistrationResponse {
	return RegistrationResponse{
		RawID:             r.CredentialID,
		ClientDataJSON:    r.ClientDataJSON,
		AttestationObject: r.AttestationObject,
		Transports:        r.Transports,
	}
}

func asResponse(a *webauthntest.Assertion) AssertionResponse {
	return AssertionResponse{
		RawID:             a.CredentialID,
		ClientDataJSON:    a.ClientDataJSON,
		AuthenticatorData: a.AuthenticatorData,
		Signature:         a.Signature,
		UserHandle:        a.UserHandle,
	}
}

func asOptions(challenge []byte, rec *CredentialRecord) AssertionOptions {
	return AssertionOptions{
		RPID:      testRPID,
		Origins:   []string{testOrigin},
		Challenge: challenge,
		LookupCredential: func(id []byte) (*CredentialRecord, []byte, error) {
			if bytes.Equal(id, rec.ID) {
				return rec, testUser, nil
			}
			return nil, nil, nil
		},
	}
}

// register は正しい登録を 1 回行ってレコードを返す。
// en: register performs one correct registration and returns the record.
func register(t *testing.T, a *webauthntest.Authenticator) *CredentialRecord {
	t.Helper()
	ch := []byte("registration-challenge-32-bytes!")
	r, err := a.Create(goodCeremony(ch), testUser)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := VerifyRegistration(regResponse(r), regOptions(ch))
	if err != nil {
		t.Fatalf("VerifyRegistration: %v", err)
	}
	return rec
}

// #region negative-registration
func TestRegistrationRejects(t *testing.T) {
	ch := []byte("registration-challenge-32-bytes!")
	tests := []struct {
		name   string
		modify func(*webauthntest.Ceremony, *RegistrationOptions)
		want   error
	}{
		{"wrong origin (executed on a phishing site)", func(c *webauthntest.Ceremony, _ *RegistrationOptions) {
			c.Origin = "https://example.org.evil.test"
		}, ErrOriginMismatch},
		{"wrong challenge (reused a response from another ceremony)", func(c *webauthntest.Ceremony, _ *RegistrationOptions) {
			c.Challenge = []byte("another-challenge-another-challe")
		}, ErrChallengeMismatch},
		{"wrong type (reused an authentication response for registration)", func(c *webauthntest.Ceremony, _ *RegistrationOptions) {
			c.Type = "webauthn.get"
		}, ErrClientDataType},
		{"wrong rpIdHash (credential for a different RP ID)", func(c *webauthntest.Ceremony, _ *RegistrationOptions) {
			c.RPID = "evil.test"
		}, ErrRPIDHashMismatch},
		{"UP missing", func(c *webauthntest.Ceremony, _ *RegistrationOptions) {
			c.UserPresent = false
		}, ErrUserNotPresent},
		{"UV required but missing", func(c *webauthntest.Ceremony, o *RegistrationOptions) {
			c.UserVerified = false
			o.RequireUserVerification = true
		}, ErrUserNotVerified},
		{"cross-origin iframe not expected", func(c *webauthntest.Ceremony, _ *RegistrationOptions) {
			c.CrossOrigin = true
		}, ErrCrossOrigin},
		{"topOrigin not expected", func(c *webauthntest.Ceremony, o *RegistrationOptions) {
			c.CrossOrigin = true
			c.TopOrigin = "https://evil.test"
			o.AllowCrossOrigin = true
			o.TopOrigins = []string{"https://partner.example"}
		}, ErrTopOriginMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := goodCeremony(ch)
			opts := regOptions(ch)
			tt.modify(&c, &opts)
			r, err := (&webauthntest.Authenticator{}).Create(c, testUser)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyRegistration(regResponse(r), opts); !isErr(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
		})
	}
}

// #endregion negative-registration

func TestRegistrationConditionalSkipsUP(t *testing.T) {
	// §7.1 手順 15: conditional mediation（自動でのパスキー作成）では UP の確認を省く
	// en: §7.1 step 15: with conditional mediation (automatic passkey creation), the UP check is skipped
	ch := []byte("registration-challenge-32-bytes!")
	c := goodCeremony(ch)
	c.UserPresent = false
	r, err := (&webauthntest.Authenticator{}).Create(c, testUser)
	if err != nil {
		t.Fatal(err)
	}
	opts := regOptions(ch)
	opts.ConditionalMediation = true
	if _, err := VerifyRegistration(regResponse(r), opts); err != nil {
		t.Errorf("conditional create: %v", err)
	}
}

func TestRegistrationInvalidBackupFlags(t *testing.T) {
	// §7.1 手順 17: BE=0, BS=1 は許されない組み合わせ
	// en: §7.1 step 17: BE=0 with BS=1 is a combination that is not allowed
	ch := []byte("registration-challenge-32-bytes!")
	a := &webauthntest.Authenticator{BackupState: true}
	r, err := a.Create(goodCeremony(ch), testUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRegistration(regResponse(r), regOptions(ch)); err != ErrInvalidBackupFlags {
		t.Errorf("got %v", err)
	}
}

func TestRegistrationRecord(t *testing.T) {
	a := &webauthntest.Authenticator{BackupEligible: true, BackupState: true}
	rec := register(t, a)
	if !rec.BackupEligible || !rec.BackupState || !rec.UVInitialized || rec.SignCount != 0 {
		t.Errorf("unexpected record: %+v", rec)
	}
	if rec.AttestationType != AttestationNone {
		t.Errorf("attestation type = %q", rec.AttestationType)
	}
}

// #region negative-assertion
func TestAssertionRejects(t *testing.T) {
	ch := []byte("authentication-challenge-32bytes")
	tests := []struct {
		name   string
		before func(*webauthntest.Ceremony, *AssertionOptions) // 応答を作る前に変える // en: change before creating the response
		after  func(*AssertionResponse)                        // 応答を作った後に改ざんする // en: tamper with the response after creating it
		want   error
	}{
		{"wrong origin", func(c *webauthntest.Ceremony, _ *AssertionOptions) {
			c.Origin = "https://login.example.org"
		}, nil, ErrOriginMismatch},
		{"wrong challenge (replay)", func(c *webauthntest.Ceremony, _ *AssertionOptions) {
			c.Challenge = []byte("old-challenge-from-last-week-!!!")
		}, nil, ErrChallengeMismatch},
		{"wrong type (reused a registration response for authentication)", func(c *webauthntest.Ceremony, _ *AssertionOptions) {
			c.Type = "webauthn.create"
		}, nil, ErrClientDataType},
		{"wrong rpIdHash", func(c *webauthntest.Ceremony, _ *AssertionOptions) {
			c.RPID = "example.com"
		}, nil, ErrRPIDHashMismatch},
		{"UP missing", func(c *webauthntest.Ceremony, _ *AssertionOptions) {
			c.UserPresent = false
		}, nil, ErrUserNotPresent},
		{"UV required but missing", func(c *webauthntest.Ceremony, o *AssertionOptions) {
			c.UserVerified = false
			o.UserVerificationRequired = true
		}, nil, ErrUserNotVerified},
		{"tampered signature", nil, func(r *AssertionResponse) {
			r.Signature[len(r.Signature)-1] ^= 0x01
		}, ErrSignature},
		{"tampered authenticator data (UV set afterward)", func(c *webauthntest.Ceremony, _ *AssertionOptions) {
			c.UserVerified = false
		}, func(r *AssertionResponse) {
			r.AuthenticatorData[32] |= byte(FlagUV)
		}, ErrSignature},
		{"tampered clientDataJSON", nil, func(r *AssertionResponse) {
			r.ClientDataJSON = bytes.Replace(r.ClientDataJSON, []byte(`"crossOrigin":false`), []byte(`"crossOrigin":false `), 1)
		}, ErrSignature},
		{"credential not in allowCredentials", func(_ *webauthntest.Ceremony, o *AssertionOptions) {
			o.AllowCredentials = [][]byte{[]byte("some-other-credential")}
		}, nil, ErrCredentialNotAllowed},
		{"userHandle of another user", nil, func(r *AssertionResponse) {
			r.UserHandle = []byte("someone-else")
		}, ErrUserHandleMismatch},
		{"discoverable login without userHandle", nil, func(r *AssertionResponse) {
			r.UserHandle = nil
		}, ErrUserHandleMissing},
		{"identified user does not own the credential", func(_ *webauthntest.Ceremony, o *AssertionOptions) {
			o.IdentifiedUser = []byte("someone-else")
		}, nil, ErrUserHandleMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &webauthntest.Authenticator{}
			rec := register(t, a)
			c := goodCeremony(ch)
			opts := asOptions(ch, rec)
			if tt.before != nil {
				tt.before(&c, &opts)
			}
			as, err := a.Get(c, rec.ID)
			if err != nil {
				t.Fatal(err)
			}
			resp := asResponse(as)
			if tt.after != nil {
				tt.after(&resp)
			}
			if _, err := VerifyAssertion(resp, opts); !isErr(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
		})
	}
}

// #endregion negative-assertion

// #region counter-test
func TestAssertionCounter(t *testing.T) {
	ch := []byte("authentication-challenge-32bytes")
	a := &webauthntest.Authenticator{UseCounter: true}
	rec := register(t, a)

	// 1 回目: カウンタ 0 → 1。正常
	// en: First time: counter 0 -> 1. Normal
	as, err := a.Get(goodCeremony(ch), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyAssertion(asResponse(as), asOptions(ch, rec))
	if err != nil || res.CounterRegressed || res.Record.SignCount != 1 {
		t.Fatalf("first login: res=%+v err=%v", res, err)
	}
	rec = res.Record

	// クローンされた認証器を模倣: カウンタを巻き戻す
	// en: Imitate a cloned authenticator: roll the counter back
	a.SetSignCount(rec.ID, 0) // 次の Get で 1 になる = 記録済みの 1 以下 // en: the next Get gives 1 = not more than the recorded 1
	as, err = a.Get(goodCeremony(ch), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err = VerifyAssertion(asResponse(as), asOptions(ch, rec))
	if err != nil || !res.CounterRegressed {
		t.Fatalf("regression should be reported: res=%+v err=%v", res, err)
	}
	opts := asOptions(ch, rec)
	opts.RejectCounterRegression = true
	if _, err := VerifyAssertion(asResponse(as), opts); err != ErrCounterRegression {
		t.Errorf("with RejectCounterRegression: got %v", err)
	}
}

func TestAssertionZeroCounter(t *testing.T) {
	// カウンタ非対応（常に 0）の認証器では、比較自体をしない（§7.2 手順 22）
	// en: An authenticator without counter support (always 0) is not compared at all (§7.2 step 22)
	ch := []byte("authentication-challenge-32bytes")
	a := &webauthntest.Authenticator{BackupEligible: true, BackupState: true}
	rec := register(t, a)
	for range 2 {
		as, err := a.Get(goodCeremony(ch), rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := VerifyAssertion(asResponse(as), asOptions(ch, rec))
		if err != nil || res.CounterRegressed {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	}
}

// #endregion counter-test

func TestAssertionBackupState(t *testing.T) {
	ch := []byte("authentication-challenge-32bytes")
	a := &webauthntest.Authenticator{BackupEligible: true}
	rec := register(t, a)
	if rec.BackupState {
		t.Fatal("BS should be 0 at registration")
	}
	// その後バックアップされた（BS 0 → 1）。§7.2 手順 24.2 でレコードを更新する
	// en: Then it was backed up (BS 0 -> 1). The record is updated in §7.2 step 24.2
	a.BackupState = true
	as, err := a.Get(goodCeremony(ch), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyAssertion(asResponse(as), asOptions(ch, rec))
	if err != nil || !res.Record.BackupState {
		t.Fatalf("res=%+v err=%v", res, err)
	}

	// BE は変わらないはず。変わっていたら拒否（§7.2 手順 19）
	// en: BE should not change. If it changed, reject (§7.2 step 19)
	a.BackupEligible = false
	a.BackupState = false
	as, err = a.Get(goodCeremony(ch), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAssertion(asResponse(as), asOptions(ch, res.Record)); err != ErrBackupEligibility {
		t.Errorf("got %v, want ErrBackupEligibility", err)
	}
}

func TestAssertionUVInitialization(t *testing.T) {
	ch := []byte("registration-challenge-32-bytes!")
	a := &webauthntest.Authenticator{}
	c := goodCeremony(ch)
	c.UserVerified = false
	r, err := a.Create(c, testUser)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := VerifyRegistration(regResponse(r), regOptions(ch))
	if err != nil || rec.UVInitialized {
		t.Fatalf("rec=%+v err=%v", rec, err)
	}
	as, err := a.Get(goodCeremony(ch), rec.ID) // 今回は UV あり // en: this time with UV
	if err != nil {
		t.Fatal(err)
	}
	// 追加の認可なしでは uvInitialized を true にしない（§7.2 手順 24.3）
	// en: Without additional authorization, uvInitialized is not set to true (§7.2 step 24.3)
	res, err := VerifyAssertion(asResponse(as), asOptions(ch, rec))
	if err != nil || res.Record.UVInitialized {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	opts := asOptions(ch, rec)
	opts.AuthorizeUVInitialization = true
	res, err = VerifyAssertion(asResponse(as), opts)
	if err != nil || !res.Record.UVInitialized {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}
