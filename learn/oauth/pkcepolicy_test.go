package oauth

import (
	"errors"
	"testing"
)

func TestCheckPKCEAtAuthorization(t *testing.T) {
	verifier, err := NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	challenge := S256Challenge(verifier)

	tests := []struct {
		name      string
		challenge string
		method    string
		require   bool
		want      error
	}{
		{"S256", challenge, "S256", true, nil},
		{"plain is rejected", verifier, "plain", false, ErrPKCEMethodNotSupported},
		{"omitted method means plain", challenge, "", false, ErrPKCEMethodNotSupported},
		{"missing challenge when required", "", "", true, ErrPKCERequired},
		{"missing challenge when optional", "", "", false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CheckPKCEAtAuthorization(tt.challenge, tt.method, tt.require)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// #region downgrade-test
// PKCE ダウングレード攻撃（RFC 9700 §4.8.1）: 攻撃者は自分の端末で始めたフローの認可リクエストから
// code_challenge を取り除き、PKCE に結び付いていない認可コードを得て、被害者のブラウザ経由で
// クライアントに送り込む。クライアントは被害者のセッションの code_verifier を付けて
// トークンリクエストを送るので、認可サーバーは「challenge がないのに verifier が届いた」ことで
// 攻撃に気付ける（RFC 9700 §4.8.2）。
// en: PKCE downgrade attack (RFC 9700 §4.8.1): the attacker removes the code_challenge from the authorization request
// en: of a flow started on their own device, obtains an authorization code not bound to PKCE, and injects it into
// en: the client via the victim's browser. The client sends a token request with the code_verifier of the victim's session,
// en: so the authorization server can notice the attack from "a verifier arrived without a challenge" (RFC 9700 §4.8.2).
func TestCheckPKCEAtToken_RejectsDowngrade(t *testing.T) {
	victimVerifier, err := NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	// 攻撃者の認可リクエストには code_challenge がなかった（PKCE 任意の認可サーバー）
	// en: The attacker's authorization request had no code_challenge (an authorization server where PKCE is optional)
	stored, err := CheckPKCEAtAuthorization("", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPKCEAtToken(stored, victimVerifier); !errors.Is(err, ErrPKCEUnexpectedVerifier) {
		t.Fatalf("err = %v, want ErrPKCEUnexpectedVerifier", err)
	}

	// PKCE を必須にしていれば、攻撃者の認可リクエストの時点で止まる
	// en: If PKCE is required, it is stopped at the attacker's authorization request
	if _, err := CheckPKCEAtAuthorization("", "", true); !errors.Is(err, ErrPKCERequired) {
		t.Fatalf("err = %v, want ErrPKCERequired", err)
	}
}

// #endregion downgrade-test

func TestCheckPKCEAtToken(t *testing.T) {
	verifier, err := NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	challenge := S256Challenge(verifier)

	if err := CheckPKCEAtToken(challenge, verifier); err != nil {
		t.Errorf("valid verifier: %v", err)
	}
	if err := CheckPKCEAtToken(challenge, other); !errors.Is(err, ErrPKCEMismatch) {
		t.Errorf("other verifier: err = %v", err)
	}
	if err := CheckPKCEAtToken(challenge, ""); !errors.Is(err, ErrPKCEMissingVerifier) {
		t.Errorf("missing verifier: err = %v", err)
	}
	if err := CheckPKCEAtToken(challenge, "short"); err == nil {
		t.Error("malformed verifier was accepted")
	}
	if err := CheckPKCEAtToken("", ""); err != nil {
		t.Errorf("no PKCE at all: %v", err)
	}
}
