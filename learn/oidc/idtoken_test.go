package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kyosu-1/authx/learn/jose"
	"github.com/kyosu-1/authx/learn/oidc/fakeop"
)

const (
	testIssuer   = "https://server.example.com"
	testClientID = "s6BhdRkqt3"
	testNonce    = "n-0S6_WzA2Mj"
)

// 鍵の生成（特に RSA）は遅いので、テスト全体で使い回す。
// en: Key generation (RSA in particular) is slow, so the keys are reused across the whole test suite.
var (
	keysOnce             sync.Once
	opKeyES, opKeyRS     *fakeop.Key
	attackerKey, otherOP *fakeop.Key
)

func testKeys() {
	keysOnce.Do(func() {
		opKeyES = fakeop.NewKey("es-1", "ES256")
		opKeyRS = fakeop.NewKey("rs-1", "RS256")
		attackerKey = fakeop.NewKey("es-1", "ES256") // 正規の鍵と同じ kid を名乗る攻撃者の鍵 // en: the attacker's key, claiming the same kid as the legitimate key
		otherOP = fakeop.NewKey("other-1", "ES256")
	})
}

func jwkSet(t *testing.T, keys ...*fakeop.Key) *jose.JWKSet {
	t.Helper()
	var jwks []map[string]any
	for _, k := range keys {
		jwks = append(jwks, k.JWK())
	}
	b, _ := json.Marshal(map[string]any{"keys": jwks})
	set, err := jose.ParseJWKSet(b)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

var testNow = time.Unix(1_800_000_000, 0)

func newTestValidator(t *testing.T) *Validator {
	t.Helper()
	testKeys()
	return &Validator{
		Issuer:      testIssuer,
		ClientID:    testClientID,
		Keys:        StaticKeySet{Set: jwkSet(t, opKeyES, opKeyRS)},
		AllowedAlgs: []string{"RS256", "ES256"},
		Leeway:      30 * time.Second,
		Now:         func() time.Time { return testNow },
	}
}

// validClaims は検証に成功する ID トークンのクレーム（OIDC Core §2 の例をもとにしている）。
// en: validClaims returns the claims of an ID Token that validates successfully (based on the example in OIDC Core §2).
func validClaims() map[string]any {
	return map[string]any{
		"iss":       testIssuer,
		"sub":       "24400320",
		"aud":       testClientID,
		"nonce":     testNonce,
		"exp":       testNow.Add(5 * time.Minute).Unix(),
		"iat":       testNow.Unix(),
		"auth_time": testNow.Add(-2 * time.Minute).Unix(),
		"acr":       "urn:mace:incommon:iap:silver",
	}
}

func TestValidateOK(t *testing.T) {
	v := newTestValidator(t)
	for _, k := range []*fakeop.Key{opKeyES, opKeyRS} {
		t.Run(k.Alg, func(t *testing.T) {
			c, err := v.Validate(context.Background(), k.Sign(validClaims()), AuthRequest{Nonce: testNonce})
			if err != nil {
				t.Fatal(err)
			}
			if c.Issuer != testIssuer || c.Subject != "24400320" || c.Nonce != testNonce {
				t.Fatalf("claims = %+v", c)
			}
		})
	}
}

// AllowedAlgs を指定しなければ RS256 だけを受け入れる（OIDC Core §3.1.3.7 の既定値）。
// en: If AllowedAlgs is not set, only RS256 is accepted (the default in OIDC Core §3.1.3.7).
func TestValidateDefaultAlg(t *testing.T) {
	v := newTestValidator(t)
	v.AllowedAlgs = nil
	if _, err := v.Validate(context.Background(), opKeyRS.Sign(validClaims()), AuthRequest{Nonce: testNonce}); err != nil {
		t.Fatalf("RS256: %v", err)
	}
	if _, err := v.Validate(context.Background(), opKeyES.Sign(validClaims()), AuthRequest{Nonce: testNonce}); !errors.Is(err, jose.ErrAlgNotAllowed) {
		t.Fatalf("ES256: err = %v, want ErrAlgNotAllowed", err)
	}
}

// クレームの検証（OIDC Core §3.1.3.7 の手順 2〜13）。どれか 1 つでも満たさなければ拒否する。
// en: Claim validation (steps 2-13 of OIDC Core §3.1.3.7). If even one check is not satisfied, the token is rejected.
func TestValidateClaims(t *testing.T) {
	maxAge := func(d time.Duration) *time.Duration { return &d }
	tests := []struct {
		name    string
		mutate  func(c map[string]any)
		req     AuthRequest
		setup   func(v *Validator)
		noNonce bool // 認証リクエストで nonce を送らなかった場合 // en: when no nonce was sent in the authentication request
		wantErr error
	}{
		// 手順 2: iss
		// en: Step 2: iss
		{name: "iss is another OP", mutate: func(c map[string]any) { c["iss"] = "https://evil.example.com" }, wantErr: ErrIssuer},
		{name: "iss has a trailing slash", mutate: func(c map[string]any) { c["iss"] = testIssuer + "/" }, wantErr: ErrIssuer},
		{name: "iss differs in letter case", mutate: func(c map[string]any) { c["iss"] = "https://Server.example.com" }, wantErr: ErrIssuer},
		{name: "missing sub", mutate: func(c map[string]any) { delete(c, "sub") }, wantErr: ErrMissingClaim},
		// 手順 3: aud
		// en: Step 3: aud
		{name: "aud is another client", mutate: func(c map[string]any) { c["aud"] = "another-client" }, wantErr: ErrAudience},
		{name: "missing aud", mutate: func(c map[string]any) { delete(c, "aud") }, wantErr: ErrAudience},
		{name: "aud contains an untrusted audience",
			mutate:  func(c map[string]any) { c["aud"] = []string{testClientID, "unknown-api"} },
			wantErr: ErrUntrustedAudience},
		{name: "aud contains a trusted audience (accepted)",
			mutate: func(c map[string]any) { c["aud"] = []string{testClientID, "trusted-api"} },
			setup:  func(v *Validator) { v.TrustedAudiences = []string{"trusted-api"} }},
		// 手順 4〜5: azp
		// en: Steps 4-5: azp
		{name: "azp is another client (azp checking enabled)", mutate: func(c map[string]any) { c["azp"] = "another-client" },
			setup: func(v *Validator) { v.CheckAuthorizedParty = true }, wantErr: ErrAuthorizedParty},
		{name: "azp is own client_id (azp checking enabled, accepted)", mutate: func(c map[string]any) { c["azp"] = testClientID },
			setup: func(v *Validator) { v.CheckAuthorizedParty = true }},
		{name: "azp is another client (default setting ignores azp, accepted)", mutate: func(c map[string]any) { c["azp"] = "another-client" }},
		// 手順 9: exp
		// en: Step 9: exp
		{name: "exp has passed", mutate: func(c map[string]any) { c["exp"] = testNow.Add(-time.Minute).Unix() }, wantErr: ErrExpired},
		{name: "exp exactly now (no leeway)", mutate: func(c map[string]any) { c["exp"] = testNow.Unix() },
			setup: func(v *Validator) { v.Leeway = 0 }, wantErr: ErrExpired},
		{name: "exp has passed but within leeway (accepted)", mutate: func(c map[string]any) { c["exp"] = testNow.Add(-10 * time.Second).Unix() }},
		{name: "missing exp", mutate: func(c map[string]any) { delete(c, "exp") }, wantErr: ErrMissingClaim},
		{name: "nbf is in the future", mutate: func(c map[string]any) { c["nbf"] = testNow.Add(time.Hour).Unix() }, wantErr: ErrNotYetValid},
		// 手順 10: iat
		// en: Step 10: iat
		{name: "missing iat", mutate: func(c map[string]any) { delete(c, "iat") }, wantErr: ErrMissingClaim},
		{name: "iat is too old", mutate: func(c map[string]any) { c["iat"] = testNow.Add(-time.Hour).Unix() },
			setup: func(v *Validator) { v.MaxIssuedAtAge = 10 * time.Minute }, wantErr: ErrIssuedAt},
		{name: "iat is in the future", mutate: func(c map[string]any) { c["iat"] = testNow.Add(time.Hour).Unix() },
			setup: func(v *Validator) { v.MaxIssuedAtAge = 10 * time.Minute }, wantErr: ErrIssuedAt},
		// 手順 11: nonce
		// en: Step 11: nonce
		{name: "nonce differs", mutate: func(c map[string]any) { c["nonce"] = "attacker-nonce" }, wantErr: ErrNonce},
		{name: "nonce was sent but is missing from the ID Token", mutate: func(c map[string]any) { delete(c, "nonce") }, wantErr: ErrNonce},
		{name: "nonce was not sent but is in the ID Token", noNonce: true, wantErr: ErrNonce},
		// 手順 12: acr
		// en: Step 12: acr
		{name: "acr is not the requested one", req: AuthRequest{Nonce: testNonce, ACRValues: []string{"urn:mace:incommon:iap:gold"}}, wantErr: ErrACR},
		{name: "acr is the requested one (accepted)", req: AuthRequest{Nonce: testNonce, ACRValues: []string{"urn:mace:incommon:iap:silver"}}},
		// 手順 13: auth_time と max_age
		// en: Step 13: auth_time and max_age
		{name: "exceeds max_age", req: AuthRequest{Nonce: testNonce, MaxAge: maxAge(time.Minute)}, wantErr: ErrAuthTimeTooOld},
		{name: "within max_age (accepted)", req: AuthRequest{Nonce: testNonce, MaxAge: maxAge(5 * time.Minute)}},
		{name: "max_age was sent but auth_time is missing", mutate: func(c map[string]any) { delete(c, "auth_time") },
			req: AuthRequest{Nonce: testNonce, MaxAge: maxAge(time.Hour)}, wantErr: ErrMissingClaim},
		{name: "auth_time was requested but is missing", mutate: func(c map[string]any) { delete(c, "auth_time") },
			req: AuthRequest{Nonce: testNonce, RequireAuthTime: true}, wantErr: ErrMissingClaim},
		// クレーム名は大文字小文字を区別する。"AUD" は aud ではない
		// en: Claim names are case-sensitive. "AUD" is not aud
		{name: "aud name is uppercase", mutate: func(c map[string]any) { delete(c, "aud"); c["AUD"] = testClientID }, wantErr: ErrAudience},
		{name: "iss name is capitalized", mutate: func(c map[string]any) { c["Iss"] = "https://evil.example.com"; delete(c, "iss") }, wantErr: ErrIssuer},
		// 理解できないクレームは無視する（OIDC Core §2）
		// en: Claims that are not understood are ignored (OIDC Core §2)
		{name: "unknown claim (accepted)", mutate: func(c map[string]any) { c["https://example.com/claims/groups"] = []string{"a"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := newTestValidator(t)
			if tt.setup != nil {
				tt.setup(v)
			}
			c := validClaims()
			if tt.mutate != nil {
				tt.mutate(c)
			}
			req := tt.req
			if req.Nonce == "" && !tt.noNonce {
				req.Nonce = testNonce
			}
			_, err := v.Validate(context.Background(), opKeyES.Sign(c), req)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// 署名の検証（OIDC Core §3.1.3.7 の手順 6〜8）。
// en: Signature validation (steps 6-8 of OIDC Core §3.1.3.7).
func TestValidateSignature(t *testing.T) {
	v := newTestValidator(t)
	ctx := context.Background()
	req := AuthRequest{Nonce: testNonce}
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	payload, _ := json.Marshal(validClaims())

	t.Run("alg none", func(t *testing.T) {
		tok := b64(`{"alg":"none"}`) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
		if _, err := v.Validate(ctx, tok, req); !errors.Is(err, jose.ErrAlgNotAllowed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("HS256 (an algorithm that is not allowed)", func(t *testing.T) {
		tok := b64(`{"alg":"HS256","kid":"es-1"}`) + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + b64("sig")
		if _, err := v.Validate(ctx, tok, req); !errors.Is(err, jose.ErrAlgNotAllowed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("signed with the attacker's key (same kid as the legitimate key)", func(t *testing.T) {
		if _, err := v.Validate(ctx, attackerKey.Sign(validClaims()), req); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("signed with another OP's key", func(t *testing.T) {
		if _, err := v.Validate(ctx, otherOP.Sign(validClaims()), req); !errors.Is(err, jose.ErrNoMatchingKey) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered payload", func(t *testing.T) {
		parts := strings.Split(opKeyES.Sign(validClaims()), ".")
		c := validClaims()
		c["sub"] = "admin"
		forged, _ := json.Marshal(c)
		tok := parts[0] + "." + base64.RawURLEncoding.EncodeToString(forged) + "." + parts[2]
		if _, err := v.Validate(ctx, tok, req); !errors.Is(err, jose.ErrBadSignature) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("attacker's key specified via the jku header", func(t *testing.T) {
		tok := attackerKey.SignWithHeader(map[string]any{"alg": "ES256", "kid": "es-1", "jku": "https://evil.example/jwks"}, validClaims())
		if _, err := v.Validate(ctx, tok, req); !errors.Is(err, jose.ErrUnsupportedHdr) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("encrypted ID Token (JWE)", func(t *testing.T) {
		if _, err := v.Validate(ctx, "a.b.c.d.e", req); !errors.Is(err, ErrUnsupportedIDToken) {
			t.Fatalf("err = %v", err)
		}
	})
}

// #region attack-substitution
// トークンのすり替え: 攻撃者は自分が運営する別のアプリ（client_id = "evil-app"）で、
// 被害者にログインしてもらって正規の ID トークンを手に入れている。
// それを正規の RP に送り込んでも、aud が RP の client_id でないので拒否される。
// en: Token substitution: the attacker has obtained a legitimate ID Token by getting a victim to log in
// en: to another app the attacker runs (client_id = "evil-app").
// en: Even if it is sent to the legitimate RP, it is rejected because aud is not the RP's client_id.
func TestRejectIDTokenIssuedToAnotherClient(t *testing.T) {
	v := newTestValidator(t)
	stolen := validClaims()
	stolen["aud"] = "evil-app" // 署名は本物の OP のもの // en: the signature is from the real OP
	_, err := v.Validate(context.Background(), opKeyES.Sign(stolen), AuthRequest{Nonce: testNonce})
	if !errors.Is(err, ErrAudience) {
		t.Fatalf("err = %v, want ErrAudience", err)
	}
}

// #endregion attack-substitution

// #region attack-code-injection
// 認可コードの注入（RFC 9700 §4.5.3.2）: 攻撃者は被害者の認可コードを盗み、
// 自分のブラウザで始めたログインのコールバックに送り込む。RP は攻撃者のセッションに
// 保存した nonce で検証するが、ID トークンには被害者のログイン時の nonce が入っているので一致しない。
// en: Authorization code injection (RFC 9700 §4.5.3.2): the attacker steals the victim's authorization code and
// en: sends it to the callback of a login the attacker started in their own browser. The RP validates with the nonce
// en: saved in the attacker's session, but the ID Token contains the nonce from the victim's login, so they do not match.
func TestRejectInjectedCode(t *testing.T) {
	v := newTestValidator(t)
	victimNonce, _ := NewNonce()
	attackerSessionNonce, _ := NewNonce()

	victimClaims := validClaims()
	victimClaims["nonce"] = victimNonce // OP は被害者の認証リクエストの nonce を入れて発行する // en: the OP issues it with the nonce from the victim's authentication request
	idTokenFromInjectedCode := opKeyES.Sign(victimClaims)

	_, err := v.Validate(context.Background(), idTokenFromInjectedCode, AuthRequest{Nonce: attackerSessionNonce})
	if !errors.Is(err, ErrNonce) {
		t.Fatalf("err = %v, want ErrNonce", err)
	}
}

// #endregion attack-code-injection

func TestNewNonce(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		n, err := NewNonce()
		if err != nil {
			t.Fatal(err)
		}
		if len(n) != 43 || seen[n] { // 32 オクテット → base64url で 43 文字 // en: 32 octets -> 43 characters in base64url
			t.Fatalf("bad nonce %q", n)
		}
		seen[n] = true
	}
}

func TestNonceFromCookieSecret(t *testing.T) {
	a := NonceFromCookieSecret("secret-a")
	if a != NonceFromCookieSecret("secret-a") {
		t.Fatal("not deterministic")
	}
	if a == NonceFromCookieSecret("secret-b") || a == "secret-a" {
		t.Fatal("nonce must be a hash of the secret")
	}
}
