package webauthn

import (
	"bufio"
	"crypto/x509"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// testVector は §16 の 1 つのテストケース（例: 16.2 ES256 Credential with No Attestation）。
// en: testVector is one test case of §16 (for example, 16.2 ES256 Credential with No Attestation).
type testVector struct {
	anchor string
	title  string
	reg    map[string][]byte // Registration: の値 // en: the values under Registration:
	auth   map[string][]byte // Authentication: の値 // en: the values under Authentication:
	other  map[string][]byte // 16.1 のように見出しのないもの // en: things without a heading, such as 16.1
}

var vectorLine = regexp.MustCompile(`^(\w+) = (?:.* = )?h'([0-9a-f]*)'`)

// loadVectors は testdata/webauthn-l3-test-vectors.txt を読む。
// ファイルは仕様の §16 をそのまま転記したもの。
// en: loadVectors reads testdata/webauthn-l3-test-vectors.txt.
// en: The file is §16 of the specification transcribed as it is.
func loadVectors(t *testing.T) []*testVector {
	t.Helper()
	f, err := os.Open("testdata/webauthn-l3-test-vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var vs []*testVector
	var cur *testVector
	var section map[string][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "":
			continue
		case strings.HasPrefix(line, "[#"):
			end := strings.Index(line, "]")
			cur = &testVector{
				anchor: line[2:end],
				title:  strings.TrimSpace(line[end+1:]),
				reg:    map[string][]byte{},
				auth:   map[string][]byte{},
				other:  map[string][]byte{},
			}
			section = cur.other
			vs = append(vs, cur)
		case line == "Registration:":
			section = cur.reg
		case line == "Authentication:":
			section = cur.auth
		default:
			m := vectorLine.FindStringSubmatch(line)
			if m == nil {
				t.Fatalf("unparsed line: %.60s", line)
			}
			b, err := hex.DecodeString(m[2])
			if err != nil {
				t.Fatal(err)
			}
			section[m[1]] = b
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return vs
}

// #region test-vectors
// TestSpecVectors は WebAuthn L3 §16 の公式テストベクタで登録と認証の検証を行う。
// §16 の前書きによると、すべてのベクタは RP ID "example.org"、origin "https://example.org" を使い、
// topOrigin を含むものは "https://example.com" を使う。
// en: TestSpecVectors verifies registration and authentication with the official test vectors of WebAuthn L3 §16.
// en: According to the preface of §16, all vectors use RP ID "example.org" and origin "https://example.org",
// en: and those containing topOrigin use "https://example.com".
func TestSpecVectors(t *testing.T) {
	vs := loadVectors(t)
	if len(vs) != 11 {
		t.Fatalf("loaded %d sections, want 11 (16.1–16.11)", len(vs))
	}
	// 16.1: アテステーションのルート証明書
	// en: 16.1: the root certificate for attestation
	root, err := x509.ParseCertificate(vs[0].other["attestation_ca_cert"])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)

	wantAttestation := map[string]AttestationType{
		"sctn-test-vectors-none-es256":                    AttestationNone,
		"sctn-test-vectors-packed-self-es256":             AttestationSelf,
		"sctn-test-vectors-none-es256-crossOrigin":        AttestationNone,
		"sctn-test-vectors-none-es256-topOrigin":          AttestationNone,
		"sctn-test-vectors-none-es256-long-credential-id": AttestationNone,
		"sctn-test-vectors-packed-es256":                  AttestationBasicOrAttCA,
		"sctn-test-vectors-packed-es384":                  AttestationBasicOrAttCA,
		"sctn-test-vectors-packed-es512":                  AttestationBasicOrAttCA,
		"sctn-test-vectors-packed-rs256":                  AttestationBasicOrAttCA,
		"sctn-test-vectors-packed-eddsa":                  AttestationBasicOrAttCA,
	}

	for _, v := range vs[1:] {
		t.Run(v.title, func(t *testing.T) {
			userHandle := []byte("test-user-handle")
			rec, err := VerifyRegistration(RegistrationResponse{
				RawID:             v.reg["credential_id"],
				ClientDataJSON:    v.reg["clientDataJSON"],
				AttestationObject: v.reg["attestationObject"],
			}, RegistrationOptions{
				RPID:    "example.org",
				Origins: []string{"https://example.org"},
				// 16.4 と 16.5 は iframe 内での実行を表すベクタ
				// en: 16.4 and 16.5 are vectors that represent execution inside an iframe
				AllowCrossOrigin:     true,
				TopOrigins:           []string{"https://example.com"},
				Challenge:            v.reg["challenge"],
				PubKeyCredParams:     []COSEAlgorithm{AlgEdDSA, AlgES256, AlgRS256, AlgES384, AlgES512},
				AllowNoneAttestation: true,
				AllowSelfAttestation: true,
				TrustAnchors:         roots,
				Now:                  time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
				IsCredentialIDRegistered: func([]byte) bool {
					return false
				},
			})
			if err != nil {
				t.Fatalf("VerifyRegistration: %v", err)
			}
			if got, want := rec.AttestationType, wantAttestation[v.anchor]; got != want {
				t.Errorf("attestation type = %q, want %q", got, want)
			}
			if hex.EncodeToString(rec.AAGUID[:]) != hex.EncodeToString(v.reg["aaguid"]) {
				t.Errorf("aaguid mismatch")
			}

			res, err := VerifyAssertion(AssertionResponse{
				RawID:             v.reg["credential_id"],
				ClientDataJSON:    v.auth["clientDataJSON"],
				AuthenticatorData: v.auth["authenticatorData"],
				Signature:         v.auth["signature"],
			}, AssertionOptions{
				RPID:             "example.org",
				Origins:          []string{"https://example.org"},
				AllowCrossOrigin: true,
				TopOrigins:       []string{"https://example.com"},
				Challenge:        v.auth["challenge"],
				AllowCredentials: [][]byte{v.reg["credential_id"]},
				IdentifiedUser:   userHandle,
				LookupCredential: func(id []byte) (*CredentialRecord, []byte, error) {
					return rec, userHandle, nil
				},
			})
			if err != nil {
				t.Fatalf("VerifyAssertion: %v", err)
			}
			// テストベクタの署名カウンタはすべて 0（カウンタ非対応の認証器と同じ扱い）
			// en: The signature counters in the test vectors are all 0 (treated the same as an authenticator without counter support)
			if res.CounterRegressed {
				t.Errorf("counter regression reported for zero counters")
			}
		})
	}
}

// #endregion test-vectors

// TestSpecVectorsRejectWrongRP は、同じベクタでも RP ID や origin が違えば拒否されることを確かめる。
// en: TestSpecVectorsRejectWrongRP checks that even the same vector is rejected if the RP ID or origin differs.
func TestSpecVectorsRejectWrongRP(t *testing.T) {
	v := loadVectors(t)[1] // 16.2
	base := RegistrationOptions{
		RPID:                     "example.org",
		Origins:                  []string{"https://example.org"},
		Challenge:                v.reg["challenge"],
		PubKeyCredParams:         []COSEAlgorithm{AlgES256},
		AllowNoneAttestation:     true,
		IsCredentialIDRegistered: func([]byte) bool { return false },
	}
	resp := RegistrationResponse{
		RawID:             v.reg["credential_id"],
		ClientDataJSON:    v.reg["clientDataJSON"],
		AttestationObject: v.reg["attestationObject"],
	}
	if _, err := VerifyRegistration(resp, base); err != nil {
		t.Fatalf("baseline: %v", err)
	}

	opts := base
	opts.RPID = "example.com"
	if _, err := VerifyRegistration(resp, opts); err != ErrRPIDHashMismatch {
		t.Errorf("wrong RP ID: got %v", err)
	}
	opts = base
	opts.Origins = []string{"https://evil.example"}
	if _, err := VerifyRegistration(resp, opts); !isErr(err, ErrOriginMismatch) {
		t.Errorf("wrong origin: got %v", err)
	}
	opts = base
	opts.PubKeyCredParams = []COSEAlgorithm{AlgEdDSA}
	if _, err := VerifyRegistration(resp, opts); !isErr(err, ErrAlgorithmNotAllowed) {
		t.Errorf("alg not requested: got %v", err)
	}
	opts = base
	opts.AllowNoneAttestation = false
	if _, err := VerifyRegistration(resp, opts); !isErr(err, ErrAttestationNotTrusted) {
		t.Errorf("none not allowed: got %v", err)
	}
	opts = base
	opts.IsCredentialIDRegistered = func([]byte) bool { return true }
	if _, err := VerifyRegistration(resp, opts); err != ErrCredentialAlreadyExists {
		t.Errorf("duplicate credential ID: got %v", err)
	}
}

// TestSpecVectorsCrossOriginRejectedByDefault: 16.4 / 16.5 は iframe 埋め込みを想定しない RP では拒否される。
// en: TestSpecVectorsCrossOriginRejectedByDefault: 16.4 / 16.5 are rejected by an RP that does not expect iframe embedding.
func TestSpecVectorsCrossOriginRejectedByDefault(t *testing.T) {
	vs := loadVectors(t)
	for _, v := range []*testVector{vs[3], vs[4]} {
		_, err := VerifyRegistration(RegistrationResponse{
			RawID:             v.reg["credential_id"],
			ClientDataJSON:    v.reg["clientDataJSON"],
			AttestationObject: v.reg["attestationObject"],
		}, RegistrationOptions{
			RPID:                     "example.org",
			Origins:                  []string{"https://example.org"},
			Challenge:                v.reg["challenge"],
			PubKeyCredParams:         []COSEAlgorithm{AlgES256},
			AllowNoneAttestation:     true,
			IsCredentialIDRegistered: func([]byte) bool { return false },
		})
		if !isErr(err, ErrCrossOrigin) {
			t.Errorf("%s: got %v, want ErrCrossOrigin", v.title, err)
		}
	}
}

// TestSpecVectorPackedUntrustedRoot: x5c 付きでもルート証明書を信頼していなければ拒否される（§7.1 手順 24）。
// en: TestSpecVectorPackedUntrustedRoot: even with x5c, it is rejected if the root certificate is not trusted (§7.1 step 24).
func TestSpecVectorPackedUntrustedRoot(t *testing.T) {
	v := loadVectors(t)[6] // 16.7
	_, err := VerifyRegistration(RegistrationResponse{
		RawID:             v.reg["credential_id"],
		ClientDataJSON:    v.reg["clientDataJSON"],
		AttestationObject: v.reg["attestationObject"],
	}, RegistrationOptions{
		RPID:                     "example.org",
		Origins:                  []string{"https://example.org"},
		Challenge:                v.reg["challenge"],
		PubKeyCredParams:         []COSEAlgorithm{AlgES256},
		TrustAnchors:             x509.NewCertPool(), // 空のプール // en: an empty pool
		IsCredentialIDRegistered: func([]byte) bool { return false },
	})
	if !isErr(err, ErrAttestationNotTrusted) {
		t.Errorf("got %v, want ErrAttestationNotTrusted", err)
	}
}
