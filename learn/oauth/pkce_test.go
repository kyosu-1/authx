package oauth

import "testing"

// RFC 7636 Appendix B のテストベクタ。
// en: Test vector from RFC 7636 Appendix B.
func TestS256Challenge_RFC7636AppendixB(t *testing.T) {
	const (
		verifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)
	if got := S256Challenge(verifier); got != challenge {
		t.Fatalf("S256Challenge = %q, want %q", got, challenge)
	}
	if !VerifyS256(verifier, challenge) {
		t.Fatal("VerifyS256 should accept the RFC 7636 Appendix B vector")
	}
	if VerifyS256(verifier+"x", challenge) {
		t.Fatal("VerifyS256 must reject a different verifier")
	}
}

func TestNewCodeVerifier(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		v, err := NewCodeVerifier()
		if err != nil {
			t.Fatal(err)
		}
		if len(v) != 43 {
			t.Fatalf("len = %d, want 43", len(v))
		}
		if err := ValidateCodeVerifier(v); err != nil {
			t.Fatal(err)
		}
		if seen[v] {
			t.Fatal("verifier must not repeat")
		}
		seen[v] = true
	}
}

func TestValidateCodeVerifier(t *testing.T) {
	tests := []struct {
		name string
		v    string
		ok   bool
	}{
		{"43 chars", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", true},
		{"too short", "abc", false},
		{"128 chars", string(make128('a')), true},
		{"129 chars", string(make128('a')) + "a", false},
		{"invalid char", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX+", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateCodeVerifier(tt.v)
			if (err == nil) != tt.ok {
				t.Fatalf("ValidateCodeVerifier(%q) err=%v, want ok=%v", tt.v, err, tt.ok)
			}
		})
	}
}

func make128(c byte) []byte {
	b := make([]byte, 128)
	for i := range b {
		b[i] = c
	}
	return b
}
