package webauthn

import (
	"encoding/hex"
	"testing"
)

func TestDecodeCBORValid(t *testing.T) {
	tests := []struct {
		hex  string
		want any
	}{
		{"00", int64(0)},
		{"17", int64(23)},
		{"1818", int64(24)},
		{"20", int64(-1)},
		{"26", int64(-7)},       // ES256
		{"390100", int64(-257)}, // RS256
		{"4401020304", []byte{1, 2, 3, 4}},
		{"6161", "a"},
		{"f4", false},
		{"f5", true},
		{"f6", nil},
	}
	for _, tt := range tests {
		b, _ := hex.DecodeString(tt.hex)
		got, err := decodeCBOR(b)
		if err != nil {
			t.Errorf("%s: %v", tt.hex, err)
			continue
		}
		switch w := tt.want.(type) {
		case []byte:
			if hex.EncodeToString(got.([]byte)) != hex.EncodeToString(w) {
				t.Errorf("%s: got %x", tt.hex, got)
			}
		default:
			if got != tt.want {
				t.Errorf("%s: got %#v, want %#v", tt.hex, got, tt.want)
			}
		}
	}
}

// §6.5.1.1 の EC2 公開鍵の例（CTAP2 canonical CBOR）がそのまま読めること。
// en: The EC2 public key example of §6.5.1.1 (CTAP2 canonical CBOR) can be read as it is.
func TestDecodeCBORSpecCOSEExample(t *testing.T) {
	b, _ := hex.DecodeString("a5010203262001215820" +
		"65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d" +
		"225820" +
		"1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c")
	k, err := ParseCOSEKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if k.Alg != AlgES256 {
		t.Errorf("alg = %d", k.Alg)
	}
}

// #region cbor-reject-test
func TestDecodeCBORRejects(t *testing.T) {
	tests := []struct {
		name string
		hex  string
	}{
		{"truncated", "4401"},
		{"trailing bytes", "0000"},
		{"non-shortest integer", "1817"},  // 23 を 1 バイト追加で書いている // en: 23 is written with 1 extra byte
		{"non-shortest length", "580101"}, // 長さ 1 を 1 バイト追加で書いている // en: length 1 is written with 1 extra byte
		{"indefinite-length bytes", "5f41014102ff"},
		{"indefinite-length map", "bf0102ff"},
		{"tag", "c11a514b67b0"},
		{"float", "f93c00"},
		{"undefined", "f7"},
		{"reserved additional info", "1c"},
		{"invalid UTF-8", "62c328"},
		{"duplicate map key", "a201020103"},
		{"map keys out of canonical order", "a203010102"},
		{"text key before int key", "a26161010102"},
		{"byte string as map key", "a1410101"},
		{"huge array length", "9a7fffffff"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := hex.DecodeString(tt.hex)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeCBOR(b); !isErr(err, ErrCBOR) {
				t.Errorf("got %v, want ErrCBOR", err)
			}
		})
	}
}

// #endregion cbor-reject-test

func TestDecodeCBORDepthLimit(t *testing.T) {
	b := make([]byte, 0, 40)
	for range 30 {
		b = append(b, 0x81) // 要素 1 個の配列を入れ子にする // en: nest arrays of 1 element each
	}
	b = append(b, 0x00)
	if _, err := decodeCBOR(b); !isErr(err, ErrCBOR) {
		t.Errorf("got %v", err)
	}
}

func TestParseAuthenticatorDataRejects(t *testing.T) {
	base := make([]byte, 37)
	if _, err := ParseAuthenticatorData(base[:36]); !isErr(err, ErrAuthenticatorData) {
		t.Errorf("short: got %v", err)
	}
	// ED フラグなしで後ろにデータがある
	// en: There is data after it without the ED flag
	if _, err := ParseAuthenticatorData(append(base, 0xa0)); !isErr(err, ErrAuthenticatorData) {
		t.Errorf("trailing: got %v", err)
	}
	// AT フラグがあるのに attested credential data がない
	// en: The AT flag is set but there is no attested credential data
	at := append([]byte{}, base...)
	at[32] = byte(FlagAT)
	if _, err := ParseAuthenticatorData(at); !isErr(err, ErrAuthenticatorData) {
		t.Errorf("AT without data: got %v", err)
	}
	// credentialIdLength が 1023 を超える
	// en: credentialIdLength exceeds 1023
	long := append(append([]byte{}, at...), make([]byte, 16)...)
	long = append(long, 0x04, 0x00) // 1024
	if _, err := ParseAuthenticatorData(long); !isErr(err, ErrAuthenticatorData) {
		t.Errorf("long credential ID: got %v", err)
	}
}

func TestParseCOSEKeyRejects(t *testing.T) {
	x := "65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"
	y := "1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"
	tests := []struct {
		name string
		hex  string
	}{
		// ES256 なのに crv が P-384（§5.8.5 違反）
		// en: ES256 but crv is P-384 (violates §5.8.5)
		{"ES256 with crv 2", "a5010203262002215820" + x + "225820" + y},
		// 点が曲線上にない（y を 1 ビット変えた）
		// en: The point is not on the curve (y changed by 1 bit)
		{"point not on curve", "a5010203262001215820" + x + "225820" + y[:62] + "9d"},
		// 圧縮形式（y が真偽値）
		// en: Compressed form (y is a boolean)
		{"compressed point", "a5010203262001215820" + x + "22f5"},
		// alg がない
		// en: alg is missing
		{"missing alg", "a4010220012158200000000000000000000000000000000000000000000000000000000000000000225820" + y},
		// 余計なパラメータ（kid = 2）がある（§6.5.1: OPTIONAL パラメータを含めてはならない）
		// en: An extra parameter (kid = 2) is present (§6.5.1: OPTIONAL parameters MUST NOT be included)
		{"extra kid", "a6010202410003262001215820" + x + "225820" + y},
		// 未対応のアルゴリズム
		// en: Unsupported algorithm
		{"unsupported alg (RS384)", "a2010303390101"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := hex.DecodeString(tt.hex)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseCOSEKey(b)
			if err == nil {
				t.Fatal("expected error")
			}
			t.Log(err)
		})
	}
}
