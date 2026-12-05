package webauthntest

import "slices"

// 最小限の CBOR エンコーダ（RFC 8949）。引数や長さは常に最短の形で書く。
// map のキーの並べ替えはしないので、呼び出し側が CTAP2 canonical CBOR の順で渡す。
// en: A minimal CBOR encoder (RFC 8949). Arguments and lengths are always written in the shortest form.
// en: It does not sort map keys, so the caller passes them in CTAP2 canonical CBOR order.

// head は初期バイトと引数を最短形で符号化する（RFC 8949 §3）。
// en: head encodes the initial byte and argument in the shortest form (RFC 8949 §3).
func head(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n <= 0xff:
		return []byte{m | 24, byte(n)}
	case n <= 0xffff:
		return []byte{m | 25, byte(n >> 8), byte(n)}
	case n <= 0xffffffff:
		return []byte{m | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		return []byte{m | 27, byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32),
			byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

func unsigned(n uint64) []byte { return head(0, n) }

// negative は負の整数 n（n < 0）を符号化する。値 -1-arg（RFC 8949 §3.1）。
// en: negative encodes a negative integer n (n < 0). The value is -1-arg (RFC 8949 §3.1).
func negative(n int64) []byte { return head(1, uint64(-1-n)) }

func byteString(b []byte) []byte { return append(head(2, uint64(len(b))), b...) }

func text(s string) []byte { return append(head(3, uint64(len(s))), s...) }

type kv struct{ k, v []byte }

func encodeMap(pairs ...kv) []byte {
	out := head(5, uint64(len(pairs)))
	for _, p := range pairs {
		out = slices.Concat(out, p.k, p.v)
	}
	return out
}
