package webauthn

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// ErrCBOR は CBOR として不正、またはこの実装が受け付けない形式だったことを表す。
var ErrCBOR = errors.New("webauthn: invalid CBOR")

// #region cbor-types
// cborMap は CBOR の map（major type 5）。キーの順序を保ったまま持つ。
// WebAuthn で使う map のキーは整数（COSE_Key）か文字列（attestationObject など）だけなので、
// キーは int64 か string に限定する。
type cborMap struct {
	keys []any
	vals []any
}

// get はキーに対応する値を返す。
func (m cborMap) get(key any) (any, bool) {
	for i, k := range m.keys {
		if k == key {
			return m.vals[i], true
		}
	}
	return nil, false
}

// デコード結果の Go の型:
//
//	major type 0, 1 → int64
//	major type 2    → []byte
//	major type 3    → string
//	major type 4    → []any
//	major type 5    → cborMap
//	major type 7    → bool / nil（false, true, null のみ）
//
// #endregion cbor-types

// 入れ子の深さの上限。不正な入力で再帰が深くなりすぎないようにするための実装上の制限。
const maxCBORDepth = 16

// decodeCBOR は data 全体がちょうど 1 つの CBOR データ項目であることを確かめてデコードする。
// 後ろに余分なバイトがあればエラーにする。
func decodeCBOR(data []byte) (any, error) {
	v, n, err := decodeCBORPrefix(data)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrCBOR, len(data)-n)
	}
	return v, nil
}

// decodeCBORPrefix は data の先頭にある 1 つの CBOR データ項目をデコードし、消費したバイト数を返す。
// authenticator data の中の COSE_Key のように「長さが書かれていない CBOR の後ろに続きがある」
// 構造を読むのに使う（WebAuthn §6.1 の Note: authenticator data は自身の長さを記述している）。
func decodeCBORPrefix(data []byte) (any, int, error) {
	d := &cborDecoder{data: data}
	v, err := d.item(0)
	if err != nil {
		return nil, 0, err
	}
	return v, d.pos, nil
}

type cborDecoder struct {
	data []byte
	pos  int
}

func (d *cborDecoder) errorf(format string, args ...any) error {
	return fmt.Errorf("%w at offset %d: %s", ErrCBOR, d.pos, fmt.Sprintf(format, args...))
}

func (d *cborDecoder) read(n uint64) ([]byte, error) {
	if n > uint64(len(d.data)-d.pos) {
		return nil, d.errorf("unexpected end of data")
	}
	b := d.data[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return b, nil
}

// #region cbor-head
// head は初期バイト（major type 3 ビット + additional information 5 ビット）と、
// それに続く引数（argument）を読む。RFC 8949 §3。
func (d *cborDecoder) head() (major byte, ai byte, arg uint64, err error) {
	b, err := d.read(1)
	if err != nil {
		return 0, 0, 0, err
	}
	major, ai = b[0]>>5, b[0]&0x1f
	switch {
	case ai < 24:
		return major, ai, uint64(ai), nil
	case ai <= 27:
		size := uint64(1) << (ai - 24) // 24→1, 25→2, 26→4, 27→8 バイト
		buf, err := d.read(size)
		if err != nil {
			return 0, 0, 0, err
		}
		for _, c := range buf {
			arg = arg<<8 | uint64(c)
		}
		if major == 7 {
			// major type 7 の 25〜27 は浮動小数点数。WebAuthn の構造には現れないので拒否する
			return major, ai, arg, nil
		}
		// CTAP2 canonical CBOR（CTAP 2.3 §8）: 整数と長さは「できるだけ短く」符号化しなければならない。
		// WebAuthn §2.4 は、この形式でない CBOR をデコーダが拒否すべき（SHOULD）としている。
		// 例えば 10 を 0x18 0x0a（1 バイト追加）で書くのは非正規なので拒否する。
		if (ai == 24 && arg < 24) || (ai == 25 && arg <= 0xff) ||
			(ai == 26 && arg <= 0xffff) || (ai == 27 && arg <= 0xffffffff) {
			return 0, 0, 0, d.errorf("non-shortest encoding of argument %d", arg)
		}
		return major, ai, arg, nil
	case ai == 31:
		// 不定長（indefinite length, RFC 8949 §3.2）。CTAP2 canonical CBOR では使えない
		return 0, 0, 0, d.errorf("indefinite-length items are not allowed")
	default:
		// 28〜30 は予約（RFC 8949 §3）
		return 0, 0, 0, d.errorf("reserved additional information %d", ai)
	}
}

// #endregion cbor-head

// #region cbor-item
func (d *cborDecoder) item(depth int) (any, error) {
	if depth > maxCBORDepth {
		return nil, d.errorf("nesting too deep")
	}
	major, ai, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0: // 符号なし整数
		if arg > math.MaxInt64 {
			return nil, d.errorf("integer %d out of range", arg)
		}
		return int64(arg), nil
	case 1: // 負の整数: 値は -1 - arg（RFC 8949 §3.1）
		if arg > math.MaxInt64 {
			return nil, d.errorf("negative integer out of range")
		}
		return -1 - int64(arg), nil
	case 2: // バイト列
		b, err := d.read(arg)
		if err != nil {
			return nil, err
		}
		return bytes.Clone(b), nil
	case 3: // テキスト（UTF-8）。不正な UTF-8 は well-formed だが invalid（RFC 8949 §3.1, §5.3.1）
		b, err := d.read(arg)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) {
			return nil, d.errorf("invalid UTF-8 in text string")
		}
		return string(b), nil
	case 4: // 配列
		if arg > uint64(len(d.data)-d.pos) { // 各要素は最低 1 バイト
			return nil, d.errorf("array length %d exceeds input", arg)
		}
		arr := make([]any, 0, arg)
		for range arg {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case 5: // map
		return d.mapItem(arg, depth)
	case 6:
		// タグ。CTAP2 canonical CBOR では「タグを含めてはならない」（CTAP 2.3 §8）
		return nil, d.errorf("tags are not allowed")
	default: // 7: 単純値と浮動小数点数
		switch {
		case ai == 20:
			return false, nil
		case ai == 21:
			return true, nil
		case ai == 22:
			return nil, nil
		default:
			return nil, d.errorf("unsupported simple value or float (ai=%d)", ai)
		}
	}
}

// #endregion cbor-item

// #region cbor-map
func (d *cborDecoder) mapItem(n uint64, depth int) (any, error) {
	if n > uint64(len(d.data)-d.pos)/2 { // 各ペアは最低 2 バイト
		return nil, d.errorf("map length %d exceeds input", n)
	}
	m := cborMap{}
	var prevKey []byte
	for range n {
		start := d.pos
		k, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		switch k.(type) {
		case int64, string:
		default:
			return nil, d.errorf("map key must be an integer or a text string, got %T", k)
		}
		encodedKey := d.data[start:d.pos]
		// CTAP2 canonical CBOR のキー順序（CTAP 2.3 §8）: major type が小さい順 → 符号化の長さが短い順 →
		// バイト列の辞書順。厳密に増加していることを確かめれば、重複キーも同時に拒否できる
		// （WebAuthn §2.4: 重複キーを含むメッセージは拒否すべき（SHOULD）。RFC 8949 §5.6 も参照）。
		if prevKey != nil && !ctapKeyLess(prevKey, encodedKey) {
			return nil, d.errorf("map keys are duplicated or not in canonical order")
		}
		prevKey = encodedKey
		v, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		m.keys = append(m.keys, k)
		m.vals = append(m.vals, v)
	}
	return m, nil
}

// ctapKeyLess は CTAP2 canonical CBOR の並び順で a が b より前かどうかを返す。
func ctapKeyLess(a, b []byte) bool {
	if ma, mb := a[0]>>5, b[0]>>5; ma != mb {
		return ma < mb
	}
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return bytes.Compare(a, b) < 0
}

// #endregion cbor-map
