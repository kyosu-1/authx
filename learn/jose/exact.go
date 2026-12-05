package jose

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"unicode/utf8"
)

// #region decode-exact
// decodeJSONObject は JOSE ヘッダや JWT クレームセットを読み込む。
//
//   - UTF-8 として正しいこと（RFC 7515 §5.2 手順 3、RFC 7519 §7.2 手順 10、RFC 8725 §3.7）
//   - JSON オブジェクトであること（配列や null は不可）
//   - メンバー名を「完全一致」で照合すること（RFC 7515 §5.3、RFC 7519 §7.3）
//
// Go の encoding/json は構造体のフィールド名を大文字小文字を区別せずに照合する
// （例: "ALG" が Alg フィールドに入る）。仕様の照合規則と食い違うので、いったん
// map に読み込み、json タグの名前と完全に一致するメンバーだけを取り出す。
// 重複したメンバー名は「最後のものを採用」になる（RFC 7515 §4 が許す扱い）。
// en: decodeJSONObject reads a JOSE header or a JWT claims set.
// en:
// en:   - It must be valid UTF-8 (RFC 7515 §5.2 step 3, RFC 7519 §7.2 step 10, RFC 8725 §3.7)
// en:   - It must be a JSON object (an array or null is not allowed)
// en:   - Member names are matched by "exact match" (RFC 7515 §5.3, RFC 7519 §7.3)
// en:
// en: Go's encoding/json matches struct field names case-insensitively
// en: (for example, "ALG" goes into the Alg field). This disagrees with the matching rule of the specifications, so
// en: the data is first read into a map, and only the members that exactly match the name in the json tag are taken out.
// en: For duplicate member names, "the last one is used" (a treatment that RFC 7515 §4 allows).
func decodeJSONObject(data []byte, v any) error {
	if !utf8.Valid(data) {
		return errors.New("not valid UTF-8")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	if obj == nil { // "null" はエラーにならずに nil になるので明示的に弾く // en: "null" does not cause an error and becomes nil, so reject it explicitly
		return errors.New("not a JSON object")
	}
	return fillExact(obj, reflect.ValueOf(v).Elem())
}

// #endregion decode-exact

// fillExact は obj から、構造体 rv の json タグ名と完全一致するメンバーだけを読み込む。
// タグのないフィールドは無視し、タグのない埋め込み構造体はその中のフィールドを対象にする。
// en: fillExact reads from obj only the members that exactly match the json tag names of the struct rv.
// en: Fields without a tag are ignored, and for an embedded struct without a tag, the fields inside it are the targets.
func fillExact(obj map[string]json.RawMessage, rv reflect.Value) error {
	rt := rv.Type()
	for i := range rt.NumField() {
		f := rt.Field(i)
		tag, ok := f.Tag.Lookup("json")
		if !ok {
			if f.Anonymous && f.Type.Kind() == reflect.Struct {
				if err := fillExact(obj, rv.Field(i)); err != nil {
					return err
				}
			}
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" || !f.IsExported() {
			continue
		}
		raw, ok := obj[name]
		if !ok {
			continue
		}
		if err := json.Unmarshal(raw, rv.Field(i).Addr().Interface()); err != nil {
			return errors.New(name + ": " + err.Error())
		}
	}
	return nil
}
