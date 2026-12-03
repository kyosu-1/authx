package webauthn

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"
)

// クライアントデータの検証失敗を表すエラー。テストや呼び出し側で errors.Is で区別できるように分けている。
var (
	ErrClientDataType      = errors.New("webauthn: unexpected client data type")
	ErrChallengeMismatch   = errors.New("webauthn: challenge mismatch")
	ErrOriginMismatch      = errors.New("webauthn: unexpected origin")
	ErrCrossOrigin         = errors.New("webauthn: unexpected cross-origin ceremony")
	ErrTopOriginMismatch   = errors.New("webauthn: unexpected top origin")
	ErrMalformedClientData = errors.New("webauthn: malformed client data")
)

// #region client-data
// CollectedClientData は clientDataJSON の中身（§5.8.1 dictionary CollectedClientData）。
// ブラウザ（クライアント）が組み立て、認証器はこのバイト列の SHA-256 ハッシュに署名する。
// そのため、ブラウザが見た origin や challenge を RP が後から確かめられる。
type CollectedClientData struct {
	Type        string `json:"type"`        // "webauthn.create" か "webauthn.get"
	Challenge   string `json:"challenge"`   // RP が渡した challenge の base64url
	Origin      string `json:"origin"`      // 呼び出し元ページのオリジン（例: https://example.org）
	CrossOrigin *bool  `json:"crossOrigin"` // 祖先と同一オリジンでない iframe から呼ばれたら true
	TopOrigin   string `json:"topOrigin"`   // crossOrigin のとき、最上位ページのオリジン
}

// ClientDataExpectations は RP が期待する値。
type ClientDataExpectations struct {
	Type      string   // "webauthn.create" または "webauthn.get"
	Challenge []byte   // サーバー側に保存しておいた challenge（生のバイト列）
	Origins   []string // 受け入れるオリジンの完全なリスト（§13.4.9）

	// AllowCrossOrigin は「他オリジンのページに iframe で埋め込まれた状態での実行」を RP が想定しているか。
	// 想定していないなら false のままにする。
	AllowCrossOrigin bool
	// TopOrigins は埋め込みを許す親ページのオリジン（AllowCrossOrigin が true のときだけ意味がある）。
	TopOrigins []string
}

// #endregion client-data

// #region verify-client-data
// verifyClientData は §7.1 の手順 5〜11（§7.2 では手順 8〜14）に相当する。
func verifyClientData(clientDataJSON []byte, want ClientDataExpectations) (*CollectedClientData, error) {
	// 手順 5: UTF-8 デコード。先頭の BOM は取り除く（手順 5 の Note）
	text := bytes.TrimPrefix(clientDataJSON, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(text) {
		return nil, fmt.Errorf("%w: not valid UTF-8", ErrMalformedClientData)
	}
	// 手順 6: JSON として解析する
	var c CollectedClientData
	if err := json.Unmarshal(text, &c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedClientData, err)
	}

	// 手順 7: type の確認。登録の応答を認証に流用する、といった取り違えを防ぐ
	if c.Type != want.Type {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrClientDataType, c.Type, want.Type)
	}

	// 手順 8: challenge が「このセレモニーのためにサーバーが発行した値」の base64url と一致するか。
	// これで、過去の応答の使い回し（リプレイ）を防ぐ（§13.4.3）
	wantChallenge := base64.RawURLEncoding.EncodeToString(want.Challenge)
	if len(want.Challenge) == 0 ||
		subtle.ConstantTimeCompare([]byte(c.Challenge), []byte(wantChallenge)) != 1 {
		return nil, ErrChallengeMismatch
	}

	// 手順 9: origin が RP の想定するものか。フィッシングサイト（別オリジン）での実行をここで弾く。
	// §13.4.9: 想定外の値を受け入れてはならない（MUST NOT）。単一オリジンのアプリなら完全一致にすべき（SHOULD）
	if !slices.Contains(want.Origins, c.Origin) {
		return nil, fmt.Errorf("%w: %q", ErrOriginMismatch, c.Origin)
	}

	// 手順 10: crossOrigin が true なら、RP が iframe 埋め込みを想定しているか
	if c.CrossOrigin != nil && *c.CrossOrigin && !want.AllowCrossOrigin {
		return nil, ErrCrossOrigin
	}

	// 手順 11: topOrigin があれば、埋め込みを想定しているか（11.1）、親ページのオリジンが想定どおりか（11.2）
	if c.TopOrigin != "" {
		if !want.AllowCrossOrigin {
			return nil, ErrCrossOrigin
		}
		if !slices.Contains(want.TopOrigins, c.TopOrigin) {
			return nil, fmt.Errorf("%w: %q", ErrTopOriginMismatch, c.TopOrigin)
		}
	}
	return &c, nil
}

// #endregion verify-client-data
