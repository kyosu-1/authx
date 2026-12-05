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
// en: Errors for a failure to verify the client data. They are separate so that tests and callers can tell them apart with errors.Is.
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
// en: CollectedClientData is the content of clientDataJSON (§5.8.1 dictionary CollectedClientData).
// en: It is assembled by the browser (the client), and the authenticator signs the SHA-256 hash of these bytes.
// en: This lets the RP verify afterward the origin and challenge that the browser saw.
type CollectedClientData struct {
	Type        string `json:"type"`        // "webauthn.create" か "webauthn.get" // en: "webauthn.create" or "webauthn.get"
	Challenge   string `json:"challenge"`   // RP が渡した challenge の base64url // en: base64url of the challenge the RP provided
	Origin      string `json:"origin"`      // 呼び出し元ページのオリジン（例: https://example.org） // en: origin of the calling page (for example https://example.org)
	CrossOrigin *bool  `json:"crossOrigin"` // 祖先と同一オリジンでない iframe から呼ばれたら true // en: true if called from an iframe that is not same-origin with its ancestors
	TopOrigin   string `json:"topOrigin"`   // crossOrigin のとき、最上位ページのオリジン // en: when crossOrigin, the origin of the top-level page
}

// ClientDataExpectations は RP が期待する値。
// en: ClientDataExpectations holds the values the RP expects.
type ClientDataExpectations struct {
	Type      string   // "webauthn.create" または "webauthn.get" // en: "webauthn.create" or "webauthn.get"
	Challenge []byte   // サーバー側に保存しておいた challenge（生のバイト列） // en: the challenge stored on the server side (raw bytes)
	Origins   []string // 受け入れるオリジンの完全なリスト（§13.4.9） // en: the complete list of accepted origins (§13.4.9)

	// AllowCrossOrigin は「他オリジンのページに iframe で埋め込まれた状態での実行」を RP が想定しているか。
	// 想定していないなら false のままにする。
	// en: AllowCrossOrigin is whether the RP expects execution "while embedded by iframe in a page of another origin".
	// en: If it does not expect that, leave it false.
	AllowCrossOrigin bool
	// TopOrigins は埋め込みを許す親ページのオリジン（AllowCrossOrigin が true のときだけ意味がある）。
	// en: TopOrigins are the origins of parent pages that are allowed to embed (meaningful only when AllowCrossOrigin is true).
	TopOrigins []string
}

// #endregion client-data

// #region verify-client-data
// verifyClientData は §7.1 の手順 5〜11（§7.2 では手順 8〜14）に相当する。
// en: verifyClientData corresponds to steps 5 to 11 of §7.1 (steps 8 to 14 in §7.2).
func verifyClientData(clientDataJSON []byte, want ClientDataExpectations) (*CollectedClientData, error) {
	// 手順 5: UTF-8 デコード。先頭の BOM は取り除く（手順 5 の Note）
	// en: Step 5: UTF-8 decode. Remove a leading BOM (the Note of step 5)
	text := bytes.TrimPrefix(clientDataJSON, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(text) {
		return nil, fmt.Errorf("%w: not valid UTF-8", ErrMalformedClientData)
	}
	// 手順 6: JSON として解析する
	// en: Step 6: parse as JSON
	var c CollectedClientData
	if err := json.Unmarshal(text, &c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedClientData, err)
	}

	// 手順 7: type の確認。登録の応答を認証に流用する、といった取り違えを防ぐ
	// en: Step 7: check type. This prevents mix-ups such as reusing a registration response for authentication
	if c.Type != want.Type {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrClientDataType, c.Type, want.Type)
	}

	// 手順 8: challenge が「このセレモニーのためにサーバーが発行した値」の base64url と一致するか。
	// これで、過去の応答の使い回し（リプレイ）を防ぐ（§13.4.3）
	// en: Step 8: check that challenge matches the base64url of "the value the server issued for this ceremony".
	// en: This prevents reuse of a past response (replay) (§13.4.3)
	wantChallenge := base64.RawURLEncoding.EncodeToString(want.Challenge)
	if len(want.Challenge) == 0 ||
		subtle.ConstantTimeCompare([]byte(c.Challenge), []byte(wantChallenge)) != 1 {
		return nil, ErrChallengeMismatch
	}

	// 手順 9: origin が RP の想定するものか。フィッシングサイト（別オリジン）での実行をここで弾く。
	// §13.4.9: 想定外の値を受け入れてはならない（MUST NOT）。単一オリジンのアプリなら完全一致にすべき（SHOULD）
	// en: Step 9: check that origin is one the RP expects. This is where execution on a phishing site (another origin) is rejected.
	// en: §13.4.9: values that are not expected MUST NOT be accepted. An app with a single origin SHOULD use an exact match
	if !slices.Contains(want.Origins, c.Origin) {
		return nil, fmt.Errorf("%w: %q", ErrOriginMismatch, c.Origin)
	}

	// 手順 10: crossOrigin が true なら、RP が iframe 埋め込みを想定しているか
	// en: Step 10: if crossOrigin is true, check that the RP expects iframe embedding
	if c.CrossOrigin != nil && *c.CrossOrigin && !want.AllowCrossOrigin {
		return nil, ErrCrossOrigin
	}

	// 手順 11: topOrigin があれば、埋め込みを想定しているか（11.1）、親ページのオリジンが想定どおりか（11.2）
	// en: Step 11: if there is a topOrigin, check that embedding is expected (11.1) and that the parent page's origin is as expected (11.2)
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
