package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// #region nonce
// NewNonce は認証リクエストに付ける nonce を生成する。
//
// nonce には推測されないだけの十分なエントロピーが必要（MUST、OIDC Core §3.1.2.1）。
// 暗号論的乱数 32 オクテット（256 ビット）を base64url エンコードする。
// 生成した値はログインを始めたブラウザのセッションに紐づけてサーバー側に保存し、
// ログイン試行ごとに作り直す（RFC 9700 §2.1.1: トランザクション固有で、
// 開始したユーザーエージェントに安全に紐づける）。
func NewNonce() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// #endregion nonce

// #region nonce-hash
// NonceFromCookieSecret は OIDC Core §15.5.2 が紹介している方法で nonce を作る。
//
// サーバー側にログイン試行の状態を保存しない構成では、乱数 secret を HttpOnly の
// セッション Cookie に入れ、そのハッシュを nonce として送る。ID トークンが返ってきたら、
// Cookie の secret から計算し直した値と ID トークンの nonce を比べる。
// Cookie を持たない第三者は、盗んだ ID トークンを別のブラウザで使えない。
func NonceFromCookieSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// #endregion nonce-hash
