// Package oauth は、OAuth 2.0 の主要な処理を仕様の手順どおりに書いた学習用実装です。
//
// クライアント側:
//   - 認可コードフロー + PKCE（RFC 6749 §4.1, RFC 7636）。state と iss の検証（RFC 9700 §2.1, RFC 9207 §2.4）を含む
//   - トークンエンドポイントへのリクエストと client_secret_basic の組み立て（RFC 6749 §2.3.1, §5）
//   - リフレッシュトークンによる更新と、返ってきた新しいリフレッシュトークンへの置き換え（RFC 6749 §6）
//   - トークンの取り消し（RFC 7009）
//   - private_key_jwt のクライアント認証 JWT（RFC 7521 / RFC 7523、RFC 10070 による aud の変更）
//
// 認可サーバー側:
//   - PKCE の検証と PKCE ダウングレード攻撃への対策（RFC 7636 §4.6, RFC 9700 §4.8.2）
//   - リフレッシュトークンのローテーションと再利用の検知（RFC 9700 §4.14.2, RFC 10017 §6.3.2.3）
//   - クライアント認証 JWT の検証（RFC 7523 §3, RFC 10070 §4）
//
// リソースサーバー側:
//   - Authorization ヘッダーからの Bearer トークンの取り出しと、WWW-Authenticate によるエラー応答（RFC 6750 §2.1, §3）
//
// # 本番で使わないでください
//
// このパッケージは「仕様の各手順がコードのどこに対応するか」を示すためのものです。
// 本番環境では golang.org/x/oauth2 などの保守されたライブラリを使ってください
// （使い方の例は practice/oauth にあります）。
// en: Package oauth is a learning implementation of the main OAuth 2.0 processing, written to follow the steps of the specifications.
// en:
// en: Client side:
// en:   - Authorization code flow + PKCE (RFC 6749 §4.1, RFC 7636). Includes validation of state and iss (RFC 9700 §2.1, RFC 9207 §2.4)
// en:   - Requests to the token endpoint and building client_secret_basic (RFC 6749 §2.3.1, §5)
// en:   - Refreshing with a refresh token, and replacing it with the new refresh token that is returned (RFC 6749 §6)
// en:   - Token revocation (RFC 7009)
// en:   - Client authentication JWT for private_key_jwt (RFC 7521 / RFC 7523, with the aud change by RFC 10070)
// en:
// en: Authorization server side:
// en:   - PKCE verification and defense against PKCE downgrade attacks (RFC 7636 §4.6, RFC 9700 §4.8.2)
// en:   - Refresh token rotation and reuse detection (RFC 9700 §4.14.2, RFC 10017 §6.3.2.3)
// en:   - Validation of the client authentication JWT (RFC 7523 §3, RFC 10070 §4)
// en:
// en: Resource server side:
// en:   - Extracting the Bearer token from the Authorization header, and error responses via WWW-Authenticate (RFC 6750 §2.1, §3)
// en:
// en: # Do not use in production
// en:
// en: This package is meant to show "which part of the code corresponds to each step of the specifications".
// en: In production, use a maintained library such as golang.org/x/oauth2
// en: (an example of usage is in practice/oauth).
package oauth
