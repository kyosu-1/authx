// Package webauthn は、WebAuthn Level 3（W3C 勧告）の Relying Party 側の検証手順
// （§7.1 Registering a New Credential / §7.2 Verifying an Authentication Assertion）を、
// 仕様の手順番号どおりに標準ライブラリだけで書いた学習用実装です。
//
// 含まれるもの:
//
//   - CBOR（RFC 8949）の最小限のデコーダ。attestationObject と COSE_Key を読むのに必要な範囲だけ
//   - authenticator data（§6.1）と attested credential data（§6.5.1）の解析
//   - COSE_Key（RFC 9052 §7 / RFC 9053 §7）から Go の公開鍵への変換と署名検証
//     （ES256 / ES384 / ES512 / RS256 / EdDSA(Ed25519)。RFC 9864 の Ed25519(-19) も受け付ける）
//   - clientDataJSON（§5.8.1）の検証
//   - アテステーション形式 "none"（§8.7）と "packed"（§8.2）の検証
//   - 登録（§7.1）と認証（§7.2）の検証
//
// テストは仕様 §16 Test Vectors の値をそのまま使っています（testdata/ を参照）。
//
// # 本番で使わないでください
//
// このパッケージは「仕様の各手順がコードのどこに対応するか」を示すためのものです。
// 本番環境では github.com/go-webauthn/webauthn などの保守されたライブラリを使ってください
// （使い方の例は practice/webauthn にあります）。
package webauthn
