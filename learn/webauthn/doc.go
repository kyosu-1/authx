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
// en: Package webauthn is a learning implementation of the Relying Party side of the verification
// en: procedures in WebAuthn Level 3 (W3C Recommendation) (§7.1 Registering a New Credential /
// en: §7.2 Verifying an Authentication Assertion), written with only the standard library and
// en: following the step numbers of the specification.
// en:
// en: It contains:
// en:
// en:   - A minimal CBOR (RFC 8949) decoder, covering only what is needed to read attestationObject and COSE_Key
// en:   - Parsing of authenticator data (§6.1) and attested credential data (§6.5.1)
// en:   - Conversion of COSE_Key (RFC 9052 §7 / RFC 9053 §7) to Go public keys, and signature verification
// en:     (ES256 / ES384 / ES512 / RS256 / EdDSA(Ed25519). Ed25519(-19) from RFC 9864 is also accepted)
// en:   - Verification of clientDataJSON (§5.8.1)
// en:   - Verification of the attestation statement formats "none" (§8.7) and "packed" (§8.2)
// en:   - Verification of registration (§7.1) and authentication (§7.2)
// en:
// en: The tests use the values of the specification's §16 Test Vectors as they are (see testdata/).
// en:
// en: # Do not use this in production
// en:
// en: This package exists to show where each step of the specification corresponds to in code.
// en: In production, use a maintained library such as github.com/go-webauthn/webauthn
// en: (an example of how to use it is in practice/webauthn).
package webauthn
