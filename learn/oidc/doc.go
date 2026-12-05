// Package oidc は、OpenID Connect の Relying Party（RP、ログインに OP を使う側）が行う処理を、
// OpenID Connect Core 1.0 / Discovery 1.0（いずれも errata set 2）の手順どおりに書いた学習用実装です。
//
// 対応する範囲:
//
//   - ID トークンの検証（OIDC Core §3.1.3.7）。署名検証は learn/jose を使う
//   - nonce の生成（OIDC Core §3.1.2.1, §15.5.2）
//   - OP メタデータの取得と issuer の検証（OIDC Discovery §4, §4.3）
//   - jwks_uri からの公開鍵の取得とキャッシュ、鍵のローテーションへの追従（OIDC Core §10.1.1）
//
// 暗号化された ID トークン（JWE）、HS256 などの MAC による署名、Implicit / Hybrid フローは扱いません。
//
// # 本番で使わないでください
//
// このパッケージは仕様の各手順がコードのどこに対応するかを示すためのものです。
// 本番環境では github.com/coreos/go-oidc などの保守されたライブラリを使ってください
// （使い方の例は practice/oidc にあります）。
// en: Package oidc is a learning implementation of the processing performed by an OpenID Connect
// en: Relying Party (RP, the side that uses an OP for login), written to follow the steps of
// en: OpenID Connect Core 1.0 and Discovery 1.0 (both errata set 2).
// en:
// en: Scope:
// en:
// en:  - ID Token validation (OIDC Core §3.1.3.7). Signature verification uses learn/jose
// en:  - Nonce generation (OIDC Core §3.1.2.1, §15.5.2)
// en:  - Fetching OP metadata and validating the issuer (OIDC Discovery §4, §4.3)
// en:  - Fetching and caching public keys from jwks_uri, and following key rotation (OIDC Core §10.1.1)
// en:
// en: Encrypted ID Tokens (JWE), MAC-based signatures such as HS256, and the Implicit / Hybrid flows
// en: are not handled.
// en:
// en: # Do not use this in production
// en:
// en: This package exists to show where each step of the specifications maps to in code.
// en: In production, use a maintained library such as github.com/coreos/go-oidc
// en: (see practice/oidc for a usage example).
package oidc
