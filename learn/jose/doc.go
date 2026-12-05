// Package jose は、JWS（RFC 7515）・JWK（RFC 7517）・JWA（RFC 7518）・JWT（RFC 7519）の
// 署名検証とクレーム検証を、仕様と JWT BCP（RFC 8725）の手順どおりに書いた学習用実装です。
//
// 対応する範囲は「受け取った JWT を検証する側」に絞っています。
//
//   - JWS Compact Serialization の解析と署名検証
//   - アルゴリズム: RS256 / PS256 / ES256 / EdDSA（Ed25519）
//   - JWK / JWK Set（公開鍵のみ）
//   - JWT の登録済みクレーム（iss / sub / aud / exp / nbf / iat）の検証
//
// # 本番で使わないでください
//
// このパッケージは仕様の各手順がコードのどこに対応するかを示すためのものです。
// 本番環境では github.com/go-jose/go-jose や github.com/lestrrat-go/jwx などの
// 保守されたライブラリを使ってください。
// en: Package jose is a learning implementation that verifies signatures and validates claims for
// en: JWS (RFC 7515), JWK (RFC 7517), JWA (RFC 7518), and JWT (RFC 7519), written to follow the steps
// en: of the specifications and the JWT BCP (RFC 8725).
// en:
// en: It covers only the side that verifies a JWT it has received.
// en:
// en:   - Parsing and signature verification of JWS Compact Serialization
// en:   - Algorithms: RS256 / PS256 / ES256 / EdDSA (Ed25519)
// en:   - JWK / JWK Set (public keys only)
// en:   - Validation of the registered JWT claims (iss / sub / aud / exp / nbf / iat)
// en:
// en: # Do not use this in production
// en:
// en: This package exists to show where each step of the specifications lives in code.
// en: In production, use a maintained library such as github.com/go-jose/go-jose or
// en: github.com/lestrrat-go/jwx.
package jose
