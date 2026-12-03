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
package jose
