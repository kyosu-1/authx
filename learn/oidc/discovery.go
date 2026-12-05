package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kyosu-1/authx/learn/jose"
)

// #region metadata
// ProviderMetadata は OP のメタデータ（OIDC Discovery §3）のうち、RP がよく使うもの。
// en: ProviderMetadata holds the OP metadata (OIDC Discovery §3) that an RP commonly uses.
type ProviderMetadata struct {
	Issuer                           string   `json:"issuer"`                                // 必須 // en: REQUIRED
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`                // 必須 // en: REQUIRED
	TokenEndpoint                    string   `json:"token_endpoint"`                        // Implicit Flow だけの OP 以外は必須 // en: REQUIRED unless the OP supports only the Implicit Flow
	UserinfoEndpoint                 string   `json:"userinfo_endpoint,omitempty"`           // 推奨 // en: RECOMMENDED
	JWKSURI                          string   `json:"jwks_uri"`                              // 必須 // en: REQUIRED
	RegistrationEndpoint             string   `json:"registration_endpoint,omitempty"`       // 推奨 // en: RECOMMENDED
	ScopesSupported                  []string `json:"scopes_supported,omitempty"`            // 推奨 // en: RECOMMENDED
	ResponseTypesSupported           []string `json:"response_types_supported"`              // 必須 // en: REQUIRED
	SubjectTypesSupported            []string `json:"subject_types_supported"`               // 必須 // en: REQUIRED
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"` // 必須。RS256 を含む // en: REQUIRED. Includes RS256
	TokenEndpointAuthMethods         []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ClaimsSupported                  []string `json:"claims_supported,omitempty"`
	// 以下は別の仕様で定義されたメタデータ
	// en: The following metadata is defined in other specifications.
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"` // RFC 8414（PKCE 対応の確認に使う） // en: RFC 8414 (used to check PKCE support)
	EndSessionEndpoint            string   `json:"end_session_endpoint,omitempty"`             // RP-Initiated Logout 1.0
}

// #endregion metadata

var (
	ErrIssuerMismatch  = errors.New("oidc: issuer in the provider metadata does not match")
	ErrInvalidIssuer   = errors.New("oidc: invalid issuer identifier")
	ErrInvalidMetadata = errors.New("oidc: invalid provider metadata")
)

// #region discover
// Discover は OP のメタデータを取得し、OIDC Discovery §4.3 の検証を行う。
//
// issuer には、RP が「この OP を使う」と事前に決めた issuer 識別子を渡す。
// レスポンスの中身から issuer を決めてはいけない。
// en: Discover fetches the OP metadata and performs the OIDC Discovery §4.3 validation.
// en:
// en: Pass the issuer identifier the RP decided in advance to use for this OP as issuer.
// en: The issuer MUST NOT be derived from the contents of the response.
func Discover(ctx context.Context, hc *http.Client, issuer string) (*ProviderMetadata, error) {
	if err := validateIssuer(issuer); err != nil {
		return nil, err
	}
	// issuer に "/.well-known/openid-configuration" を連結する（§4）。
	// issuer にパスがある場合、末尾の "/" は取り除いてから連結する（MUST、§4.1）。
	// en: Append "/.well-known/openid-configuration" to the issuer (§4).
	// en: If the issuer has a path, remove the trailing "/" before appending (MUST, §4.1).
	wellKnown := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil) // GET で取得する（MUST、§4.1） // en: fetch with GET (MUST, §4.1)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if hc == nil {
		hc = http.DefaultClient
	}
	// TLS のサーバー証明書の検証は http.Client が行う（MUST、§7.2）。
	// InsecureSkipVerify を有効にしたクライアントを渡してはいけない。
	// en: The http.Client verifies the TLS server certificate (MUST, §7.2).
	// en: A client with InsecureSkipVerify enabled MUST NOT be passed.
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	// 成功レスポンスは 200 OK と application/json（MUST、§4.2）
	// en: A successful response is 200 OK with application/json (MUST, §4.2).
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d", ErrInvalidMetadata, resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" {
		return nil, fmt.Errorf("%w: content type %q", ErrInvalidMetadata, mt)
	}
	var md ProviderMetadata
	if err := json.Unmarshal(body, &md); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMetadata, err)
	}

	// レスポンスの issuer は、取得に使った issuer と完全に一致しなければならない（MUST、§4.3）。
	// 一致しなければ、このメタデータは一切使ってはいけない。
	// en: The issuer in the response MUST exactly match the issuer used to fetch it (MUST, §4.3).
	// en: If they do not match, this metadata MUST NOT be used at all.
	if md.Issuer != issuer {
		return nil, fmt.Errorf("%w: requested %q, got %q", ErrIssuerMismatch, issuer, md.Issuer)
	}
	if err := md.validate(); err != nil {
		return nil, err
	}
	return &md, nil
}

// #endregion discover

// validateIssuer は issuer 識別子の形式を確認する（OIDC Core §1.2、Discovery §3）:
// https スキームの URL で、ホストを含み、クエリとフラグメントを含まない。
// en: validateIssuer checks the format of an issuer identifier (OIDC Core §1.2, Discovery §3):
// en: it is an https URL that has a host and contains no query or fragment.
func validateIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidIssuer, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(issuer, "#") {
		return fmt.Errorf("%w: %q", ErrInvalidIssuer, issuer)
	}
	return nil
}

// validate は RP が使う必須メタデータがそろっているかを確認する（Discovery §3）。
// en: validate checks that the required metadata used by the RP is present (Discovery §3).
func (md *ProviderMetadata) validate() error {
	required := map[string]string{
		"authorization_endpoint": md.AuthorizationEndpoint,
		"token_endpoint":         md.TokenEndpoint, // このパッケージは認可コードフロー専用 // en: this package supports only the Authorization Code Flow
		"jwks_uri":               md.JWKSURI,
	}
	for name, v := range required {
		if v == "" {
			return fmt.Errorf("%w: missing %s", ErrInvalidMetadata, name)
		}
		if u, err := url.Parse(v); err != nil || u.Scheme != "https" { // https でなければならない（MUST） // en: MUST be https
			return fmt.Errorf("%w: %s must be an https URL", ErrInvalidMetadata, name)
		}
	}
	if md.UserinfoEndpoint != "" {
		if u, err := url.Parse(md.UserinfoEndpoint); err != nil || u.Scheme != "https" {
			return fmt.Errorf("%w: userinfo_endpoint must be an https URL", ErrInvalidMetadata)
		}
	}
	if len(md.ResponseTypesSupported) == 0 || len(md.SubjectTypesSupported) == 0 ||
		len(md.IDTokenSigningAlgValuesSupported) == 0 {
		return fmt.Errorf("%w: missing required metadata", ErrInvalidMetadata)
	}
	return nil
}

// #region remote-keyset
// NewRemoteKeySet は、jwks_uri から OP の公開鍵を取得してキャッシュする KeySet を作る。
//
// 鍵のローテーション（OIDC Core §10.1.1）: OP は新しい鍵を JWK Set に追加し、
// 署名に使い始めると JWS ヘッダの kid でそれを知らせる。RP は「知らない kid」を
// 見たら jwks_uri から鍵を取り直す。キャッシュと取り直しの判断は
// learn/jose の KeySetCache に任せ、ここでは「どこから取るか」だけを決める。
// en: NewRemoteKeySet creates a KeySet that fetches the OP's public keys from jwks_uri and caches them.
// en:
// en: Key rotation (OIDC Core §10.1.1): the OP adds a new key to the JWK Set and, once it starts
// en: signing with it, announces it through the kid in the JWS header. When the RP sees an
// en: unknown kid, it re-fetches the keys from jwks_uri. The caching and re-fetch decisions are
// en: left to KeySetCache in learn/jose; this function decides only where to fetch from.
func NewRemoteKeySet(jwksURI string, hc *http.Client) *jose.KeySetCache {
	return &jose.KeySetCache{
		Fetch:              func(ctx context.Context) (*jose.JWKSet, error) { return fetchJWKS(ctx, hc, jwksURI) },
		MaxAge:             time.Hour,   // 知っている kid でも、1 時間たったら取り直す // en: re-fetch after 1 hour even for a known kid
		MinRefreshInterval: time.Minute, // 知らない kid による取り直しは 1 分に 1 回まで // en: re-fetch triggered by an unknown kid at most once per minute
	}
}

// fetchJWKS は jwks_uri から JWK Set を取得する。
// en: fetchJWKS fetches the JWK Set from jwks_uri.
func fetchJWKS(ctx context.Context, hc *http.Client, jwksURI string) (*jose.JWKSet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: jwks_uri returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	// 秘密鍵を含む鍵や解釈できない鍵は learn/jose が除外する
	// en: learn/jose drops keys that contain private key material and keys it cannot interpret
	return jose.ParseJWKSet(body)
}

// #endregion remote-keyset

// #region new-validator
// NewValidator は Discovery の結果から ID トークンの検証器を作る。
//
// 受け入れる署名アルゴリズムは、OP が id_token_signing_alg_values_supported で
// 宣言したもののうち、この実装が非対称鍵で検証できるものに限る。
// "none" や HS256 を宣言している OP でも、それらは受け入れない。
// en: NewValidator creates an ID Token validator from the result of Discovery.
// en:
// en: The accepted signature algorithms are limited to those the OP declared in
// en: id_token_signing_alg_values_supported that this implementation can verify with an
// en: asymmetric key. Even if the OP declares "none" or HS256, they are not accepted.
func NewValidator(md *ProviderMetadata, hc *http.Client, clientID string) *Validator {
	var algs []string
	for _, a := range md.IDTokenSigningAlgValuesSupported {
		switch a {
		case "RS256", "PS256", "ES256", "EdDSA", "Ed25519":
			algs = append(algs, a)
		}
	}
	return &Validator{
		Issuer:         md.Issuer, // Discovery §4.3 で検証済みの値 // en: value already validated in Discovery §4.3
		ClientID:       clientID,
		Keys:           NewRemoteKeySet(md.JWKSURI, hc),
		AllowedAlgs:    algs,
		Leeway:         time.Minute,
		MaxIssuedAtAge: 10 * time.Minute,
	}
}

// #endregion new-validator
