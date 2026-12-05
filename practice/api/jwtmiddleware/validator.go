// Package jwtmiddleware は、github.com/lestrrat-go/jwx/v3 を使って、Go の HTTP API
// （OAuth 2.0 のリソースサーバー）を JWT アクセストークン（RFC 9068）で保護する例です。
//
// ライブラリが署名の検証や JWKS の取得を肩代わりしてくれる一方で、次の点は
// アプリ側が決めて設定しなければなりません。この例はそこを中心に示します。
//
//   - どの発行者（iss）の、どの宛先（aud）のトークンを受け入れるか
//   - どの署名アルゴリズムを受け入れるか
//   - typ が at+jwt であること（ID トークンなど別種の JWT を受け入れない）
//   - 知らない kid が来たときの JWKS の取り直しと、その頻度の制限
//   - エラー時の WWW-Authenticate ヘッダ（RFC 6750 §3）とスコープによる認可
//
// en: Package jwtmiddleware is an example of protecting a Go HTTP API (an OAuth 2.0 resource server)
// en: with JWT access tokens (RFC 9068), using github.com/lestrrat-go/jwx/v3.
// en:
// en: While the library takes care of signature verification and JWKS retrieval, the following points
// en: must be decided and configured by the application. This example focuses on them.
// en:
// en:   - which issuer (iss) and which audience (aud) of tokens to accept
// en:   - which signature algorithms to accept
// en:   - that typ is at+jwt (do not accept other kinds of JWT, such as ID tokens)
// en:   - re-fetching the JWKS when an unknown kid arrives, and limiting how often
// en:   - the WWW-Authenticate header on errors (RFC 6750 §3) and authorization by scope
package jwtmiddleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// #region config
// Config はリソースサーバーが「どのトークンを受け入れるか」の設定。
// en: Config is the setting for "which tokens the resource server accepts".
type Config struct {
	// Issuer は認可サーバーの issuer 識別子。認可サーバーのメタデータ（RFC 8414）の
	// "issuer" をそのまま設定する。iss クレームと完全一致で比較される（RFC 9068 §4）。
	// en: Issuer is the issuer identifier of the authorization server. Set the "issuer" from the
	// en: authorization server metadata (RFC 8414) as is. It is compared with the iss claim by exact match (RFC 9068 §4).
	Issuer string
	// JWKSURL は認可サーバーのメタデータの "jwks_uri"。トークンのヘッダ（jku など）からは決めない。
	// en: JWKSURL is the "jwks_uri" from the authorization server metadata. It is not taken from the token header (jku, etc.).
	JWKSURL string
	// Audience はこの API 自身の識別子。aud にこれが含まれるトークンだけを受け入れる。
	// en: Audience is the identifier of this API itself. Only tokens whose aud contains it are accepted.
	Audience string
	// Algorithms は受け入れる署名アルゴリズム。認可サーバーが実際に使うものだけに絞る。
	// en: Algorithms are the accepted signature algorithms. Narrow them to only what the authorization server actually uses.
	Algorithms []jwa.SignatureAlgorithm
	// Leeway は時計のずれの許容幅（RFC 9068 §4: 通常は数分以内）。
	// en: Leeway is the tolerance for clock skew (RFC 9068 §4: normally within a few minutes).
	Leeway time.Duration
	// MinRefreshInterval は「知らない kid」による JWKS の取り直しの最小間隔。
	// en: MinRefreshInterval is the minimum interval between JWKS re-fetches caused by an "unknown kid".
	MinRefreshInterval time.Duration
	// HTTPClient は JWKS の取得に使うクライアント。nil なら jwx の既定（タイムアウト付き）。
	// en: HTTPClient is the client used to fetch the JWKS. If nil, the jwx default (with a timeout) is used.
	HTTPClient *http.Client
	// Clock は現在時刻（テスト用）。nil なら time.Now。
	// en: Clock is the current time (for tests). If nil, time.Now is used.
	Clock func() time.Time
}

// #endregion config

// AccessToken は検証済みのアクセストークンから取り出した情報。
// en: AccessToken is the information extracted from a validated access token.
type AccessToken struct {
	Subject  string
	ClientID string
	Scopes   []string
	Expiry   time.Time
	Token    jwt.Token // その他のクレームが必要なときに使う // en: Use this when other claims are needed
}

// HasScope はスコープを持っているかを返す（大文字小文字を区別、RFC 6749 §3.3）。
// en: HasScope reports whether the token has the scope (case-sensitive, RFC 6749 §3.3).
func (t *AccessToken) HasScope(s string) bool { return slices.Contains(t.Scopes, s) }

// Validator は JWT アクセストークンを検証する。複数のリクエストから同時に使ってよい。
// en: Validator validates JWT access tokens. It is safe for concurrent use by multiple requests.
type Validator struct {
	cfg   Config
	keys  *keyProvider
	clock jwt.Clock
}

// #region new-validator
// NewValidator は JWKS のキャッシュを用意し、最初の取得を済ませてから Validator を返す。
// ctx がキャンセルされると、JWKS を定期的に取り直すバックグラウンド処理も止まる。
// en: NewValidator prepares the JWKS cache, completes the first fetch, and then returns a Validator.
// en: When ctx is canceled, the background process that periodically re-fetches the JWKS also stops.
func NewValidator(ctx context.Context, cfg Config) (*Validator, error) {
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.JWKSURL == "" || len(cfg.Algorithms) == 0 {
		return nil, errors.New("jwtmiddleware: Issuer, Audience, JWKSURL and Algorithms are required")
	}
	for _, alg := range cfg.Algorithms {
		// none と HMAC（共通鍵）は、公開鍵の JWKS で検証する API では使わない
		// en: none and HMAC (shared key) are not used by an API that validates with a public-key JWKS
		if alg == jwa.NoSignature() || alg.IsSymmetric() {
			return nil, fmt.Errorf("jwtmiddleware: algorithm %q must not be allowed", alg)
		}
	}
	if cfg.MinRefreshInterval == 0 {
		cfg.MinRefreshInterval = time.Minute
	}
	now := time.Now
	if cfg.Clock != nil {
		now = cfg.Clock
	}

	cache, err := jwk.NewCache(ctx, httprc.NewClient())
	if err != nil {
		return nil, err
	}
	opts := []jwk.RegisterOption{
		// 定期的な取り直しの間隔。Cache-Control の max-age を尊重しつつ、
		// 15 分〜24 時間の範囲に収める（削除された鍵をいつまでも信用しないため）
		// en: The interval of periodic re-fetching. Respect the Cache-Control max-age while
		// en: keeping it within the range of 15 minutes to 24 hours (so that a deleted key is not trusted forever)
		jwk.WithMinInterval(15 * time.Minute),
		jwk.WithMaxInterval(24 * time.Hour),
		// 理解できない鍵が 1 つあっても JWKS 全体を捨てない（RFC 7517 §5 は無視を推奨）
		// en: Do not discard the whole JWKS because of a single key that cannot be understood (RFC 7517 §5 recommends ignoring it)
		jwk.WithStrictKeySetParsing(false),
	}
	if cfg.HTTPClient != nil {
		opts = append(opts, jwk.WithHTTPClient(cfg.HTTPClient))
	}
	// 最初の取得が終わるまで待つ（失敗したらエラー）
	// en: Wait until the first fetch finishes (an error if it fails)
	if err := cache.Register(ctx, cfg.JWKSURL, opts...); err != nil {
		return nil, fmt.Errorf("jwtmiddleware: fetching JWKS: %w", err)
	}

	return &Validator{
		cfg:   cfg,
		clock: jwt.ClockFunc(now),
		keys: &keyProvider{
			cache:      cache,
			url:        cfg.JWKSURL,
			allowed:    cfg.Algorithms,
			minRefresh: cfg.MinRefreshInterval,
			now:        now,
		},
	}, nil
}

// #endregion new-validator

// #region validate
// Validate は RFC 9068 §4 の手順でアクセストークンを検証する。
// en: Validate validates an access token following the procedure of RFC 9068 §4.
func (v *Validator) Validate(ctx context.Context, token string) (*AccessToken, error) {
	// 1. typ を確認する。ヘッダは署名の検証前だが、ここで見るのは「受け入れない理由」だけ。
	//    at+jwt でなければ、ID トークンなど別の用途の JWT なので拒否する（RFC 9068 §4）。
	// en: 1. Check typ. The header is read before signature verification, but here we look only for a "reason to reject".
	// en:    If it is not at+jwt, it is a JWT for another purpose such as an ID token, so reject it (RFC 9068 §4).
	msg, err := jws.ParseString(token, jws.WithCompact())
	if err != nil {
		return nil, fmt.Errorf("malformed token: %w", err)
	}
	typ, _ := msg.Signatures()[0].ProtectedHeaders().Type()
	if !isAccessTokenType(typ) {
		return nil, fmt.Errorf("typ %q is not an access token", typ)
	}

	// 2. 署名（鍵は keyProvider が選ぶ）と、iss・aud・exp を検証する。
	// en: 2. Verify the signature (keyProvider chooses the key), and iss, aud, and exp.
	tok, err := jwt.ParseString(token,
		jwt.WithKeyProvider(v.keys),
		jwt.WithContext(ctx),
		jwt.WithIssuer(v.cfg.Issuer),     // 完全一致（RFC 9068 §4） // en: exact match (RFC 9068 §4)
		jwt.WithAudience(v.cfg.Audience), // aud に自分が含まれる（RFC 9068 §4） // en: aud contains this API (RFC 9068 §4)
		jwt.WithAcceptableSkew(v.cfg.Leeway),
		jwt.WithClock(v.clock),
		// jwx は exp が「ない」トークンを期限切れとして扱わない。必須にしておく。
		// 残りは RFC 9068 §2.2 で REQUIRED のクレーム（RFC 9701 §8.1 も存在確認を求めている）。
		// en: jwx does not treat a token without exp as expired. Make it required.
		// en: The rest are the claims that are REQUIRED by RFC 9068 §2.2 (RFC 9701 §8.1 also requires checking that they exist).
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithRequiredClaim(jwt.SubjectKey),
		jwt.WithRequiredClaim(jwt.IssuedAtKey),
		jwt.WithRequiredClaim(jwt.JwtIDKey),
		jwt.WithRequiredClaim("client_id"),
	)
	if err != nil {
		return nil, err
	}

	// 3. 認可の判断に使う値を取り出す。
	// en: 3. Extract the values used for authorization decisions.
	at := &AccessToken{Token: tok}
	at.Subject, _ = tok.Subject()
	at.Expiry, _ = tok.Expiration()
	if err := tok.Get("client_id", &at.ClientID); err != nil || at.ClientID == "" {
		return nil, errors.New("client_id must be a non-empty string")
	}
	var scope string
	if tok.Has("scope") {
		if err := tok.Get("scope", &scope); err != nil {
			return nil, errors.New("scope must be a string")
		}
	}
	at.Scopes = strings.Fields(scope) // スペース区切り（RFC 8693 §4.2） // en: space-separated (RFC 8693 §4.2)
	return at, nil
}

// isAccessTokenType は typ が "at+jwt" か "application/at+jwt" かを判定する。
// メディアタイプは大文字小文字を区別しない（RFC 7515 §4.1.9）。
// en: isAccessTokenType reports whether typ is "at+jwt" or "application/at+jwt".
// en: Media types are case-insensitive (RFC 7515 §4.1.9).
func isAccessTokenType(typ string) bool {
	t := strings.ToLower(typ)
	return t == "at+jwt" || t == "application/at+jwt"
}

// #endregion validate

// #region key-provider
// keyProvider は jws.KeyProvider の実装。トークンのヘッダの alg と kid から、
// 検証に使う (アルゴリズム, 鍵) の組を選ぶ。
// en: keyProvider is an implementation of jws.KeyProvider. From the alg and kid in the token header,
// en: it chooses the (algorithm, key) pair to use for verification.
type keyProvider struct {
	cache      *jwk.Cache
	url        string
	allowed    []jwa.SignatureAlgorithm
	minRefresh time.Duration
	now        func() time.Time

	mu          sync.Mutex
	lastRefresh time.Time
}

func (p *keyProvider) FetchKeys(ctx context.Context, sink jws.KeySink, sig *jws.Signature, _ *jws.Message) error {
	hdr := sig.ProtectedHeaders()

	// alg は検証側が許可したものだけ（RFC 8725 §3.1）。none や HS256 はここで止まる
	// en: Only algorithms allowed by the verifier are used for alg (RFC 8725 §3.1). none and HS256 stop here
	alg, ok := hdr.Algorithm()
	if !ok || !slices.Contains(p.allowed, alg) {
		return fmt.Errorf("algorithm %q is not allowed", alg)
	}
	// 鍵は設定した jwks_uri の JWKS からだけ探す。jku / x5u / jwk ヘッダは見ない（RFC 8725 §3.10）
	// en: Keys are looked up only in the JWKS at the configured jwks_uri. The jku / x5u / jwk headers are not used (RFC 8725 §3.10)
	kid, ok := hdr.KeyID()
	if !ok {
		return errors.New(`token has no "kid"`)
	}
	key, err := p.lookup(ctx, kid)
	if err != nil {
		return err
	}
	if err := checkKey(key, alg, p.allowed); err != nil {
		return err
	}
	sink.Key(alg, key)
	return nil
}

// lookup は kid の鍵を探す。見つからなければ、鍵のローテーションに備えて JWKS を
// 取り直す。ただし取り直しは minRefresh に 1 回まで（デタラメな kid による DoS 対策）。
// en: lookup finds the key for kid. If it is not found, re-fetch the JWKS in case of key rotation.
// en: However, re-fetching is limited to once per minRefresh (a defense against DoS with random kids).
func (p *keyProvider) lookup(ctx context.Context, kid string) (jwk.Key, error) {
	set, err := p.cache.Lookup(ctx, p.url)
	if err != nil {
		return nil, err
	}
	if key, ok := set.LookupKeyID(kid); ok {
		return key, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	// ロックを待つあいだに、ほかのリクエストが取り直しを済ませているかもしれない
	// en: While waiting for the lock, another request may have already finished the re-fetch
	if set, err = p.cache.Lookup(ctx, p.url); err == nil {
		if key, ok := set.LookupKeyID(kid); ok {
			return key, nil
		}
	}
	if now := p.now(); now.Sub(p.lastRefresh) >= p.minRefresh {
		p.lastRefresh = now
		if set, err = p.cache.Refresh(ctx, p.url); err != nil {
			return nil, fmt.Errorf("refreshing JWKS: %w", err)
		}
		if key, ok := set.LookupKeyID(kid); ok {
			return key, nil
		}
	}
	return nil, fmt.Errorf("no key for kid %q", kid)
}

// checkKey は、鍵がそのアルゴリズムで署名の検証に使ってよいものかを確かめる。
// en: checkKey checks whether the key may be used to verify signatures with that algorithm.
func checkKey(key jwk.Key, alg jwa.SignatureAlgorithm, allowed []jwa.SignatureAlgorithm) error {
	if use, _ := key.KeyUsage(); use != "" && use != "sig" { // 暗号化用の鍵は使わない（RFC 7517 §4.2） // en: do not use encryption keys (RFC 7517 §4.2)
		return fmt.Errorf("key is for %q, not for signatures", use)
	}
	// JWK に alg があれば、それ以外のアルゴリズムでは使わない（1 鍵 1 アルゴリズム、RFC 8725 §3.1）
	// en: If the JWK has alg, do not use it with any other algorithm (one key, one algorithm; RFC 8725 §3.1)
	ka, hasAlg := key.Algorithm()
	if hasAlg && ka.String() != alg.String() {
		return fmt.Errorf("key is for %q, token says %q", ka, alg)
	}
	switch alg {
	case jwa.RS256(), jwa.PS256():
		// alg のない RSA 鍵は RS256 にも PS256 にも使えてしまう。両方を許可しているときは使わない
		// en: An RSA key without alg can be used for both RS256 and PS256. Do not use it when both are allowed
		if !hasAlg && slices.Contains(allowed, jwa.RS256()) && slices.Contains(allowed, jwa.PS256()) {
			return fmt.Errorf("RSA key without \"alg\" is ambiguous when both RS256 and PS256 are allowed")
		}
		if key.KeyType() == jwa.RSA() {
			return nil
		}
	case jwa.ES256():
		if k, ok := key.(jwk.ECDSAPublicKey); ok {
			if crv, _ := k.Crv(); crv == jwa.P256() {
				return nil
			}
		}
	case jwa.EdDSAEd25519(), jwa.EdDSA():
		if k, ok := key.(jwk.OKPPublicKey); ok {
			if crv, _ := k.Crv(); crv == jwa.Ed25519() {
				return nil
			}
		}
	}
	return fmt.Errorf("key type %q cannot be used with %q", key.KeyType(), alg)
}

// #endregion key-provider
