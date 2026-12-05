package jose

import (
	"context"
	"errors"
	"sync"
	"time"
)

// FetchFunc は発行者の JWK Set を取得する関数。本物の実装では、認可サーバーの
// メタデータ（RFC 8414）の jwks_uri から HTTPS で取得する。
// en: FetchFunc is a function that fetches the issuer's JWK Set. A real implementation fetches it over HTTPS
// en: from the jwks_uri in the authorization server metadata (RFC 8414).
type FetchFunc func(ctx context.Context) (*JWKSet, error)

// #region key-cache
// KeySetCache は検証側から見た「鍵のローテーション」への対応をまとめたもの。
//
//   - JWK Set は毎回取りに行かず、MaxAge のあいだキャッシュする
//   - 知らない kid のトークンが来たら、発行者が鍵を追加した可能性があるので取り直す
//   - ただし取得の試行は MinRefreshInterval に 1 回まで。デタラメな kid を大量に送られても、
//     発行者の jwks_uri に問い合わせが殺到しないようにする
//   - 取得に失敗したら、手元にある前回の JWK Set を使い続ける
//
// en: KeySetCache collects what the verifier does to cope with key rotation.
// en:
// en:   - Do not fetch the JWK Set every time. Cache it for MaxAge
// en:   - If a token with an unknown kid arrives, the issuer may have added a key, so fetch it again
// en:   - However, attempt a fetch at most once per MinRefreshInterval. This keeps the issuer's jwks_uri
// en:     from being flooded with requests even if a large number of random kids are sent
// en:   - If a fetch fails, keep using the previous JWK Set that is on hand
type KeySetCache struct {
	Fetch              FetchFunc
	MaxAge             time.Duration // 例: 1 時間 // en: e.g. 1 hour
	MinRefreshInterval time.Duration // 例: 1 分 // en: e.g. 1 minute
	Now                func() time.Time

	mu          sync.Mutex // 取得中は他の呼び出しを待たせる（同時に何本も取りに行かない） // en: other calls wait during a fetch (do not start many fetches at once)
	set         *JWKSet
	fetchedAt   time.Time // 最後に取得に成功した時刻 // en: the time of the last successful fetch
	lastAttempt time.Time // 最後に取得を試みた時刻 // en: the time of the last attempted fetch
}

// KeySet は kid の鍵を含む（と期待できる）JWK Set を返す。
// 返した JWK Set に kid の鍵がなければ、署名の検証は ErrNoMatchingKey で失敗する。
// en: KeySet returns a JWK Set that contains (is expected to contain) the key for kid.
// en: If the returned JWK Set has no key for kid, signature verification fails with ErrNoMatchingKey.
func (c *KeySetCache) KeySet(ctx context.Context, kid string) (*JWKSet, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()

	stale := c.set == nil || now.Sub(c.fetchedAt) >= c.MaxAge
	unknownKid := c.set != nil && kid != "" && !c.set.hasKid(kid)
	canTry := c.lastAttempt.IsZero() || now.Sub(c.lastAttempt) >= c.MinRefreshInterval

	if (stale || unknownKid) && canTry {
		c.lastAttempt = now
		if set, err := c.Fetch(ctx); err == nil {
			c.set, c.fetchedAt = set, now
		}
		// 失敗したときは前回の JWK Set をそのまま使う
		// en: On failure, use the previous JWK Set as it is
	}
	if c.set == nil {
		return nil, ErrNoKeySet
	}
	return c.set, nil
}

// #endregion key-cache

func (c *KeySetCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (s *JWKSet) hasKid(kid string) bool {
	for _, k := range s.Keys {
		if k.Kid == kid {
			return true
		}
	}
	return false
}

// ErrNoKeySet は JWK Set を一度も取得できていないことを表す。
// en: ErrNoKeySet means a JWK Set has never been fetched successfully.
var ErrNoKeySet = errors.New("jose: no JWK Set available")
