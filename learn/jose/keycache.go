package jose

import (
	"context"
	"errors"
	"sync"
	"time"
)

// FetchFunc は発行者の JWK Set を取得する関数。本物の実装では、認可サーバーの
// メタデータ（RFC 8414）の jwks_uri から HTTPS で取得する。
type FetchFunc func(ctx context.Context) (*JWKSet, error)

// #region key-cache
// KeySetCache は検証側から見た「鍵のローテーション」への対応をまとめたもの。
//
//   - JWK Set は毎回取りに行かず、MaxAge のあいだキャッシュする
//   - 知らない kid のトークンが来たら、発行者が鍵を追加した可能性があるので取り直す
//   - ただし取得の試行は MinRefreshInterval に 1 回まで。デタラメな kid を大量に送られても、
//     発行者の jwks_uri に問い合わせが殺到しないようにする
//   - 取得に失敗したら、手元にある前回の JWK Set を使い続ける
type KeySetCache struct {
	Fetch              FetchFunc
	MaxAge             time.Duration // 例: 1 時間
	MinRefreshInterval time.Duration // 例: 1 分
	Now                func() time.Time

	mu          sync.Mutex // 取得中は他の呼び出しを待たせる（同時に何本も取りに行かない）
	set         *JWKSet
	fetchedAt   time.Time // 最後に取得に成功した時刻
	lastAttempt time.Time // 最後に取得を試みた時刻
}

// KeySet は kid の鍵を含む（と期待できる）JWK Set を返す。
// 返した JWK Set に kid の鍵がなければ、署名の検証は ErrNoMatchingKey で失敗する。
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
var ErrNoKeySet = errors.New("jose: no JWK Set available")
