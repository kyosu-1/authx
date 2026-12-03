package jose

import (
	"context"
	"errors"
	"testing"
	"time"
)

// #region key-rotation-test
// 発行者が鍵 k1 から k2 へローテーションしたとき、検証側が追従できること。
// また、知らない kid を大量に送られても jwks_uri への問い合わせが増えないこと。
func TestKeySetCacheRotation(t *testing.T) {
	s1, set1 := newSigner(t) // kid = k1
	s2, set2 := newSigner(t)
	s2.kid = "k2"
	set2.Keys[0].Kid = "k2"

	published := set1 // 発行者が jwks_uri で公開している JWK Set
	fetches := 0
	now := time.Unix(1_800_000_000, 0)
	cache := &KeySetCache{
		Fetch: func(context.Context) (*JWKSet, error) {
			fetches++
			return published, nil
		},
		MaxAge:             time.Hour,
		MinRefreshInterval: time.Minute,
		Now:                func() time.Time { return now },
	}
	opts := ValidateOptions{AllowedAlgs: []string{"ES256"}, Now: func() time.Time { return now }}
	verify := func(token string) error {
		jws, err := ParseCompact(token)
		if err != nil {
			return err
		}
		keys, err := cache.KeySet(context.Background(), jws.Header.Kid)
		if err != nil {
			return err
		}
		var c Claims
		_, err = ParseAndValidate(token, keys, opts, &c)
		return err
	}
	claims := map[string]any{"sub": "user-1"}

	// 1. 最初の検証で JWK Set を取得する。2 回目はキャッシュを使う
	for range 2 {
		if err := verify(s1.sign(t, nil, claims)); err != nil {
			t.Fatal(err)
		}
	}
	if fetches != 1 {
		t.Fatalf("fetches = %d, want 1", fetches)
	}

	// 2. 発行者が k2 を追加し、k2 で署名し始めた。未知の kid なので取り直して検証できる
	now = now.Add(2 * time.Minute)
	published = &JWKSet{Keys: append(set1.Keys, set2.Keys...)}
	if err := verify(s2.sign(t, map[string]any{"alg": "ES256", "kid": "k2"}, claims)); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	if fetches != 2 {
		t.Fatalf("fetches = %d, want 2", fetches)
	}

	// 3. デタラメな kid を 100 回送られても、MinRefreshInterval 内なら問い合わせない
	for range 100 {
		err := verify(s1.sign(t, map[string]any{"alg": "ES256", "kid": "random"}, claims))
		if !errors.Is(err, ErrNoMatchingKey) {
			t.Fatalf("err = %v", err)
		}
	}
	if fetches != 2 {
		t.Fatalf("fetches = %d, want 2 (rate limited)", fetches)
	}
}

// #endregion key-rotation-test

func TestKeySetCacheKeepsOldSetOnFailure(t *testing.T) {
	_, set := newSigner(t)
	fail := false
	now := time.Unix(1_800_000_000, 0)
	cache := &KeySetCache{
		Fetch: func(context.Context) (*JWKSet, error) {
			if fail {
				return nil, errors.New("jwks_uri is down")
			}
			return set, nil
		},
		MaxAge:             time.Hour,
		MinRefreshInterval: time.Minute,
		Now:                func() time.Time { return now },
	}
	if _, err := cache.KeySet(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	fail = true
	now = now.Add(2 * time.Hour) // 期限切れなので取り直そうとするが失敗する
	got, err := cache.KeySet(context.Background(), "k1")
	if err != nil || got != set {
		t.Fatalf("got %v, %v; want the previous set", got, err)
	}

	// 一度も取得できていなければエラー
	empty := &KeySetCache{Fetch: cache.Fetch, Now: cache.Now}
	if _, err := empty.KeySet(context.Background(), "k1"); !errors.Is(err, ErrNoKeySet) {
		t.Fatalf("err = %v, want ErrNoKeySet", err)
	}
}
