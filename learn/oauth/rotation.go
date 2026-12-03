package oauth

import (
	"errors"
	"strings"
	"sync"
	"time"
)

// 認可サーバー側のリフレッシュトークン管理。クライアントを書く人も、
// 「認可サーバーがリフレッシュトークンをどう扱うか」を知っておくと
// invalid_grant が返る理由を理解しやすい。

// ErrInvalidGrant はリフレッシュトークンが使えないことを表す。
// トークンエンドポイントは invalid_grant エラーとして返す（RFC 6749 §5.2）。
var ErrInvalidGrant = errors.New("oauth: invalid_grant")

// ErrRefreshTokenReuse は、ローテーション済み（使用済み）のリフレッシュトークンが
// もう一度使われたことを表す。errors.Is(err, ErrInvalidGrant) も true になる。
var ErrRefreshTokenReuse = errors.New("oauth: refresh token reuse detected")

type refreshGrant struct {
	clientID  string
	scope     string
	expiresAt time.Time // 最初の発行時に決まる絶対的な有効期限
	revoked   bool
}

type refreshRecord struct {
	grant    *refreshGrant
	issuedAt time.Time
	used     bool // ローテーション済みなら true
}

// #region rotation-store
// RefreshTokenStore は、認可サーバー側でリフレッシュトークンのローテーションと
// 再利用の検知を行う（RFC 9700 §4.14.2）。
//
// ローテーションでは、リフレッシュのたびに新しいリフレッシュトークンを発行し、
// 古いものを無効にする。ただし「古いものがどの認可（grant）に属していたか」は覚えておく。
// 無効にしたトークンがもう一度提示されたら、正規のクライアントと攻撃者の
// どちらかが盗まれたトークンを使ったことになる。どちらが提示したかは区別できないので、
// その認可に属するトークンをすべて取り消す。
type RefreshTokenStore struct {
	// Lifetime は最初の発行からの最大寿命。ローテーションで延長しない（RFC 10017 §6.3.2.3）。
	Lifetime time.Duration
	// IdleTimeout は、この期間使われなかったリフレッシュトークンを失効させる（RFC 9700 §4.14.2 の SHOULD）。
	IdleTimeout time.Duration

	mu      sync.Mutex
	records map[string]*refreshRecord
	now     func() time.Time
}

// #endregion rotation-store

func (s *RefreshTokenStore) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Issue は新しい認可に対して最初のリフレッシュトークンを発行する。
func (s *RefreshTokenStore) Issue(clientID, scope string) (string, error) {
	tok, err := randomString(32) // 推測できない値にする（RFC 6749 §10.4）
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = map[string]*refreshRecord{}
	}
	now := s.clock()
	g := &refreshGrant{clientID: clientID, scope: scope, expiresAt: now.Add(s.Lifetime)}
	s.records[tok] = &refreshRecord{grant: g, issuedAt: now}
	return tok, nil
}

// ErrInvalidScope は、元の認可に含まれないスコープが要求されたことを表す（RFC 6749 §6）。
var ErrInvalidScope = errors.New("oauth: invalid_scope")

// #region rotate
// Rotate は提示されたリフレッシュトークンを検証し、同じ認可に属する新しい
// リフレッシュトークンを返す。requested は要求されたスコープ（空なら元の認可と同じ）、
// scope は発行するアクセストークンのスコープ。
func (s *RefreshTokenStore) Rotate(clientID, presented, requested string) (newToken, scope string, err error) {
	next, err := randomString(32)
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()

	rec, ok := s.records[presented]
	switch {
	case !ok, rec.grant.revoked:
		return "", "", ErrInvalidGrant
	case rec.grant.clientID != clientID:
		// 発行先のクライアントとの紐づけを確認する（RFC 6749 §6, §10.4）
		return "", "", ErrInvalidGrant
	case rec.used:
		// 使用済みトークンの再提示 = 漏洩の兆候。認可ごと取り消す（RFC 9700 §4.14.2）
		rec.grant.revoked = true
		return "", "", errors.Join(ErrInvalidGrant, ErrRefreshTokenReuse)
	case !now.Before(rec.grant.expiresAt):
		return "", "", ErrInvalidGrant
	case s.IdleTimeout > 0 && now.Sub(rec.issuedAt) >= s.IdleTimeout:
		return "", "", ErrInvalidGrant
	case requested != "" && !scopeSubset(requested, rec.grant.scope):
		// 元の認可にないスコープは要求できない（RFC 6749 §6）。トークンは消費しない
		return "", "", ErrInvalidScope
	}
	scope = rec.grant.scope
	if requested != "" {
		scope = requested
	}

	rec.used = true
	// 新しいトークンは同じ認可に属し、有効期限（expiresAt）も引き継ぐ
	s.records[next] = &refreshRecord{grant: rec.grant, issuedAt: now}
	return next, scope, nil
}

// #endregion rotate

// ErrNotIssuedToClient は、取り消し要求のトークンが要求元クライアントに
// 発行されたものではないことを表す（RFC 7009 §2.1）。
var ErrNotIssuedToClient = errors.New("oauth: token was not issued to the requesting client")

// Revoke は RFC 7009 の取り消し要求を処理する。知らないトークンはエラーにしない
// （RFC 7009 §2.2: 無効なトークンでも 200 を返す）。リフレッシュトークンを取り消すと、
// それが属する認可ごと無効にする。
func (s *RefreshTokenStore) Revoke(clientID, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[token]
	if !ok {
		return nil
	}
	if rec.grant.clientID != clientID {
		return ErrNotIssuedToClient
	}
	rec.grant.revoked = true
	return nil
}

// scopeSubset は requested の各スコープが granted に含まれるか確認する。
// スコープはスペース区切りで、大文字・小文字を区別する（RFC 6749 §3.3）。
func scopeSubset(requested, granted string) bool {
	g := map[string]bool{}
	for _, s := range strings.Fields(granted) {
		g[s] = true
	}
	for _, s := range strings.Fields(requested) {
		if !g[s] {
			return false
		}
	}
	return true
}
