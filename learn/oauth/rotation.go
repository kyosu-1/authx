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
// en: Refresh token management on the authorization server side. Those writing clients also
// en: find it easier to understand why invalid_grant is returned if they know
// en: "how the authorization server handles refresh tokens".

// ErrInvalidGrant はリフレッシュトークンが使えないことを表す。
// トークンエンドポイントは invalid_grant エラーとして返す（RFC 6749 §5.2）。
// en: ErrInvalidGrant means the refresh token cannot be used.
// en: The token endpoint returns it as an invalid_grant error (RFC 6749 §5.2).
var ErrInvalidGrant = errors.New("oauth: invalid_grant")

// ErrRefreshTokenReuse は、ローテーション済み（使用済み）のリフレッシュトークンが
// もう一度使われたことを表す。errors.Is(err, ErrInvalidGrant) も true になる。
// en: ErrRefreshTokenReuse means a rotated (already used) refresh token
// en: was used again. errors.Is(err, ErrInvalidGrant) is also true.
var ErrRefreshTokenReuse = errors.New("oauth: refresh token reuse detected")

type refreshGrant struct {
	clientID  string
	scope     string
	expiresAt time.Time // 最初の発行時に決まる絶対的な有効期限 // en: Absolute expiry, fixed at the first issuance
	revoked   bool
}

type refreshRecord struct {
	grant    *refreshGrant
	issuedAt time.Time
	used     bool // ローテーション済みなら true // en: true if already rotated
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
// en: RefreshTokenStore performs refresh token rotation and reuse detection
// en: on the authorization server side (RFC 9700 §4.14.2).
// en:
// en: With rotation, a new refresh token is issued on every refresh and
// en: the old one is invalidated. However, it remembers "which authorization (grant) the old one belonged to".
// en: If an invalidated token is presented again, either the legitimate client or an attacker
// en: used a stolen token. Since it cannot tell which one presented it,
// en: it revokes all tokens belonging to that authorization.
type RefreshTokenStore struct {
	// Lifetime は最初の発行からの最大寿命。ローテーションで延長しない（RFC 10017 §6.3.2.3）。
	// en: Lifetime is the maximum lifetime from the first issuance. It is not extended by rotation (RFC 10017 §6.3.2.3).
	Lifetime time.Duration
	// IdleTimeout は、この期間使われなかったリフレッシュトークンを失効させる（RFC 9700 §4.14.2 の SHOULD）。
	// en: IdleTimeout expires refresh tokens that have not been used for this period (SHOULD in RFC 9700 §4.14.2).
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
// en: Issue issues the first refresh token for a new authorization.
func (s *RefreshTokenStore) Issue(clientID, scope string) (string, error) {
	tok, err := randomString(32) // 推測できない値にする（RFC 6749 §10.4） // en: Make it an unguessable value (RFC 6749 §10.4)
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
// en: ErrInvalidScope means a scope not in the original authorization was requested (RFC 6749 §6).
var ErrInvalidScope = errors.New("oauth: invalid_scope")

// #region rotate
// Rotate は提示されたリフレッシュトークンを検証し、同じ認可に属する新しい
// リフレッシュトークンを返す。requested は要求されたスコープ（空なら元の認可と同じ）、
// scope は発行するアクセストークンのスコープ。
// en: Rotate validates the presented refresh token and returns a new refresh token
// en: belonging to the same authorization. requested is the requested scope (if empty, the same as the original authorization),
// en: and scope is the scope of the access token to issue.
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
		// en: Check the binding to the client it was issued to (RFC 6749 §6, §10.4)
		return "", "", ErrInvalidGrant
	case rec.used:
		// 使用済みトークンの再提示 = 漏洩の兆候。認可ごと取り消す（RFC 9700 §4.14.2）
		// en: Re-presentation of a used token = a sign of leakage. Revoke the whole authorization (RFC 9700 §4.14.2)
		rec.grant.revoked = true
		return "", "", errors.Join(ErrInvalidGrant, ErrRefreshTokenReuse)
	case !now.Before(rec.grant.expiresAt):
		return "", "", ErrInvalidGrant
	case s.IdleTimeout > 0 && now.Sub(rec.issuedAt) >= s.IdleTimeout:
		return "", "", ErrInvalidGrant
	case requested != "" && !scopeSubset(requested, rec.grant.scope):
		// 元の認可にないスコープは要求できない（RFC 6749 §6）。トークンは消費しない
		// en: A scope not in the original authorization cannot be requested (RFC 6749 §6). Do not consume the token
		return "", "", ErrInvalidScope
	}
	scope = rec.grant.scope
	if requested != "" {
		scope = requested
	}

	rec.used = true
	// 新しいトークンは同じ認可に属し、有効期限（expiresAt）も引き継ぐ
	// en: The new token belongs to the same authorization and inherits the expiry (expiresAt)
	s.records[next] = &refreshRecord{grant: rec.grant, issuedAt: now}
	return next, scope, nil
}

// #endregion rotate

// ErrNotIssuedToClient は、取り消し要求のトークンが要求元クライアントに
// 発行されたものではないことを表す（RFC 7009 §2.1）。
// en: ErrNotIssuedToClient means the token in the revocation request was not issued
// en: to the requesting client (RFC 7009 §2.1).
var ErrNotIssuedToClient = errors.New("oauth: token was not issued to the requesting client")

// Revoke は RFC 7009 の取り消し要求を処理する。知らないトークンはエラーにしない
// （RFC 7009 §2.2: 無効なトークンでも 200 を返す）。リフレッシュトークンを取り消すと、
// それが属する認可ごと無効にする。
// en: Revoke handles a revocation request of RFC 7009. An unknown token is not an error
// en: (RFC 7009 §2.2: 200 is returned even for an invalid token). Revoking a refresh token
// en: invalidates the whole authorization it belongs to.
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
// en: scopeSubset checks that every scope in requested is included in granted.
// en: Scopes are space-separated and case-sensitive (RFC 6749 §3.3).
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
