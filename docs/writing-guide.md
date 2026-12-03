# 執筆ガイド

authx の記事と参考実装を書くときの決まりごと。設計の背景は [設計書](superpowers/specs/2026-12-04-authx-docs-site-design.md) を参照。

## 1. 大原則

1. **正確さが最優先。** 規範的な主張（MUST / SHOULD / 〜しなければならない、〜が推奨される）には、必ず仕様の該当節を `<Spec>` で添える。記憶で書かない。**一次情報（RFC 本文、OpenID / W3C / FIDO の仕様本文）を実際に読んで確認してから書く。**
2. **仕様の強さを正しく訳す。** MUST は「必須」、SHOULD は「推奨（すべき）」、MAY は「してもよい」。SHOULD を「必須」と書くなど、強さを変えない。仕様が言っていないことを仕様のせいにしない。著者の意見は「このサイトでは〜をおすすめします」と明示的に区別する。
3. **ユーザー目線。** 読み手は仕様を読んだことのない開発者。最初に「何のための仕組みか」「何を防いでいるのか」を示し、用語は初出で説明する。攻撃シナリオは具体的に書く。
4. **記事のコードは実物から埋め込む。** `<GoCode file="..." region="..." />` を使い、手書きのコードブロックは HTTP メッセージ例、JSON 例、短い疑似コードに限る。
5. **策定中の仕様は「策定中」と明記する。** 策定中の仕様の内容は変わる可能性があると書く。

## 2. ページの種類とテンプレート

### プロトコル解説（`site/src/content/docs/protocols/**`）

「仕様が何を言っているか」を、理由と攻撃シナリオから説明する。見本: `protocols/oauth/authorization-code-pkce.mdx`

1. リード文（2〜3 文で、何の仕組みか・なぜ重要か）
2. `<Aside type="tip" title="この記事で分かること">`
3. 登場人物・前提（必要なら）
4. 全体の流れ（Mermaid のシーケンス図）
5. ステップごとの解説（仕様の根拠 + 学習用実装のコード）
6. 攻撃と対策 / 何を防いでいるのか
7. 比較表・よくある間違い
8. まとめ
9. 次に読む（関連するガイド・解説へのリンク）

### 使う側ガイド（`site/src/content/docs/guides/client/**`）

「何をどの順に実装すればよいか」。見本: `guides/client/oauth-webapp-go.mdx`

1. リード文（何を作るか、前提）と、対応するプロトコル解説へのリンク
2. 完成形（`<FileTree>`）
3. ライブラリがやること・アプリがやること（表）
4. 手順（`<Steps>`、各ステップで実務用例のコード）
5. チェックリスト
6. 本番に持ち込む前の注意
7. 次に読む

### 作る側ガイド（`site/src/content/docs/guides/server/**`）

認可サーバー・IdP の設計者向け。第 2 弾以降で充実させる。

## 3. frontmatter

```yaml
---
title: ページタイトル
description: 検索結果や OGP に出る 1〜2 文の説明
sidebar:
  order: 3            # サイドバー内の並び順
specs: [rfc6749, rfc7636]  # 根拠とする仕様（site/src/data/specs.ts の ID）
verified: 2026-12-04  # 仕様本文と突き合わせて確認した日
audience: client      # client | server | both
---
```

## 4. 使えるコンポーネント

MDX の先頭で import する（相対パスの深さに注意）。

```mdx
import { Aside, Steps, Tabs, TabItem, FileTree, Card, CardGrid, LinkCard } from '@astrojs/starlight/components';
import Spec from '../../../../components/Spec.astro';
import GoCode from '../../../../components/GoCode.astro';
```

- `<Spec id="rfc6749" sec="4.1.2" />` → 「RFC 6749 §4.1.2」へのリンク。RFC は節番号から自動でアンカーを作る。付録は `sec="B"` / `sec="A.1"`。
- RFC 以外（OIDC・WebAuthn など）は節番号からアンカーを作れないので、`anchor` を必ず指定する:
  `<Spec id="oidc-core" sec="3.1.3.7" anchor="IDTokenValidation" />`。アンカー ID は仕様のページを開いて確認する。
- `<Spec id="..." />` の ID は `site/src/data/specs.ts` に登録されたものだけ。未登録ならそこに追加する（ビルドエラーで検知される）。
- `<GoCode file="learn/oauth/pkce.go" region="challenge" />` → Go ソースの `// #region challenge` 〜 `// #endregion challenge` を埋め込む。region が見つからないとビルドエラー。`title` で見出しを変えられる。
- Mermaid: ` ```mermaid ` のコードブロック。シーケンス図は `sequenceDiagram` + `autonumber`。参加者名は日本語でよい。改行は `<br/>`。
- 内部リンクは相対パスで、末尾スラッシュ付き（例: `../../../protocols/oauth/overview/`）。サイトは `/authx/` 配下に配置されるので、`/` 始まりの絶対パスは使わない。

## 5. 参考実装（Go）

- `learn/<領域>/`: 学習用の自作実装。標準ライブラリ中心で、仕様の手順をそのままコードにする。パッケージの doc comment に「本番で使わないこと」を書く。
- `practice/<領域>/<例>/`: 定番ライブラリの正しい使い方。
- 識別子は英語、コメントは日本語。コメントには根拠の節番号を書く（例: `// RFC 7636 §4.2`）。
- **テストを必ず書く。** 仕様に例（テストベクタ）が載っていれば必ずそれを使う。攻撃シナリオ（拒否されるべき入力）もテストする。
- 外部ネットワークに依存するテストは書かない（`httptest` を使う）。
- `gofmt` / `go vet` / `go test -race ./...` が通ること。

## 6. 正しさの確認手順

記事を書いたら、公開前に次を行う。

1. 記事中の `<Spec>` の節番号・アンカーが、主張の根拠になっている節を指しているか、仕様本文を開いて確認する。
2. MUST / SHOULD / MAY の強さが仕様どおりか確認する。
3. 仕様のステータス（RFC か策定中か、最新版はどれか）を確認する。下の「確認済みの事実」を参照し、変わっていれば更新する。
4. `go test ./...` と `npm run build`（`site/` で実行）が通ることを確認する。
5. frontmatter の `verified` を確認した日に更新する。

## 7. 確認済みの事実（2026-12-04 時点、一次情報で確認）

- **OAuth 2.1** は Internet-Draft のまま（draft-ietf-oauth-v2-1-17、2026-10-31）。RFC ではない。
- **OAuth 2.0 for Browser-Based Applications** は **RFC 10017**（BCP 212、2026 年 8 月）。RFC 8252（Native Apps）と同じ BCP 212。
- **RFC 9700**（OAuth 2.0 Security BCP）は BCP 240、2025 年 1 月。RFC 6749 / 6750 / 6819 を更新。
- **RFC 10027**: Cross-Device Flows のセキュリティ BCP（BCP 247、2026 年 8 月）。
- **RFC 10070**（2026 年 11 月）: RFC 7521 / 7522 / 7523 / 9126 を更新（JWT クライアント認証など）。
- **RFC 9728**: OAuth 2.0 Protected Resource Metadata（2025 年 4 月）。
- **RFC 9701**: JWT Response for OAuth Token Introspection（2025 年 1 月）。
- **RFC 9864**: Fully-Specified Algorithms for JOSE and COSE（2025 年 10 月、RFC 7518 / 8037 / 9053 を更新）。
- **RFC 9901**: SD-JWT（2025 年 11 月）。
- **RFC 8725bis**（JWT BCP の改訂）は RFC Editor キュー中で、まだ RFC 番号なし。`alg=none` と RSA1_5 を非推奨にする draft-ietf-jose-deprecate-none-rsa15 も同様。
- **WebAuthn Level 3** は **W3C 勧告**（2026-08-25）。URL: https://www.w3.org/TR/webauthn-3/
- **CTAP** の最新は **2.3**（Proposed Standard、2026-02-26）。
- **NIST SP 800-63-4**（800-63B-4 を含む）は 2025 年 7 月に Final。
- **OpenID Connect Core / Discovery / Registration 1.0** は errata set 2（2023-12-15）が最新。

### アンカー ID（RFC 以外）

- OIDC Core: `IDToken`(§2), `CodeFlowAuth`(§3.1), `AuthRequest`(§3.1.2.1), `AuthResponseValidation`(§3.1.2.7), `TokenResponse`(§3.1.3.3), `TokenResponseValidation`(§3.1.3.5), `CodeIDToken`(§3.1.3.6), `IDTokenValidation`(§3.1.3.7), `CodeFlowTokenValidation`(§3.1.3.8), `StandardClaims`(§5.1), `UserInfo`(§5.3), `UserInfoResponseValidation`(§5.3.4), `ClientAuthentication`(§9), `Signing`(§10.1), `RefreshTokens`(§12), `ImplementationConsiderations`(§15), `ServerMTI`(§15.1), `RPMTI`(§15.4), `NonceNotes`(§15.5.2), `Security`(§16), `HybridIDToken`(§3.3.2.11), `ImplicitIDToken`(§3.2.2.10), `Terminology`(§1.2), `Authentication`(§3), `ScopeClaims`(§5.4), `UserInfoResponse`(§5.3.2), `ClaimStability`(§5.7), `SubjectIDTypes`(§8), `RotateSigKeys`(§10.1.1), `TokenSubstitution`(§16.11)
- OIDC RP-Initiated Logout: `RPLogout`(§2), `RedirectionAfterLogout`(§3)
- OIDC Discovery（追加）: `IssuerIdentifier`, `OPMetadata`
- OIDC Registration: `ClientRegistration`(§3)
- **OIDC errata set 2 の注意**: `azp` について、拡張を使わない実装は「azp を使わず無視することが推奨される」（Core §2）。errata 1 以前の「複数 aud なら azp を確認すべき」とは異なる。
- OIDC Discovery: `IssuerDiscovery`(§2), `ProviderMetadata`(§3), `ProviderConfig`(§4), `ProviderConfigurationRequest`(§4.1), `ProviderConfigurationResponse`(§4.2), `ProviderConfigurationValidation`(§4.3), `Impersonation`(§7.2)
- WebAuthn L3: `sctn-rp-operations`(§7), `sctn-registering-a-new-credential`(§7.1), `sctn-verifying-assertion`(§7.2), `sctn-authenticator-data`(§6.1), `sctn-sign-counter`(§6.1.1), `sctn-credential-backup`(§6.1.3), `sctn-attestation`(§6.5), `sctn-attestation-formats`(§6.5.2), `sctn-attestation-types`(§6.5.3), `sctn-defined-attestation-formats`(§8), `dictionary-client-data`(§5.8.1), `enum-userVerificationRequirement`(§5.8.6)。用語: `user-verification`, `concept-user-present`, `signature-counter`, `passkey`, `discoverable-credential`, `backup-eligibility`, `backup-state`, `authdata-flags-up` / `-uv` / `-be` / `-bs` / `-at` / `-ed`
