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
- 識別子は英語、コメントは日英併記（下の「Go コメントの日英併記」）。コメントには根拠の節番号を書く（例: `// RFC 7636 §4.2`）。
- **テストを必ず書く。** 仕様に例（テストベクタ）が載っていれば必ずそれを使う。攻撃シナリオ（拒否されるべき入力）もテストする。
- 外部ネットワークに依存するテストは書かない（`httptest` を使う）。
- `gofmt` / `go vet` / `go test -race ./...` が通ること。

### Go コメントの日英併記（`// en:`）

`learn/`・`practice/` の全 `.go` ファイル（と `practice/webauthn/passkey/static/` の JS）のコメントは日本語と英語を併記する。サイトは日本語ページでは英語行を、英語ページでは日本語行を表示時に取り除く（`site/src/lib/go-source.ts`）。

- 行全体のコメント: 日本語の行（1 行以上）の直後に、同じ高さのインデントで英語を `// en: ` で始まる行として書く。日本語の行は変えない。連続する同じインデントの `//` 行（空の `//` を含む）を 1 ブロックとして扱う。

  ```go
  // 現在時刻が exp と同じかそれより後なら受け入れてはならない（RFC 7519 §4.1.4）
  // en: Must not accept the token if the current time is at or after exp (RFC 7519 §4.1.4).
  ```

- doc comment（godoc）: 英語はブロックの最後の日本語行の後にまとめて書く。英語の段落の区切りは `// en:` だけの行（英語側では空の `//` になる）。箇条書きも `// en:  1. ...` のようにそのまま書く。
- 行末のコメント: `コード // 日本語 // en: English` の形（` // en: ` の後ろは空にしない）。
- `// #region` / `// #endregion` の行は翻訳しない。
- `en:` の文に日本語や全角記号を入れない（`§` は可）。MUST / SHOULD / MAY など仕様の語は大文字のまま使う。
- 文字列リテラル（テスト名、`t.Fatalf` のメッセージ、エラー文字列、画面の文言）の日本語は、ソース上で英語にする。テストデータとして日本語が意味を持つ箇所だけ、行に `//bilingual:ignore` を付けて除外できる。
- 検査: リポジトリ直下で `node scripts/check-bilingual.mjs`（CI でも実行される）。併記の漏れ、日本語を含む `en:`、文字列リテラル内の日本語を報告する。検査スクリプト自体のテストは `node --test scripts/*.test.mjs`。

## 6. 英語版

英語版は日本語版の翻訳で、全ページがそろっている。日本語版が原文（source of truth）。

### 置き場所

- 日本語: `site/src/content/docs/<path>.mdx`。英語: `site/src/content/docs/en/<path>.mdx`（ファイル名と相対パスは同じ）。URL は `/authx/en/<path>/`。
- 記事を追加・更新したら英語版も同じ変更で更新する。すぐ訳せないときは、Starlight の代替表示（日本語ページが英語ページ内で表示される）に任せて後で訳す。
- 翻訳では内容を足したり削ったりしない。`<Spec>` の `id`・`sec`・`anchor`、`<GoCode>` の `file`・`region` は日本語版と同じにする。frontmatter は `title`・`description` だけを訳し、`specs`・`audience`・`verified`・`sidebar.order` は日本語版と同じ値にする。`description` は必須。

### MDX の書き方（英語版）

- import の相対パスは日本語版より `../` が 1 つ多い（`en/` の分）。例: `'../../../../../components/Spec.astro'`。Starlight の import は同じ。
- 本文中の相対リンク（`../../protocols/...`）は日本語版と同じ文字列のままにする。`/en/` の中で解決される。`../` を足したり減らしたりすると日本語ページへ抜けるので、`check-links` が誤りとして報告する。
- 見出しのアンカーは Starlight が見出し文から作るスラッグ（小文字、スペースは `-`、記号は除く）。日本語版の `#日本語の見出し` へのリンクは、英語版では訳した英語の見出しのスラッグに直す。ページ内の `#...` も同じ。
- Mermaid の参加者名・メッセージも英訳する。構造と `autonumber` は変えない。

### 仕様の強さの書き方（英語）

仕様の語をそのまま大文字で使う。必須・しなければならない = MUST、してはならない = MUST NOT、推奨・すべき = SHOULD（仕様が RECOMMENDED と書いている箇所は RECOMMENDED）、すべきでない = SHOULD NOT、推奨しない = NOT RECOMMENDED、してもよい = MAY。日本語が「しなければならない（MUST）」と括弧で併記している場合は、英語では「MUST ...」と 1 回だけ書く。著者の意見（「このサイトでは〜をおすすめします」）は "This site recommends ..." のように書き、大文字の RECOMMENDED は使わない。仕様の引用・要約は、可能なら仕様の原文に当たって原文と矛盾しない表現にする。

### 画面の文言

コンポーネントの文言は Starlight の UI 翻訳（`site/src/content/i18n/{ja,en}.json`）に置き、`Astro.locals.t('authx.xxx')` で引く。コンポーネントに日本語を直接書かない。

## 7. 正しさの確認手順

記事を書いたら、公開前に次を行う。

1. 記事中の `<Spec>` の節番号・アンカーが、主張の根拠になっている節を指しているか、仕様本文を開いて確認する。
2. MUST / SHOULD / MAY の強さが仕様どおりか確認する。
3. 仕様のステータス（RFC か策定中か、最新版はどれか）を確認する。下の「確認済みの事実」を参照し、変わっていれば更新する。
4. 次をすべて実行して通ることを確認する（リポジトリ直下から）:

   ```sh
   gofmt -l . ; go vet ./... && go test -race ./...
   node scripts/check-bilingual.mjs     # Go コメントの日英併記
   node --test scripts/*.test.mjs       # 併記検査のテスト
   cd site && npm test                  # go-source.ts などのテスト
   npm run verify                       # ビルド + リンク検証（日英とも）
   ```

   リンク検証（`site/scripts/check-links.mjs`）は、リンク切れとアンカー切れに加えて、英語ページ（`/authx/en/`）から日本語ページへのリンクと、日本語ページから英語ページへのリンクも誤りとして報告する。
5. frontmatter の `verified` を確認した日に更新する。
6. 記事を直したときは、日本語版と英語版の両方を直し、両方の `verified` を更新する（片方だけ直すと、もう一方が古い内容のまま残る）。

## 8. 確認済みの事実（2026-12-04 時点、一次情報で確認）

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
