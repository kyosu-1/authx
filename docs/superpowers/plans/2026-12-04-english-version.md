# authx 英語版 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 全 29 ページの英語版を `/authx/en/` に追加し、埋め込みコードのコメントをページの言語で出し分ける。

**Architecture:** Starlight 標準の i18n（root = ja、`en` を追加）。独自コンポーネントの文言は Starlight の UI 翻訳辞書（`src/content/i18n/*.json` + `i18nSchema` 拡張）から `Astro.locals.t()` で引く。Go コメントは `// en:` 行で日英併記し、`go-source.ts` が言語でフィルタする。併記漏れは Node スクリプトで CI 検査する。

**Tech Stack:** Astro 7 / Starlight 0.43、Node 24（`.ts` を `node --test` で直接実行できる）、Go 1.26。

**Spec:** `docs/superpowers/specs/2026-12-04-english-version-design.md`

## Global Constraints

- 日本語ページの URL・見た目は変えない（英語コメント・英語ラベルを日本語ページに出さない。ただし設計書 5.4.1 の文字列リテラルと 5.4.2 のデモ画面は英語化する）。
- 英語ページは `site/src/content/docs/en/<日本語版と同じパス>.mdx`。
- 英語版の規範表現は仕様の語（MUST / MUST NOT / SHOULD / SHOULD NOT / MAY / RECOMMENDED / NOT RECOMMENDED / REQUIRED / OPTIONAL）をそのまま使う。日本語版と強さを変えない。
- `<Spec>` の `id`・`sec`・`anchor`、`<GoCode>` の `file`・`region` は日本語版と同一。
- frontmatter の `specs`・`audience`・`verified` は日本語版と同じ値。
- 行全体の英語コメントは `// en: `、行末は `コード // 日本語 // en: English`。HTML は `<!-- en: ... -->`。
- 日本語の判定は正規表現 `/[぀-ヿ㐀-鿿＀-￯]/`（ひらがな・カタカナ・CJK 漢字・全角記号）。
- 公開は全タスク完了後に一度だけ（`feat/english` → `main`）。途中はブランチに push のみ。

## Review Focus

1. 文字列リテラル内の `//`（例: `"https://example.com"`）を行末コメントと誤認しないこと → Task 2 のテスト `keeps // inside string literals`。
2. 日本語コメントの直後に `// en:` が無いブロック、行末に `// en:` が無い日本語コメントを CI が確実に落とすこと → Task 3 のテスト。
3. 英語ページから日本語ページ（またはその逆）へ誤ってリンクしないこと。`en/` 配下で `../` の数を変えると root 側へ抜ける → Task 6 の検証で、`/authx/en/` のページ内の内部リンクが `/authx/en/` を指すことを確かめるチェックを `check-links.mjs` に追加。
4. `specs.ts` のタイトル内の日本語注記（`-17 時点`、`RFC 6265 の改訂版…`）が英語ページに出ること → Task 1 で英語の注記に置き換え（仕様の正式名はもともと英語なので日本語ページでも違和感はない）。
5. 英語ページの検索（Pagefind）が英語ページだけを返すこと → Task 7 の公開後確認。

---

### Task 1: サイトの多言語化とコンポーネント文言の辞書化

**Files:**
- Modify: `site/astro.config.mjs`（`locales` に `en: { label: 'English', lang: 'en' }`、サイドバー各グループに `translations: { en: '...' }`、`title` / `description` を `{ ja: ..., en: ... }` の形に）
- Modify: `site/src/content.config.ts`（`i18n: defineCollection({ loader: i18nLoader(), schema: i18nSchema({ extend: z.object({...}) }) })`）
- Create: `site/src/content/i18n/ja.json`, `site/src/content/i18n/en.json`
- Modify: `site/src/components/overrides/PageTitle.astro`, `SpecTable.astro`, `GoCode.astro`（リンク文言のみ。フィルタは Task 2）
- Modify: `site/src/data/specs.ts`（`statusLabel` を削除し、ステータス名は辞書 `authx.status.<status>` へ。タイトル内の日本語注記を英語に）

**Interfaces:**
- Produces: 辞書キー（`authx.` 接頭辞）— `pageMeta.audience`, `pageMeta.specs`, `pageMeta.verified`, `audience.client`, `audience.server`, `audience.both`, `specTable.spec`, `specTable.title`, `specTable.org`, `specTable.status`, `specTable.other`, `status.standard|bcp|informational|draft|final|recommendation`, `goCode.viewOnGitHub`。
- サイドバー英語見出し: Introduction / Basics / Protocols / WebAuthn & Passkeys / Guides for app developers / Guides for server builders / Reference implementation / Spec reference。

- [ ] **Step 1:** 上記の設定・辞書・コンポーネントを変更する。`ja.json` の値は現行の日本語文言そのまま（見た目を変えない）。PageTitle の日付は `verified.toISOString().slice(0,10)` のまま（両言語で ISO 形式）。
- [ ] **Step 2:** 仮の英語ページ `site/src/content/docs/en/intro/about.mdx`（タイトルだけ）を置いてビルドする。
  Run: `cd site && npx astro build --outDir /private/tmp/claude-501/s/101810837377/scratchpad/dist-i18n && grep -c "Spec reference" /private/tmp/claude-501/s/101810837377/scratchpad/dist-i18n/en/intro/about/index.html && grep -c "仕様との照合日" /private/tmp/claude-501/s/101810837377/scratchpad/dist-i18n/protocols/oauth/authorization-code-pkce/index.html`
  Expected: ビルド成功、両方 1 以上。i18n コレクションの警告が消えている。
- [ ] **Step 3:** 仮ページを削除してコミット `site: 英語ロケールとコンポーネント文言の辞書を追加`。

### Task 2: GoCode の言語別コメントフィルタ

**Files:**
- Modify: `site/src/lib/go-source.ts`
- Create: `site/src/lib/go-source.test.ts`
- Modify: `site/src/components/GoCode.astro`（`lang` を `Astro.locals.starlightRoute.lang` から渡す）
- Modify: `site/package.json`（`"test": "node --test src/lib/"`）、`.github/workflows/ci.yml`（`npm test` を追加）

**Interfaces:**
- Produces: `readGoSource(file: string, region?: string, lang: 'ja' | 'en' = 'ja'): { code: string; startLine: number }` と、テスト用に `filterComments(lines: string[], lang: 'ja' | 'en'): string[]` を export。

- [ ] **Step 1: 失敗するテストを書く**（`node:test` + `node:assert/strict`）
  - `ja drops en lines`: `['// 日本語', '// en: English', 'x := 1']` → ja で `['// 日本語', 'x := 1']`
  - `en drops japanese lines and strips prefix`: 同入力 → en で `['// English', 'x := 1']`
  - `trailing comment`: `'x := 1 // 日本語 // en: English'` → ja `'x := 1 // 日本語'`、en `'x := 1 // English'`
  - `keeps // inside string literals`: `'u := "https://a.example" // 日本語 // en: URL'` → en `'u := "https://a.example" // URL'`、`'u := "https://a.example"'`（コメント無し）は両言語で不変
  - `indentation preserved`: `'\t// 日本語'`, `'\t// en: English'` → en `'\t// English'`
  - `ascii-only comments kept in both`: `'// RFC 7636 §4.2'` は両言語で残る
- [ ] **Step 2:** Run: `cd site && node --test src/lib/` → Expected: FAIL（`filterComments` が無い）
- [ ] **Step 3:** 実装。行末の判定は `' // en: '` の最後の出現位置で分割する（`//` を探すのではなく `// en: ` の目印を使うので、文字列内の `//` は影響しない）。en では、行末の `// en:` より前にある最後の ` // ` から `// en: ` までを削る。region の dedent は フィルタ後に行う。
- [ ] **Step 4:** Run: `cd site && node --test src/lib/` → Expected: PASS
- [ ] **Step 5:** コミット `site: GoCode でコメントを言語別に出し分ける`

### Task 3: コメント併記の CI 検査

**Files:**
- Create: `scripts/check-bilingual.mjs`（リポジトリ直下）、`scripts/check-bilingual.test.mjs`
- Modify: `.github/workflows/ci.yml`（Go ジョブに `node scripts/check-bilingual.mjs` と `node --test scripts/`）

**Interfaces:**
- Produces: `checkSource(text: string, file: string): string[]`（違反メッセージ `file:line: 理由` の配列）を export。CLI は引数のディレクトリ（既定 `learn practice`）配下の `.go` を走査し、違反があれば一覧を出して exit 1。

- [ ] **Step 1: 失敗するテストを書く**
  - 日本語コメント 2 行の直後に `// en:` 行 → 違反なし
  - 日本語コメントの直後がコード行 → 違反 1（`missing // en:`）
  - 行末 `x // 日本語`（`// en:` 無し）→ 違反 1
  - 文字列リテラル内の日本語 `t.Fatal("失敗")` → 違反 1（`japanese in string literal`）
  - `// en:` 行に日本語が含まれる → 違反 1
  - 英語だけのコメント → 違反なし
- [ ] **Step 2:** Run: `node --test scripts/` → FAIL
- [ ] **Step 3:** 実装（コメントの外の日本語 = 文字列リテラル扱いで十分。raw 文字列のテストデータで日本語が必要な箇所は `//bilingual:ignore` を同じ行に書いて除外）
- [ ] **Step 4:** Run: `node --test scripts/` → PASS。`node scripts/check-bilingual.mjs` → 現状は大量の違反で FAIL（Task 4 で解消）
- [ ] **Step 5:** コミット `scripts: Go コメントの日英併記を検査する`

### Task 4: Go ソースのコメント併記・文字列とデモ画面の英語化

パッケージごとに独立して並行実行できる。各サブタスクの完了条件は、対象ディレクトリで `node scripts/check-bilingual.mjs <dir>` が 0 件、`go test -race <dir>/...` が PASS、`gofmt -l <dir>` が空。

- 4a `learn/oauth` / 4b `learn/jose` / 4c `learn/oidc` / 4d `learn/webauthn` / 4e `practice/`（`practice/webauthn/passkey/static/index.html`・`passkey.js` の画面文言とコメント、`practice/oidc/login/session.go` の `Home` 画面と `login_test.go` の期待値を含む）

- [ ] **Step 1:** 既存の日本語コメントは一字も変えず、直後に英訳の `// en:` 行を足す。行末コメントは `// en:` を後ろに足す。英訳は節番号・MUST/SHOULD を保つ。
- [ ] **Step 2:** 文字列リテラルの日本語（テスト名・エラーメッセージ・画面文言）を英語にする。
- [ ] **Step 3:** 完了条件のコマンドを実行して確認。
- [ ] **Step 4:** パッケージごとにコミット `<pkg>: コメントを日英併記にする`
- [ ] **Step 5（全サブタスク後）:** `node scripts/check-bilingual.mjs` が全体で 0 件、`go test -race ./...` PASS、日本語サイトのビルドで埋め込みコードに `en:` が出ていないこと（`grep -rl "// en:" <dist>` が 0 件）。
- [ ] **Step 6:** `passkey-go.mdx` 内の手書き JS コードブロック（passkey.js の抜粋）を、変更後の passkey.js と一致させる（日本語版は日本語コメントの行のみ）。

### Task 5: 英語ページの翻訳（領域ごと）

並行実行できる。領域: 5a はじめに・基礎・参考実装・仕様リファレンス・トップ・作る側ガイド（`index`, `intro/*`, `basics/*`, `implementation/*`, `reference/*`, `guides/server/*`）/ 5b OAuth（`protocols/oauth/*`, `guides/client/oauth-webapp-go`, `guides/client/client-credentials-go`）/ 5c OIDC（`protocols/oidc/*`, `guides/client/oidc-login-go`）/ 5d JOSE（`protocols/jose/*`, `guides/client/api-token-validation`）/ 5e WebAuthn（`protocols/webauthn/*`, `guides/client/passkey-go`）。

- [ ] **Step 1:** `site/src/content/docs/en/<同じパス>.mdx` を作る。import の相対パスは 1 段深くする。相対リンクは変えない。Mermaid の文言、表、Aside の title も英訳。Global Constraints に従う。
- [ ] **Step 2:** 翻訳とは別の担当がレビューする: (1) 日本語原文と内容が一致（足し引きなし）、(2) 規範表現と `<Spec>` の節番号が仕様原文と一致（仕様を取得して確認）、(3) 英語として自然。明らかな誤りはその場で直し、日本語版にも誤りが見つかったら日英両方を直して `verified` を更新する。
- [ ] **Step 3:** Run: `cd site && npx astro build --outDir <scratch>/dist-<area>` → 成功
- [ ] **Step 4:** 領域ごとにコミット `site/en: <領域> の英語版を追加`

### Task 6: 執筆ガイド・リンク検証の更新と全体検証

**Files:**
- Modify: `docs/writing-guide.md`（設計書 5.6 の 4 項目を追記。「記事のコードは実物から埋め込む」の節に `// en:` 規則を追記）
- Modify: `site/scripts/check-links.mjs`（`/authx/en/` 配下のページから、`/authx/en/` 外の内部 HTML ページへのリンクを誤りとして報告。アセット・pagefind・`/authx/` 直下の言語切り替えリンクは除外）

- [ ] **Step 1:** check-links に言語越境の検査を追加し、わざと `../../../` を 1 つ多くした英語ページで検出されることを確認してから戻す。
- [ ] **Step 2:** 全体検証。Run（リポジトリ直下）: `gofmt -l . ; go vet ./... && go test -race ./... && node scripts/check-bilingual.mjs && node --test scripts/ && cd site && npm test && npm run verify`
  Expected: すべて成功、リンク検証は 58 ページ前後。
- [ ] **Step 3:** 英語ページが 29 ページそろっていること: `find site/src/content/docs/en -name '*.mdx' | wc -l` → 29（`docs` 直下と同数。`find site/src/content/docs -name '*.mdx' -not -path '*/en/*' | wc -l` と一致）
- [ ] **Step 4:** コミット `docs: 英語版の執筆ルールを追加`

### Task 7: 公開と公開後の確認

- [ ] **Step 1:** `feat/english` を push し、CI 成功を確認。`main` へ fast-forward で push。
- [ ] **Step 2:** Deploy ワークフローの成功を確認。
- [ ] **Step 3:** 公開サイトで確認: `/authx/en/` と代表ページ（`en/protocols/oauth/authorization-code-pkce/`, `en/guides/client/passkey-go/`）が 200。言語切り替えで同じページの日本語版へ移る。英語ページのコードに日本語コメントが無く、日本語ページのコードに `en:` が無い。Mermaid が描画される。英語ページの検索で英語の結果が出る。
