import { test } from "node:test";
import assert from "node:assert/strict";
import { checkSource } from "./check-bilingual.mjs";

const f = "x.go";

test("日本語コメントの後に // en: があれば OK", () => {
  const src = ["// 日本語1", "// 日本語2", "// en: English 1", "// en: English 2", "func a() {}"].join("\n");
  assert.deepEqual(checkSource(src, f), []);
});

test("日本語コメントの直後がコードなら違反", () => {
  const v = checkSource("// 日本語\nfunc a() {}\n", f);
  assert.equal(v.length, 1);
  assert.match(v[0], /missing \/\/ en:/);
});

test("行末の日本語コメントに // en: が無ければ違反", () => {
  const v = checkSource("x := 1 // 日本語\n", f);
  assert.equal(v.length, 1);
  assert.match(v[0], /missing \/\/ en:/);
});

test("行末の日英併記は OK", () => {
  assert.deepEqual(checkSource("x := 1 // 日本語 // en: English\n", f), []);
});

test("文字列リテラル内の日本語は違反", () => {
  const v = checkSource('t.Fatal("失敗")\n', f);
  assert.equal(v.length, 1);
  assert.match(v[0], /japanese in string literal/);
});

test("// en: 行に日本語があれば違反", () => {
  const v = checkSource("// 日本語\n// en: 英語と日本語\n", f);
  assert.equal(v.length, 1);
});

test("英語だけのコメントは OK", () => {
  assert.deepEqual(checkSource("// just English\nfunc a() {}\n", f), []);
});

test("// en: より後ろに日本語コメントが残っていれば違反", () => {
  const v = checkSource("// en: English\n// 日本語\nfunc a() {}\n", f);
  assert.equal(v.length, 1);
});

test("空の // 行を含むブロックも 1 ブロックとして扱う", () => {
  const src = ["// 日本語", "//", "// 続き", "// en: English", "//", "// more", "func a() {}"].join("\n");
  assert.deepEqual(checkSource(src, f), []);
});

test("インデントが違うコメントは別ブロック", () => {
  const src = ["// 日本語", "// en: English", "\t// 日本語", "func a() {}"].join("\n");
  assert.equal(checkSource(src, f).length, 1);
});

test("文字列内の // はコメントとみなさない", () => {
  assert.deepEqual(checkSource('u := "https://x" // plain\n', f), []);
  const v = checkSource('u := "https://x" // 日本語\n', f);
  assert.equal(v.length, 1);
  assert.match(v[0], /missing \/\/ en:/);
});

test("raw 文字列内の日本語は違反、//bilingual:ignore で除外", () => {
  assert.equal(checkSource("s := `日本語`\n", f).length, 1);
  assert.deepEqual(checkSource("s := `日本語` //bilingual:ignore\n", f), []);
});

test("複数行 raw 文字列の中の // 行はコメント扱いしない", () => {
  const src = "s := `\n// 日本語\n` //bilingual:ignore\n";
  // 日本語は文字列内なので string literal 違反(ignore は別行のため効かない)
  const v = checkSource(src, f);
  assert.equal(v.length, 1);
  assert.match(v[0], /japanese in string literal/);
});

test("rune リテラルの '\"' で文字列が始まったと誤認しない", () => {
  assert.deepEqual(checkSource("c := '\"' // plain\n", f), []);
});

test("ブロックコメント内の日本語は違反", () => {
  const v = checkSource("/* 日本語 */\n", f);
  assert.equal(v.length, 1);
  assert.match(v[0], /block comment/);
});

test("行末マーカーは厳密に ` // en: ` + 非空の英文のみ", () => {
  for (const src of ["x // 日本語 // en:x", "x // 日本語 // en:", "x // 日本語 // en: ", "x // 日本語 // en:\tEnglish"]) {
    assert.equal(checkSource(src + "\n", f).length, 1, src);
  }
  assert.deepEqual(checkSource("x // 日本語 // en: English\n", f), []);
});
