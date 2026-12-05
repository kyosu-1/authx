// Go ソースの日本語コメントに英語 (// en:) が併記されているかを検査する。
// en: Checks that every Japanese Go comment has an English `// en:` counterpart.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const JA = /[぀-ヿ㐀-鿿＀-￯]/;
const EN_LINE = /^\s*\/\/ en:( |$)/;
const IGNORE = "//bilingual:ignore";

// 1 行を走査して、文字列の中身・コメント位置・ブロックコメントの内容を取り出す。
// state は行をまたぐ状態 ({ raw, block })。
function scanLine(line, state) {
  let str = ""; // 文字列リテラル (および raw 文字列) の中身
  let blockText = ""; // /* */ の中身
  let commentAt = -1; // 行コメント `//` の開始位置
  let i = 0;
  while (i < line.length) {
    const c = line[i];
    if (state.block) {
      const end = line.indexOf("*/", i);
      if (end < 0) { blockText += line.slice(i); i = line.length; }
      else { blockText += line.slice(i, end); state.block = false; i = end + 2; }
    } else if (state.raw) {
      const end = line.indexOf("`", i);
      if (end < 0) { str += line.slice(i); i = line.length; }
      else { str += line.slice(i, end); state.raw = false; i = end + 1; }
    } else if (c === "/" && line[i + 1] === "/") {
      commentAt = i;
      break;
    } else if (c === "/" && line[i + 1] === "*") {
      state.block = true;
      i += 2;
    } else if (c === "`") {
      state.raw = true;
      i++;
    } else if (c === '"' || c === "'") {
      i++;
      while (i < line.length && line[i] !== c) {
        if (line[i] === "\\") i++;
        str += line[i] ?? "";
        i++;
      }
      i++;
    } else {
      i++;
    }
  }
  return { str, blockText, commentAt };
}

export function checkSource(text, file) {
  const out = [];
  const lines = text.split("\n");
  const state = { raw: false, block: false };
  const info = lines.map((line) => {
    const startedInCode = !state.raw && !state.block;
    const r = scanLine(line, state);
    return { ...r, startedInCode };
  });

  // コメントブロック (同じインデントの連続する全行 `//` コメント) の検査
  let block = null; // { indent, lines: [{n, text}] }
  const flush = () => {
    if (!block) return;
    let lastJa = -1;
    block.lines.forEach((l, k) => {
      if (EN_LINE.test(l.text)) {
        if (JA.test(l.text)) out.push(`${file}:${l.n}: japanese in // en: line`);
      } else if (JA.test(l.text)) lastJa = k;
    });
    if (lastJa >= 0 && !block.lines.slice(lastJa + 1).some((l) => EN_LINE.test(l.text))) {
      out.push(`${file}:${block.lines[lastJa].n}: missing // en: after japanese comment`);
    }
    block = null;
  };

  lines.forEach((line, idx) => {
    const n = idx + 1;
    const { str, blockText, commentAt, startedInCode } = info[idx];
    const ignored = line.includes(IGNORE);
    const whole = startedInCode && !ignored && commentAt >= 0 && line.slice(0, commentAt).trim() === "";
    if (whole) {
      const indent = line.slice(0, commentAt);
      if (block && block.indent !== indent) flush();
      block ??= { indent, lines: [] };
      block.lines.push({ n, text: line });
      return;
    }
    flush();
    if (ignored) return;
    if (JA.test(str)) out.push(`${file}:${n}: japanese in string literal`);
    if (JA.test(blockText)) out.push(`${file}:${n}: japanese in block comment`);
    if (commentAt >= 0) {
      // サイトのフィルタと同じ厳密なマーカー ` // en: ` + 空でない英文のみ受け付ける
      const m = line.indexOf(" // en: ", commentAt);
      const ja = m < 0 ? line.slice(commentAt) : line.slice(commentAt, m);
      const en = m < 0 ? "" : line.slice(m + 8);
      if (m >= 0 && JA.test(en)) out.push(`${file}:${n}: japanese in // en: part`);
      else if (JA.test(ja) && (m < 0 || en.trim() === "")) {
        out.push(`${file}:${n}: missing // en: after trailing japanese comment`);
      }
    }
  });
  flush();
  return out;
}

function* walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== "node_modules" && e.name !== ".git") yield* walk(p); }
    else if (e.name.endsWith(".go")) yield p;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dirs = process.argv.length > 2 ? process.argv.slice(2) : ["learn", "practice"];
  const violations = [];
  for (const d of dirs) for (const f of walk(d)) violations.push(...checkSource(readFileSync(f, "utf8"), f));
  if (violations.length > 0) {
    console.error(violations.join("\n"));
    console.error(`\n${violations.length} bilingual violation(s)`);
    process.exit(1);
  }
  console.log("bilingual check passed");
}
