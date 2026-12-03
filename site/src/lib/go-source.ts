import fs from 'node:fs';
import path from 'node:path';

/**
 * リポジトリ直下からの相対パスで Go ソースを読み、`// #region <name>` 〜 `// #endregion <name>`
 * で囲まれた部分を取り出す。
 *
 * - region 名が見つからない場合はビルドエラーにする（記事とコードのずれを検知するため）
 * - 取り出した範囲に含まれる別の region マーカー行は除去する
 * - 共通のインデントを取り除く
 */

/** Astro のビルドは site/ で実行される前提。リポジトリ直下を返す */
export function repoRoot(): string {
	return path.resolve(process.cwd(), '..');
}

const markerRe = /^\s*\/\/\s*#(end)?region\b/;

export function readGoSource(file: string, region?: string): { code: string; startLine: number } {
	const abs = path.join(repoRoot(), file);
	if (!fs.existsSync(abs)) {
		throw new Error(`[GoCode] ファイルが見つかりません: ${file}`);
	}
	const lines = fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n').split('\n');

	if (!region) {
		const body = lines.filter((l) => !markerRe.test(l));
		return { code: trimBlank(body).join('\n'), startLine: 1 };
	}

	const startRe = new RegExp(`^\\s*//\\s*#region\\s+${escapeRe(region)}\\s*$`);
	const endRe = new RegExp(`^\\s*//\\s*#endregion\\s+${escapeRe(region)}\\s*$`);
	const start = lines.findIndex((l) => startRe.test(l));
	if (start < 0) throw new Error(`[GoCode] ${file} に region "${region}" がありません`);
	const endRel = lines.slice(start + 1).findIndex((l) => endRe.test(l));
	if (endRel < 0) throw new Error(`[GoCode] ${file} の region "${region}" に #endregion がありません`);

	const body = lines.slice(start + 1, start + 1 + endRel).filter((l) => !markerRe.test(l));
	return { code: dedent(trimBlank(body)).join('\n'), startLine: start + 2 };
}

function trimBlank(lines: string[]): string[] {
	let s = 0;
	let e = lines.length;
	while (s < e && lines[s].trim() === '') s++;
	while (e > s && lines[e - 1].trim() === '') e--;
	return lines.slice(s, e);
}

function dedent(lines: string[]): string[] {
	const indents = lines
		.filter((l) => l.trim() !== '')
		.map((l) => (l.match(/^[\t ]*/) ?? [''])[0]);
	if (indents.length === 0) return lines;
	let common = indents[0];
	for (const ind of indents) {
		let i = 0;
		while (i < common.length && i < ind.length && common[i] === ind[i]) i++;
		common = common.slice(0, i);
	}
	return lines.map((l) => (l.startsWith(common) ? l.slice(common.length) : l));
}

function escapeRe(s: string): string {
	return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
