// ビルド済みの dist/ を走査し、サイト内リンク（相対・絶対・#アンカー）がすべて解決できるか確認する。
// 使い方: node scripts/check-links.mjs [distDir]
import fs from 'node:fs';
import path from 'node:path';

const dist = path.resolve(process.argv[2] ?? 'dist');
const base = '/authx/';

/** dist 以下の HTML ファイルを列挙 */
function walk(dir) {
	return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
		const p = path.join(dir, e.name);
		return e.isDirectory() ? walk(p) : p.endsWith('.html') ? [p] : [];
	});
}

const files = walk(dist);
const idCache = new Map();
function idsOf(file) {
	if (!idCache.has(file)) {
		const html = fs.readFileSync(file, 'utf8');
		idCache.set(file, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => decode(m[1]))));
	}
	return idCache.get(file);
}
function decode(s) {
	try {
		return decodeURIComponent(s.replace(/&amp;/g, '&'));
	} catch {
		return s;
	}
}

/** URL パス（/authx/... ）を dist 内のファイルに対応づける */
function resolveFile(urlPath) {
	if (!urlPath.startsWith(base)) return null;
	let rel = decode(urlPath.slice(base.length));
	const candidates = [path.join(dist, rel), path.join(dist, rel, 'index.html')];
	return candidates.find((c) => fs.existsSync(c) && fs.statSync(c).isFile()) ?? null;
}

const enBase = base + 'en/';
/** 言語越境の検査の対象外にするパス（アセット・生成物・拡張子付きファイル） */
function isCrossLangExempt(pathname) {
	if (pathname.startsWith(base + 'pagefind') || pathname.startsWith(base + '_astro')) return true;
	const last = pathname.split('/').pop() ?? '';
	return /\.[A-Za-z0-9]+$/.test(last) && !last.endsWith('.html');
}

let errors = 0;
for (const file of files) {
	const html = fs.readFileSync(file, 'utf8');
	// このページ自身の URL
	const relPath = path.relative(dist, file).split(path.sep).join('/');
	const pageUrl = new URL(base + relPath.replace(/index\.html$/, ''), 'https://site.invalid');
	for (const m of html.matchAll(/<a\s[^>]*href="([^"]+)"/g)) {
		const href = m[1].replace(/&amp;/g, '&');
		if (/^(https?:|mailto:|data:|javascript:)/.test(href) && !href.startsWith('https://site.invalid')) continue;
		const url = new URL(href, pageUrl);
		if (url.host !== 'site.invalid') continue;
		// 言語越境: 英語ページ（/authx/en/）は日本語ページへ、日本語ページは英語ページへリンクしない。
		// 言語切り替えは <select><option> で描画され <a> ではないため、ここには現れない。
		if (!isCrossLangExempt(url.pathname) && url.pathname.startsWith(base)) {
			const fromEn = pageUrl.pathname.startsWith(enBase);
			const toEn = url.pathname === base + 'en' || url.pathname.startsWith(enBase);
			if (fromEn && !toEn && resolveFile(url.pathname)) {
				console.error(`✗ ${relPath}: 英語ページから日本語ページへのリンクです: ${href}`);
				errors++;
				continue;
			}
			if (!fromEn && toEn) {
				console.error(`✗ ${relPath}: 日本語ページから英語ページへのリンクです: ${href}`);
				errors++;
				continue;
			}
		}
		const target = resolveFile(url.pathname);
		if (!target) {
			// 404 ページや Pagefind など、サイト外の生成物は除外
			if (url.pathname.startsWith(base + '_') || url.pathname.startsWith(base + 'pagefind')) continue;
			console.error(`✗ ${relPath}: リンク先がありません: ${href}`);
			errors++;
			continue;
		}
		if (url.hash && url.hash !== '#' && url.hash !== '#_top' && target.endsWith('.html')) {
			const id = decode(url.hash.slice(1));
			if (!idsOf(target).has(id)) {
				console.error(`✗ ${relPath}: アンカーがありません: ${href}`);
				errors++;
			}
		}
	}
}
if (errors > 0) {
	console.error(`\n${errors} 件のリンク切れがあります`);
	process.exit(1);
}
console.log(`✓ ${files.length} ページのサイト内リンクを確認しました`);
