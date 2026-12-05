import { test } from 'node:test';
import assert from 'node:assert/strict';
import { filterComments } from './go-source.ts';

const mixed = ['// 日本語', '// en: English', 'x := 1'];

test('ja drops en lines', () => {
	assert.deepEqual(filterComments(mixed, 'ja'), ['// 日本語', 'x := 1']);
});

test('en drops japanese lines and strips prefix', () => {
	assert.deepEqual(filterComments(mixed, 'en'), ['// English', 'x := 1']);
});

test('trailing comment', () => {
	const l = ['x := 1 // 日本語 // en: English'];
	assert.deepEqual(filterComments(l, 'ja'), ['x := 1 // 日本語']);
	assert.deepEqual(filterComments(l, 'en'), ['x := 1 // English']);
});

test('keeps // inside string literals', () => {
	const l = ['u := "https://a.example" // 日本語 // en: URL'];
	assert.deepEqual(filterComments(l, 'en'), ['u := "https://a.example" // URL']);
	assert.deepEqual(filterComments(l, 'ja'), ['u := "https://a.example" // 日本語']);
	const plain = ['u := "https://a.example"'];
	assert.deepEqual(filterComments(plain, 'ja'), plain);
	assert.deepEqual(filterComments(plain, 'en'), plain);
});

test('indentation preserved', () => {
	const l = ['\t// 日本語', '\t// en: English'];
	assert.deepEqual(filterComments(l, 'en'), ['\t// English']);
	assert.deepEqual(filterComments(l, 'ja'), ['\t// 日本語']);
});

test('ascii-only comments kept in both', () => {
	const l = ['// RFC 7636 §4.2'];
	assert.deepEqual(filterComments(l, 'ja'), l);
	assert.deepEqual(filterComments(l, 'en'), l);
});

test('godoc paragraphs', () => {
	const l = ['// 日本語', '//', '// 続き', '// en: English', '//', '// en: more'];
	assert.deepEqual(filterComments(l, 'en'), ['// English', '//', '// more']);
	assert.deepEqual(filterComments(l, 'ja'), ['// 日本語', '//', '// 続き']);
});

test('en marker without trailing space', () => {
	const l = ['// 日本語', '// en:', '// en: x'];
	assert.deepEqual(filterComments(l, 'en'), ['// x']);
	assert.deepEqual(filterComments(l, 'ja'), ['// 日本語']);
	const m = ['// 日本語', '// 続き', '// en: A', '// en:', '// en: B'];
	assert.deepEqual(filterComments(m, 'en'), ['// A', '//', '// B']);
});

test('region dedent after filtering', async () => {
	const fs = await import('node:fs');
	const os = await import('node:os');
	const path = await import('node:path');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-'));
	fs.mkdirSync(path.join(dir, 'site'));
	fs.writeFileSync(
		path.join(dir, 'x.go'),
		['// #region r', '\t// 日本語', '\t\t// en: English', '\t\tx := 1', '// #endregion r'].join('\n'),
	);
	const cwd = process.cwd();
	process.chdir(path.join(dir, 'site'));
	try {
		const { readGoSource } = await import('./go-source.ts');
		assert.equal(readGoSource('x.go', 'r', 'en').code, '// English\nx := 1');
		assert.equal(readGoSource('x.go', 'r', 'ja').code, '// 日本語\n\tx := 1');
	} finally {
		process.chdir(cwd);
	}
});
