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
