// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';

const repo = 'https://github.com/kyosu-1/authx';

// https://astro.build/config
export default defineConfig({
	site: 'https://kyosu-1.github.io',
	base: '/authx',
	trailingSlash: 'always',
	integrations: [
		// astro-mermaid は Starlight より前に置く必要がある
		mermaid({
			theme: 'default',
			autoTheme: true,
			enableLog: false,
			mermaidConfig: {
				sequence: { mirrorActors: false, showSequenceNumbers: true },
			},
		}),
		starlight({
			title: { ja: 'authx', en: 'authx' },
			description:
				'認証認可の設計とプロトコルを、仕様の根拠と動くコードで解説するサイト',
			defaultLocale: 'root',
			locales: {
				root: { label: '日本語', lang: 'ja' },
				en: { label: 'English', lang: 'en' },
			},
			logo: { src: './src/assets/logo.svg', replacesTitle: false },
			favicon: '/favicon.svg',
			social: [{ icon: 'github', label: 'GitHub', href: repo }],
			editLink: { baseUrl: `${repo}/edit/main/site/` },
			lastUpdated: true,
			customCss: ['./src/styles/custom.css'],
			components: {
				PageTitle: './src/components/overrides/PageTitle.astro',
			},
			expressiveCode: {
				themes: ['github-dark-default', 'github-light-default'],
				styleOverrides: { borderRadius: '0.5rem', codeFontSize: '0.85rem' },
			},
			sidebar: [
				{ label: 'はじめに', translations: { en: 'Introduction' }, items: [{ autogenerate: { directory: 'intro' } }] },
				{ label: '基礎', translations: { en: 'Basics' }, items: [{ autogenerate: { directory: 'basics' } }] },
				{
					label: 'プロトコル解説', translations: { en: 'Protocols' },
					items: [
						{ label: 'OAuth 2.0', items: [{ autogenerate: { directory: 'protocols/oauth' } }] },
						{ label: 'OpenID Connect', items: [{ autogenerate: { directory: 'protocols/oidc' } }] },
						{ label: 'JWT / JOSE', items: [{ autogenerate: { directory: 'protocols/jose' } }] },
						{
							label: 'WebAuthn・パスキー', translations: { en: 'WebAuthn & Passkeys' },
							items: [{ autogenerate: { directory: 'protocols/webauthn' } }],
						},
					],
				},
				{ label: '使う側ガイド', translations: { en: 'Guides for app developers' }, items: [{ autogenerate: { directory: 'guides/client' } }] },
				{ label: '作る側ガイド', translations: { en: 'Guides for server builders' }, items: [{ autogenerate: { directory: 'guides/server' } }] },
				{ label: '参考実装', translations: { en: 'Reference implementation' }, items: [{ autogenerate: { directory: 'implementation' } }] },
				{ label: '仕様リファレンス', translations: { en: 'Spec reference' }, items: [{ autogenerate: { directory: 'reference' } }] },
			],
		}),
	],
});
