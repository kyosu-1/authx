import { defineEcConfig } from '@astrojs/starlight/expressive-code';

export default defineEcConfig({
	// Starlight derives the <Code> block locale from the first URL segment without
	// stripping `base` (/authx/), so resolve it here. Everything else is the root locale (ja).
	getBlockLocale: ({ file }) => {
		const p =
			file.url && file.url.protocol !== 'file:'
				? file.url.pathname
				: (file.path ?? '').replace(/\\/g, '/');
		return /\/(authx|docs)\/en\//.test(p) ? 'en' : 'ja';
	},
});
