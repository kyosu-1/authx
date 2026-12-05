import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { docsLoader, i18nLoader } from '@astrojs/starlight/loaders';
import { docsSchema, i18nSchema } from '@astrojs/starlight/schema';

export const collections = {
	docs: defineCollection({
		loader: docsLoader(),
		schema: docsSchema({
			extend: z.object({
				/** この記事が根拠とする仕様（site/src/data/specs.ts の ID） */
				specs: z.array(z.string()).optional(),
				/** 仕様の記述と突き合わせて内容を確認した日 */
				verified: z.coerce.date().optional(),
				/** 想定読者 */
				audience: z.enum(['client', 'server', 'both']).optional(),
			}),
		}),
	}),
	i18n: defineCollection({
		loader: i18nLoader(),
		schema: i18nSchema({
			extend: z.object({
				'authx.pageMeta.audience': z.string(),
				'authx.pageMeta.specs': z.string(),
				'authx.pageMeta.verified': z.string(),
				'authx.audience.client': z.string(),
				'authx.audience.server': z.string(),
				'authx.audience.both': z.string(),
				'authx.specTable.spec': z.string(),
				'authx.specTable.title': z.string(),
				'authx.specTable.org': z.string(),
				'authx.specTable.status': z.string(),
				'authx.specTable.group.webauthn': z.string(),
				'authx.specTable.other': z.string(),
				'authx.status.standard': z.string(),
				'authx.status.bcp': z.string(),
				'authx.status.informational': z.string(),
				'authx.status.draft': z.string(),
				'authx.status.final': z.string(),
				'authx.status.recommendation': z.string(),
				'authx.goCode.viewOnGitHub': z.string(),
			}),
		}),
	}),
};
