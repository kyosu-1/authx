import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { docsLoader } from '@astrojs/starlight/loaders';
import { docsSchema } from '@astrojs/starlight/schema';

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
};
