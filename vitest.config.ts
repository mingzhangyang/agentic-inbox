import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		passWithNoTests: false,
		projects: [
			{
				test: {
					name: "unit",
					include: ["tests/*.test.ts"],
					environment: "node",
				},
			},
			{
				// Runs inside workerd with local Durable Objects and R2. Bindings are
				// declared here rather than read from wrangler.jsonc because the AI
				// binding is always remote and would require a Cloudflare login.
				plugins: [
					cloudflareTest({
						main: "./tests/workers/entry.ts",
						miniflare: {
							compatibilityDate: "2026-08-10",
							compatibilityFlags: ["nodejs_compat"],
							bindings: { DOMAINS: "example.com", DRY_RUN_EMAILS: "false" },
							r2Buckets: ["BUCKET"],
							durableObjects: {
								MAILBOX: { className: "MailboxDO", useSQLite: true },
								EMAIL_AGENT: { className: "EmailAgent", useSQLite: true },
							},
						},
					}),
				],
				test: {
					name: "workers",
					include: ["tests/workers/**/*.test.ts"],
				},
			},
		],
	},
});
