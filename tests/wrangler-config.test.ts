import { describe, expect, it } from "vitest";
import { unstable_readConfig } from "wrangler";

const read = (env?: string) => unstable_readConfig({ config: "wrangler.jsonc", env }, { hideWarnings: true });

function bindingNames(config: ReturnType<typeof read>) {
	return {
		vars: Object.keys(config.vars).sort(),
		durableObjects: config.durable_objects.bindings.map((binding) => `${binding.name}:${binding.class_name}`).sort(),
		email: config.send_email.map((binding) => binding.name),
		buckets: config.r2_buckets.map((bucket) => bucket.binding),
		producers: config.queues.producers?.map((producer) => producer.binding).sort(),
		ai: config.ai?.binding,
		migrations: config.migrations.map((migration) => migration.tag),
	};
}

describe("wrangler environments", () => {
	const base = read();
	const environments = ["staging", "production"].map((name) => ({ name, config: read(name) }));

	it.each(environments)("$name declares every binding the Worker uses", ({ config }) => {
		expect(bindingNames(config)).toEqual(bindingNames(base));
	});

	it.each([{ name: "default", config: base }, ...environments])("$name consumes the queues it produces to", ({ config }) => {
		const produced = config.queues.producers?.map((producer) => producer.queue).sort();
		const consumed = config.queues.consumers?.map((consumer) => consumer.queue).sort();
		expect(consumed).toEqual(produced);
		// workers/app.ts routes batches by this suffix.
		expect(consumed?.filter((queue) => queue.endsWith("-auto-draft"))).toHaveLength(1);
	});

	it("does not share queues between environments", () => {
		const queues = [base, ...environments.map(({ config }) => config)]
			.flatMap((config) => config.queues.consumers?.map((consumer) => consumer.queue) ?? []);
		expect(new Set(queues).size).toBe(queues.length);
	});

	it("serves the same domains everywhere", () => {
		for (const { config } of environments) expect(config.vars.DOMAINS).toBe(base.vars.DOMAINS);
	});

	it("serves the app only on its custom domain, which no other environment claims", () => {
		expect(base.workers_dev).toBe(false);
		expect(base.routes).toEqual([{ pattern: "mail.orangely.xyz", custom_domain: true }]);
		for (const { config } of environments) {
			expect(config.routes).toEqual([]);
			expect(config.workers_dev).toBe(true);
		}
	});

	it("does not deliver real email from staging", () => {
		expect(base.vars.DRY_RUN_EMAILS).toBe("false");
		expect(environments.map(({ name, config }) => [name, config.vars.DRY_RUN_EMAILS])).toEqual([["staging", "true"], ["production", "false"]]);
	});
});
