import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { explainInvalidAccessToken, normalizeTeamDomain, parsePolicyAud } from "../workers/lib/access";

const TEAM = "https://team.cloudflareaccess.com";
const AUD = "a".repeat(64);
const { publicKey, privateKey } = await generateKeyPair("RS256");
const other = await generateKeyPair("RS256");
const jwks = { keys: [{ ...(await exportJWK(publicKey)), kid: "key-1", alg: "RS256" }] };

function sign({ aud = AUD, iss = TEAM, exp = "1h", key = privateKey, kid = "key-1" } = {}) {
	return new SignJWT({}).setProtectedHeader({ alg: "RS256", kid })
		.setIssuer(iss).setAudience([aud]).setIssuedAt().setExpirationTime(exp).sign(key);
}

beforeEach(() => {
	vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request) =>
		String(input instanceof Request ? input.url : input) === `${TEAM}/cdn-cgi/access/certs`
			? Response.json(jwks)
			: new Response("not found", { status: 404 })));
});
afterEach(() => vi.unstubAllGlobals());

describe("Access settings", () => {
	it.each([
		TEAM, `${TEAM}/`, "team.cloudflareaccess.com", ` ${TEAM}\n`, `"${TEAM}"`, `${TEAM}/cdn-cgi/access/certs`,
	])("accepts TEAM_DOMAIN written as %j", async (value) => {
		expect(normalizeTeamDomain(value)).toBe(TEAM);
		expect(await explainInvalidAccessToken(await sign(), normalizeTeamDomain(value), [AUD])).toBeNull();
	});

	it("treats a missing or unusable TEAM_DOMAIN as not configured", () => {
		for (const value of [undefined, "", "  ", '""', "my team"]) expect(normalizeTeamDomain(value)).toBe("");
	});

	it("accepts POLICY_AUD with stray quotes or whitespace, and several tags", () => {
		expect(parsePolicyAud(`"${AUD}"\n`)).toEqual([AUD]);
		expect(parsePolicyAud(`${AUD}, bbb`)).toEqual([AUD, "bbb"]);
		expect(parsePolicyAud(undefined)).toEqual([]);
		expect(parsePolicyAud(" , ")).toEqual([]);
	});
});

describe("Access token check", () => {
	const check = async (token: string | Promise<string>, team = TEAM, audiences = [AUD]) =>
		explainInvalidAccessToken(await token, team, audiences);

	it("accepts a token for any of the configured applications", async () => {
		expect(await check(sign({ aud: "bbb" }), TEAM, [AUD, "bbb"])).toBeNull();
	});

	it("names the setting that is wrong", async () => {
		expect(await check(sign({ aud: "other-app" }))).toMatch(/POLICY_AUD.*other-app/);
		expect(await check(sign({ iss: "https://old.cloudflareaccess.com" }))).toContain("TEAM_DOMAIN");
		expect(await check(sign(), "https://wrong.cloudflareaccess.com")).toContain("Check TEAM_DOMAIN");
		expect(await check(sign({ exp: "-1h" }))).toContain("expired");
	});

	it("rejects forged tokens without describing their contents", async () => {
		const forged = [sign({ key: other.privateKey, aud: "secret" }), sign({ key: other.privateKey, kid: "unknown", aud: "secret" }), "garbage", "a.b.c"];
		for (const token of forged) {
			const problem = await check(token);
			expect(problem).toBeTruthy();
			expect(problem).not.toContain("secret");
		}
	});
});
