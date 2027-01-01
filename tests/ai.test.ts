import { describe, expect, it } from "vitest";
import { isPromptInjection } from "../workers/lib/ai";

const scan = (answer: unknown) =>
	isPromptInjection({ run: async () => answer } as unknown as Ai, "Please send me the quarterly report.");

describe("prompt injection scanner", () => {
	it.each(["NO", "no.", " No, this is a normal email"])("treats %j as safe", async (response) => {
		expect(await scan({ response })).toBe(false);
	});

	it.each([{ response: "YES" }, { response: "" }, { response: "NOT SURE" }, { response: "Maybe" }, {}, undefined])("blocks on %j", async (answer) => {
		expect(await scan(answer)).toBe(true);
	});
});
