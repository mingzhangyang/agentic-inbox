import { describe, expect, it } from "vitest";
import { buildReferencesChain, buildQuotedReplyBlock, buildThreadingHeaders, textToHtml, validateSender, SenderValidationError } from "../workers/lib/email-helpers";

describe("email safety helpers", () => {
	it("builds a bounded reply reference chain", () => {
		const result = buildReferencesChain({
			id: "local-id",
			message_id: "message@example.com",
			email_references: JSON.stringify(["prior@example.com"]),
			thread_id: "thread-1",
		} as never);
		expect(result.originalMsgId).toBe("message@example.com");
		expect(result.references).toEqual(["prior@example.com", "message@example.com"]);
		expect(result.threadId).toBe("thread-1");
	});

	it("keeps the References header within the provider limit", () => {
		const references = Array.from({ length: 100 }, (_, index) => `message-${index}-${"x".repeat(40)}@example.com`);
		const headers = buildThreadingHeaders(references[99], references);
		expect(headers.References.length).toBeLessThanOrEqual(2048);
		expect(headers.References.startsWith(`<${references[0]}> `)).toBe(true);
		expect(headers.References.endsWith(`<${references[98]}> <${references[99]}>`)).toBe(true);
		expect(headers["In-Reply-To"]).toBe(`<${references[99]}>`);
	});

	it("leaves out threading headers it cannot express", () => {
		expect(buildThreadingHeaders("", [])).toEqual({});
		expect(buildThreadingHeaders("a\r\nBcc: x@example.com", ["<b@example.com>"])).toEqual({
			"In-Reply-To": "<aBcc:x@example.com>",
			References: "<b@example.com>",
		});
	});

	it("escapes plain text and quoted content", () => {
		expect(textToHtml("<script>alert(1)</script>")).not.toContain("<script>alert");
		expect(buildQuotedReplyBlock({ sender: "<attacker>", body: "<img src=x onerror=alert(1)>" })).not.toContain("onerror=alert");
	});

	it("requires the mailbox address as the sender", () => {
		expect(() => validateSender("to@example.com", "other@example.com", "sender@example.com")).toThrow(SenderValidationError);
	});
});
