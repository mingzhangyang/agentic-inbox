import { env as testEnv } from "cloudflare:workers";
import { describe, expect, it, vi } from "vitest";
import { app, receiveEmail } from "../../workers/index";
import { getMailboxStub } from "../../workers/lib/email-helpers";
import type { Env } from "../../workers/types";

const env = {
	...testEnv,
	DOMAINS: "example.com,second.example",
	AUTO_DRAFT_QUEUE: { send: async () => undefined },
} as unknown as Env;

async function createMailbox(email: string) {
	const response = await app.request("/api/v1/mailboxes", {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ email, name: "Test" }),
	}, env);
	expect(response.status).toBe(201);
	return getMailboxStub(env, email);
}

async function receive(envelopeTo: string, headers: Record<string, string>) {
	const lines = Object.entries({ From: "sender@example.net", ...headers }).map(([name, value]) => `${name}: ${value}`);
	const raw = new TextEncoder().encode([...lines, "", "Hello, can we meet on Tuesday please?"].join("\r\n"));
	const ctx = { waitUntil: () => undefined } as unknown as ExecutionContext;
	await receiveEmail({ raw: new Response(raw).body!, rawSize: raw.length, to: envelopeTo }, env, ctx);
}

describe("inbound delivery", () => {
	it.each([
		["Cc", { To: "other@example.net", Cc: "cc@example.com" }, "cc@example.com", "other@example.net"],
		["Bcc or a mailing list", { To: "list@example.net" }, "bcc@example.com", "list@example.net"],
		["hidden recipients", { To: "undisclosed-recipients:;" }, "hidden@example.com", "hidden@example.com"],
		["no To header", {}, "no-to@example.com", "no-to@example.com"],
	])("delivers mail addressed by %s", async (_case, headers, mailbox, recipient) => {
		const stub = await createMailbox(mailbox);
		await receive(mailbox.toUpperCase(), { ...headers, Subject: "Hi", "Message-ID": `<${mailbox}-1>` });
		expect(await stub.getEmails({ folder: "inbox" })).toMatchObject([{ recipient }]);
	});

	it("delivers one message to each of our mailboxes it names", async () => {
		const first = await createMailbox("one@example.com");
		const second = await createMailbox("two@second.example");
		const headers = { To: "one@example.com, two@second.example", Subject: "Both", "Message-ID": "<both@example.net>" };
		await receive("one@example.com", headers);
		await receive("two@second.example", headers);
		expect(await first.getEmails({ folder: "inbox" })).toHaveLength(1);
		expect(await second.getEmails({ folder: "inbox" })).toHaveLength(1);
	});

	it("still refuses an address outside our domains", async () => {
		await expect(receive("x@elsewhere.example", { To: "x@elsewhere.example" })).rejects.toThrow("no valid recipient");
	});
});

describe("threading", () => {
	const threadIds = async (stub: ReturnType<typeof getMailboxStub>) =>
		new Set((await stub.getEmails({ limit: 100 })).map((email) => email.thread_id));

	it("keeps a conversation together across replies", async () => {
		const mailbox = "thread@example.com";
		const stub = await createMailbox(mailbox);
		await receive(mailbox, { To: mailbox, Subject: "Quote", "Message-ID": "<first@example.net>" });
		await receive(mailbox, { To: mailbox, Subject: "Re: Quote", "Message-ID": "<second@example.net>", "In-Reply-To": "<ours@example.com>", References: "<first@example.net> <ours@example.com>" });
		await receive(mailbox, { To: mailbox, Subject: "Re: Quote", "Message-ID": "<third@example.net>", "In-Reply-To": "<second@example.net>" });
		expect(await stub.getEmails({ folder: "inbox" })).toHaveLength(3);
		expect((await threadIds(stub)).size).toBe(1);
	});

	it("joins a reply to a conversation we started", async () => {
		const mailbox = "started@example.com";
		const stub = await createMailbox(mailbox);
		const id = crypto.randomUUID();
		await stub.createEmail("sent", {
			id, subject: "Proposal", sender: mailbox, recipient: "sender@example.net",
			date: new Date().toISOString(), body: "Body", thread_id: id, message_id: "assigned@example.com",
		}, []);
		await receive(mailbox, { To: mailbox, Subject: "Re: Proposal", "Message-ID": "<reply@example.net>", "In-Reply-To": "<assigned@example.com>", References: "<assigned@example.com>" });
		expect(await threadIds(stub)).toEqual(new Set([id]));
	});

	it("joins an original that arrives after its reply", async () => {
		const mailbox = "late@example.com";
		const stub = await createMailbox(mailbox);
		await receive(mailbox, { To: mailbox, Subject: "Re: Late", "Message-ID": "<reply-first@example.net>", References: "<original@example.net>" });
		await receive(mailbox, { To: mailbox, Subject: "Late", "Message-ID": "<original@example.net>" });
		expect((await threadIds(stub)).size).toBe(1);
	});

	it("keeps unrelated mail apart", async () => {
		const mailbox = "apart@example.com";
		const stub = await createMailbox(mailbox);
		await receive(mailbox, { To: mailbox, Subject: "One", "Message-ID": "<unrelated-1@example.net>" });
		await receive(mailbox, { To: mailbox, Subject: "Two", "Message-ID": "<unrelated-2@example.net>" });
		expect((await threadIds(stub)).size).toBe(2);
	});

	it("loads a very long thread", async () => {
		const stub = await createMailbox("long@example.com");
		for (let index = 0; index < 120; index++) {
			await stub.createInboundEmail({
				id: `long-${index}`, subject: "Long", sender: "sender@example.net", recipient: "long@example.com",
				date: new Date().toISOString(), body: "x", thread_id: "long-thread",
			}, []);
		}
		expect(await stub.getThreadEmails("long-thread")).toHaveLength(120);
	});
});

describe("send limit", () => {
	it("resets for a mailbox that sends regularly, and still caps a burst", async () => {
		const stub = await createMailbox("rate@example.com");
		const start = Date.now();
		const now = vi.spyOn(Date, "now");
		try {
			for (let index = 0; index < 150; index++) {
				now.mockReturnValue(start + index * 4.8 * 60 * 60 * 1000); // five a day for a month
				expect(await stub.checkSendRateLimit()).toBeNull();
			}
			now.mockReturnValue(start + 365 * 24 * 60 * 60 * 1000);
			for (let index = 0; index < 20; index++) expect(await stub.checkSendRateLimit()).toBeNull();
			expect(await stub.checkSendRateLimit()).toContain("per hour");
		} finally {
			now.mockRestore();
		}
	});
});
