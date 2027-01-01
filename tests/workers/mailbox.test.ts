import { env as testEnv } from "cloudflare:workers";
import { describe, expect, it, vi } from "vitest";
import { app } from "../../workers/index";
import { processAutoDraftMessage, type AutoDraftQueueMessage } from "../../workers/lib/agent-jobs";
import { getMailboxStub } from "../../workers/lib/email-helpers";
import { processOutboundMessage, type OutboundQueueMessage } from "../../workers/lib/outbox";
import type { Env } from "../../workers/types";

const env = testEnv as unknown as Env;

function request(method: string, path: string, body?: unknown, bindings: Env = env) {
	return app.request(`/api/v1${path}`, {
		method,
		...(body ? { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
	}, bindings);
}

async function createMailbox(email: string) {
	expect((await request("POST", "/mailboxes", { email, name: "Test" })).status).toBe(201);
	return getMailboxStub(env, email);
}

function inboundEmail(mailbox: string, id: string = crypto.randomUUID()) {
	return {
		id, subject: "Hello", sender: "sender@example.net", recipient: mailbox,
		date: new Date().toISOString(), body: "Hello, can we meet on Tuesday please?",
		thread_id: id, message_id: `${id}@example.net`,
	};
}

function queueMessage<T>(body: T) {
	return { body, ack: vi.fn(), retry: vi.fn() };
}

describe("mailbox deletion", () => {
	it("deletes a mailbox whose agent was never opened", async () => {
		const mailbox = "never-opened@example.com";
		const stub = await createMailbox(mailbox);
		await stub.createInboundEmail(inboundEmail(mailbox), []);

		expect((await request("DELETE", `/mailboxes/${mailbox}`)).status).toBe(204);
		expect((await request("GET", `/mailboxes/${mailbox}`)).status).toBe(404);
	});

	it("reports success for every mailbox when many are deleted at once", async () => {
		const mailboxes = Array.from({ length: 25 }, (_, index) => `bulk-${index}@example.com`);
		await Promise.all(mailboxes.map(createMailbox));
		const responses = await Promise.all(mailboxes.map((mailbox) => request("DELETE", `/mailboxes/${mailbox}`)));
		expect(responses.map((response) => response.status)).toEqual(mailboxes.map(() => 204));
	}, 20_000);

	it("keeps the mail when clearing the agent fails, and succeeds on retry", async () => {
		const mailbox = "agent-fails@example.com";
		const stub = await createMailbox(mailbox);
		await stub.createInboundEmail(inboundEmail(mailbox), []);

		const failingAgent = {
			idFromName: () => ({}),
			get: () => ({ setName: async () => undefined, fetch: async () => new Response(null, { status: 500 }) }),
		};
		const failed = await request("DELETE", `/mailboxes/${mailbox}`, undefined, { ...env, EMAIL_AGENT: failingAgent } as unknown as Env);
		expect(failed.status).toBe(500);
		expect(await stub.getEmails({ folder: "inbox" })).toHaveLength(1);

		expect((await request("DELETE", `/mailboxes/${mailbox}`)).status).toBe(204);
	});

	it("lets the same address be created again, empty and working", async () => {
		const mailbox = "recreated@example.com";
		const first = await createMailbox(mailbox);
		await first.createInboundEmail(inboundEmail(mailbox), []);
		expect((await request("DELETE", `/mailboxes/${mailbox}`)).status).toBe(204);

		const second = await createMailbox(mailbox);
		expect(await second.getEmails({ folder: "inbox" })).toHaveLength(0);
		await expectAutoDraft(mailbox);
	});
});

async function expectAutoDraft(mailbox: string) {
	const stub = getMailboxStub(env, mailbox);
	const email = inboundEmail(mailbox);
	await stub.createInboundEmail(email, []);
	const message = queueMessage<AutoDraftQueueMessage>({
		mailboxId: mailbox, emailId: email.id, sender: email.sender, subject: email.subject, threadId: email.thread_id,
	});
	await processAutoDraftMessage(message as never, env);

	expect(message.retry).not.toHaveBeenCalled();
	expect(message.ack).toHaveBeenCalledOnce();
	const drafts = await stub.getEmails({ folder: "draft" });
	expect(drafts).toHaveLength(1);
	expect(drafts[0]).toMatchObject({ recipient: "sender@example.net", in_reply_to: email.id });
}

describe("auto-draft", () => {
	it("drafts a reply for a mailbox whose agent was never opened", async () => {
		const mailbox = "auto-draft@example.com";
		await createMailbox(mailbox);
		await expectAutoDraft(mailbox);
	});
});

describe("outbound delivery", () => {
	it("sends without a Message-ID header and stores the one the provider assigns", async () => {
		const mailbox = "outbound@example.com";
		const stub = await createMailbox(mailbox);
		const id = crypto.randomUUID();
		await stub.createOutboundEmail(mailbox, {
			id, subject: "Hi", sender: mailbox, recipient: "a@example.net, b@example.net",
			date: new Date().toISOString(), body: "Body", body_format: "text",
			in_reply_to: "original@example.net", email_references: JSON.stringify(["original@example.net"]),
			thread_id: id, message_id: `${id}@example.com`,
		}, [], "operation-1", "key-1", "hash-1");

		const send = vi.fn(async (_message: Record<string, unknown>) => ({ messageId: "<assigned@example.com>" }));
		const message = queueMessage<OutboundQueueMessage>({ mailboxId: mailbox, operationId: "operation-1" });
		await processOutboundMessage(message as never, { ...env, EMAIL: { send } } as unknown as Env);

		expect(message.ack).toHaveBeenCalledOnce();
		expect(send).toHaveBeenCalledOnce();
		expect(send.mock.calls[0][0]).toMatchObject({
			to: ["a@example.net", "b@example.net"],
			headers: { "In-Reply-To": "<original@example.net>", References: "<original@example.net>" },
		});
		expect(send.mock.calls[0][0].headers).not.toHaveProperty("Message-ID");
		expect(await stub.getOutboundStatus("operation-1")).toMatchObject({ status: "sent" });
		expect(await stub.getEmail(id)).toMatchObject({ delivery_status: "sent", message_id: "assigned@example.com" });
	});
});
