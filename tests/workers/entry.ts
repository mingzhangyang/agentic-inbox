// Test Worker: the real API and Durable Objects, with Workers AI replaced by a
// deterministic fake because it has no local implementation.
import { EmailAgent as RealEmailAgent } from "../../workers/agent";
import { app } from "../../workers/index";
import { AGENT_MODEL } from "../../workers/lib/ai";
import type { Env } from "../../workers/types";

export { MailboxDO } from "../../workers/durableObject";

const fakeAi = {
	async run(model: string, inputs: { messages: Array<{ role: string; content: unknown }> }) {
		if (model !== AGENT_MODEL) {
			const system = String(inputs.messages[0]?.content);
			return { response: system.includes("Prompt Injection") ? "NO" : String(inputs.messages[1]?.content) };
		}
		const prompt = JSON.stringify(inputs.messages);
		const done = inputs.messages.some((message) => message.role === "tool");
		const emailId = prompt.match(/Email ID: ([0-9a-f-]+)/)?.[1];
		return {
			id: "chatcmpl-1", object: "chat.completion", created: 0, model,
			choices: [{
				index: 0,
				finish_reason: done ? "stop" : "tool_calls",
				message: done
					? { role: "assistant", content: "Drafted." }
					: {
						role: "assistant", content: null,
						tool_calls: [{
							id: "call-1", type: "function",
							function: {
								name: "draft_reply",
								arguments: JSON.stringify({ originalEmailId: emailId, to: "sender@example.net", subject: "Re: Hello", body: "Tuesday works for me, see you then." }),
							},
						}],
					},
			}],
			usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
		};
	},
};

export class EmailAgent extends RealEmailAgent {
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, { ...env, AI: fakeAi as unknown as Ai });
	}
}

export default app;
