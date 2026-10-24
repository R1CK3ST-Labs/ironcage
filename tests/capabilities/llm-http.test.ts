import { Cause, Effect, Exit, Layer, Option } from "effect";
import { describe, expect, it } from "vitest";
import { HttpTransport, completeReview, LLM_HTTP_ACTOR } from "../../src/capabilities/llm-http.js";
import { ReviewProviderError } from "../../src/review/errors.js";
import {
  resolveEndpoint,
  type HttpCall,
  type LlmEndpoint,
} from "../../src/review/llm-request.js";
import type { ReviewPrompt } from "../../src/review/prompt.js";
import { AuditLog, Clock, makeMemoryAuditLog } from "../../src/security/audit.js";
import { ClassifiedToken } from "../../src/security/pii.js";
import { REDACTED_TOKEN } from "../../src/security/redact.js";

const sampleCredential = "ironcage-review-test-key";
const fixedTime = "2026-10-24T03:00:00.000Z";

const prompt: ReviewPrompt = {
  system: "You are the independent reviewer. You are not the author.",
  user: "diff --git a/src/new.ts b/src/new.ts",
  model: "reviewer-model",
  sessionId: "11111111-1111-4111-8111-111111111111",
};

const token = (): ClassifiedToken => {
  const parsed = ClassifiedToken.safeParse(sampleCredential);
  if (!parsed.success) {
    throw new Error("token fixture was rejected");
  }
  return parsed.data;
};

const openAiEndpoint: LlmEndpoint = {
  kind: "openai",
  url: "https://api.openai.com/v1",
};

const anthropicEndpoint: LlmEndpoint = {
  kind: "anthropic",
  url: "https://api.anthropic.com/v1",
};

const modelText = '{"findings":[]}';

const openAiEnvelope = JSON.stringify({
  choices: [{ message: { content: modelText } }],
});

const anthropicEnvelope = JSON.stringify({
  content: [{ type: "text", text: modelText }],
});

const runCall = (
  endpoint: LlmEndpoint,
  response: Effect.Effect<{ readonly status: number; readonly body: string }, ReviewProviderError>,
) => {
  const calls: HttpCall[] = [];
  const audit = makeMemoryAuditLog();
  const layer = Layer.mergeAll(
    Layer.succeed(HttpTransport, {
      request: (call) =>
        Effect.gen(function* () {
          calls.push(call);
          return yield* response;
        }),
    }),
    Layer.succeed(AuditLog, audit),
    Layer.succeed(Clock, { nowIso: () => fixedTime }),
  );
  return {
    calls,
    audit,
    exit: Effect.runPromiseExit(completeReview(endpoint, prompt, token()).pipe(Effect.provide(layer))),
  };
};

const failureDetails = (exit: Exit.Exit<unknown, unknown>): string => {
  if (!Exit.isFailure(exit)) {
    return "";
  }
  const error = Cause.findErrorOption(exit.cause);
  if (!Option.isSome(error) || !(error.value instanceof ReviewProviderError)) {
    return "";
  }
  return error.value.details;
};

describe("llm http provider", () => {
  it("sends the key only on the openai authorization header", async () => {
    const run = runCall(openAiEndpoint, Effect.succeed({ status: 200, body: openAiEnvelope }));
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (Exit.isSuccess(exit)) {
      expect(exit.value).toBe(modelText);
    }
    const call = run.calls[0];
    expect(call?.url).toBe("https://api.openai.com/v1/chat/completions");
    expect(call?.headers["authorization"]).toBe(`Bearer ${sampleCredential}`);
    expect(call?.headers["x-ironcage-review-session"]).toBe(prompt.sessionId);
    expect(call?.body.includes(sampleCredential)).toBe(false);
    expect(call?.url.includes(sampleCredential)).toBe(false);
    expect(call?.body.split('"role":').length).toBe(3);
    const entries = await Effect.runPromise(run.audit.read());
    expect(entries).toHaveLength(1);
    expect(entries[0]?.purpose).toBe("auth-handshake");
    expect(entries[0]?.actor).toBe(LLM_HTTP_ACTOR);
    expect(JSON.stringify(entries).includes(sampleCredential)).toBe(false);
  });

  it("sends the key only on the anthropic api key header", async () => {
    const run = runCall(
      anthropicEndpoint,
      Effect.succeed({ status: 200, body: anthropicEnvelope }),
    );
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    const call = run.calls[0];
    expect(call?.url).toBe("https://api.anthropic.com/v1/messages");
    expect(call?.headers["x-api-key"]).toBe(sampleCredential);
    expect(call?.headers["authorization"]).toBeUndefined();
    expect(call?.body.includes(sampleCredential)).toBe(false);
    expect(call?.body.includes('"role":"user"')).toBe(true);
    expect(call?.body.includes('"role":"system"')).toBe(false);
  });

  it("redacts the key from provider and transport failures", async () => {
    const status = await runCall(
      openAiEndpoint,
      Effect.succeed({ status: 401, body: `denied ${sampleCredential}` }),
    ).exit;
    const statusDetails = failureDetails(status);
    expect(statusDetails.includes(sampleCredential)).toBe(false);
    expect(statusDetails.includes(REDACTED_TOKEN)).toBe(true);
    expect(statusDetails.includes("401")).toBe(true);

    const transport = await runCall(
      openAiEndpoint,
      Effect.fail(new ReviewProviderError({ details: `socket ${sampleCredential}` })),
    ).exit;
    const transportDetails = failureDetails(transport);
    expect(transportDetails.includes(sampleCredential)).toBe(false);
    expect(transportDetails.includes(REDACTED_TOKEN)).toBe(true);
  });
});

describe("endpoint configuration", () => {
  it("defaults to https and refuses credentials in the URL", async () => {
    const openai = await Effect.runPromise(resolveEndpoint("", ""));
    expect(openai).toEqual({ kind: "openai", url: "https://api.openai.com/v1" });
    const anthropic = await Effect.runPromise(resolveEndpoint("anthropic", ""));
    expect(anthropic.kind).toBe("anthropic");
    const insecure = await Effect.runPromiseExit(resolveEndpoint("openai", "http://example.com/v1"));
    expect(Exit.isFailure(insecure)).toBe(true);
    const leaked = `https://user:${sampleCredential}@example.com/v1`;
    const exit = await Effect.runPromiseExit(resolveEndpoint("openai", leaked));
    expect(Exit.isFailure(exit)).toBe(true);
    if (Exit.isFailure(exit)) {
      const rendered = Cause.pretty(exit.cause);
      expect(rendered.includes(sampleCredential)).toBe(false);
    }
  });
});
