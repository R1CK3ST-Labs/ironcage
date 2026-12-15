import { Cause, Effect, Exit, Layer, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  HttpTransport,
  HttpTransportError,
  LLM_HTTP_ACTOR,
  type ExecuteHttpsOptions,
  type HttpCall,
  type HttpResponse,
} from "../../src/capabilities/llm-http.js";
import { renderFailure, ReviewProviderError } from "../../src/review/errors.js";
import { MAX_RESPONSE_BYTES, REVIEW_TIMEOUT_MS } from "../../src/review/limits.js";
import { completeReview, makeReviewLayer } from "../../src/review/llm-provider.js";
import {
  buildHttpCall,
  GEMINI_DEFAULT_URL,
  prepareHttpCall,
  resolveEndpoint,
  type LlmEndpoint,
} from "../../src/review/llm-request.js";
import { readGeminiText, readProviderText } from "../../src/review/llm-response.js";
import type { ReviewPrompt } from "../../src/review/prompt.js";
import { ReviewProvider } from "../../src/review/provider.js";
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

const token = (): ClassifiedToken => ClassifiedToken.parse(sampleCredential);

const openAiEndpoint: LlmEndpoint = {
  kind: "openai",
  url: "https://api.openai.com/v1",
};

const anthropicEndpoint: LlmEndpoint = {
  kind: "anthropic",
  url: "https://api.anthropic.com/v1",
};

const geminiEndpoint: LlmEndpoint = {
  kind: "gemini",
  url: GEMINI_DEFAULT_URL,
};

const modelText = '{"findings":[]}';
const openAiEnvelope = JSON.stringify({ choices: [{ message: { content: modelText } }] });
const anthropicEnvelope = JSON.stringify({ content: [{ type: "text", text: modelText }] });
const geminiEnvelope = JSON.stringify({
  candidates: [{ content: { parts: [{ text: modelText }] } }],
});

const runCall = (
  endpoint: LlmEndpoint,
  response: Effect.Effect<HttpResponse, HttpTransportError>,
) => {
  const calls: HttpCall[] = [];
  const optionsSeen: Array<ExecuteHttpsOptions | undefined> = [];
  const audit = makeMemoryAuditLog();
  const layer = Layer.mergeAll(
    Layer.succeed(HttpTransport, {
      request: (call, options) =>
        Effect.gen(function* () {
          calls.push(call);
          optionsSeen.push(options);
          return yield* response;
        }),
    }),
    Layer.succeed(AuditLog, audit),
    Layer.succeed(Clock, { nowIso: () => fixedTime }),
  );
  return {
    calls,
    optionsSeen,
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

describe("review/llm-provider headers and audit", () => {
  it("sends the key only on the openai authorization header and passes review limits", async () => {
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
    expect(run.optionsSeen[0]).toEqual({
      timeoutMs: REVIEW_TIMEOUT_MS,
      maxResponseBytes: MAX_RESPONSE_BYTES,
    });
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
});

describe("review/llm-provider error handling and layers", () => {
  it("redacts the key from non-2xx responses and HttpTransportError failures", async () => {
    const status = await runCall(
      openAiEndpoint,
      Effect.succeed({ status: 401, body: `denied ${sampleCredential}` }),
    ).exit;
    const statusDetails = failureDetails(status);
    expect(statusDetails.includes(sampleCredential)).toBe(false);
    expect(statusDetails.includes(REDACTED_TOKEN)).toBe(true);
    expect(statusDetails.includes("401")).toBe(true);
    const hex = Buffer.from(sampleCredential, "utf8").toString("hex");
    const hexStatus = await runCall(
      openAiEndpoint,
      Effect.succeed({ status: 401, body: `denied ${hex}` }),
    ).exit;
    const hexDetails = failureDetails(hexStatus);
    expect(hexDetails.includes(hex)).toBe(false);
    expect(hexDetails.includes(sampleCredential)).toBe(false);
    expect(hexDetails.includes(REDACTED_TOKEN)).toBe(true);

    const transport = await runCall(
      openAiEndpoint,
      Effect.fail(new HttpTransportError({ details: `socket ${sampleCredential}` })),
    ).exit;
    const transportDetails = failureDetails(transport);
    expect(transportDetails.includes(sampleCredential)).toBe(false);
    expect(transportDetails.includes(REDACTED_TOKEN)).toBe(true);
  });

  it("redacts hex in a findings explanation before the model text is returned", async () => {
    const hex = Buffer.from(sampleCredential, "utf8").toString("hex");
    const findings = JSON.stringify({
      findings: [
        {
          severity: "warning",
          file: "src/a.ts",
          line: 1,
          rule: "demo-rule",
          explanation: `echo ${hex}`,
        },
      ],
    });
    const body = JSON.stringify({ choices: [{ message: { content: findings } }] });
    const exit = await runCall(openAiEndpoint, Effect.succeed({ status: 200, body })).exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (Exit.isSuccess(exit)) {
      expect(exit.value.includes(hex)).toBe(false);
      expect(exit.value.includes(sampleCredential)).toBe(false);
      expect(exit.value.includes(REDACTED_TOKEN)).toBe(true);
    }
  });

  it("scrubs JSON-escaped secrets decoded during response parsing", async () => {
    const escapedBody = '{"choices":[{"message":{"content":"leaked \\u0069roncage-review-test-key"}}]}';
    const run = runCall(openAiEndpoint, Effect.succeed({ status: 200, body: escapedBody }));
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (Exit.isSuccess(exit)) {
      expect(exit.value).toBe(`leaked ${REDACTED_TOKEN}`);
      expect(exit.value).not.toContain(sampleCredential);
    }
  });

  it("maps invalid JSON responses to ReviewProviderError", async () => {
    const run = runCall(openAiEndpoint, Effect.succeed({ status: 200, body: "not-json" }));
    const exit = await run.exit;
    expect(Exit.isFailure(exit)).toBe(true);
    expect(failureDetails(exit)).toContain("not valid JSON");
  });

  it("constructs a ReviewProvider layer with matching id", async () => {
    const audit = makeMemoryAuditLog();
    const layer = makeReviewLayer(anthropicEndpoint, audit);
    const provider = await Effect.runPromise(
      Effect.gen(function* () {
        return yield* ReviewProvider;
      }).pipe(Effect.provide(layer)),
    );
    expect(provider.id).toBe("anthropic");
  });
});

describe("endpoint configuration", () => {
  it("defaults to https and refuses credentials in the URL", async () => {
    const openai = await Effect.runPromise(resolveEndpoint("", ""));
    expect(openai).toEqual({ kind: "openai", url: "https://api.openai.com/v1" });
    const anthropic = await Effect.runPromise(resolveEndpoint("anthropic", ""));
    expect(anthropic.kind).toBe("anthropic");
    const gemini = await Effect.runPromise(resolveEndpoint("gemini", ""));
    expect(gemini).toEqual({ kind: "gemini", url: GEMINI_DEFAULT_URL });
    const customGemini = await Effect.runPromise(
      resolveEndpoint("gemini", "https://proxy.example.com/v1beta/"),
    );
    expect(customGemini).toEqual({ kind: "gemini", url: "https://proxy.example.com/v1beta" });
    const badKind = await Effect.runPromiseExit(resolveEndpoint("unknown", ""));
    expect(Exit.isFailure(badKind)).toBe(true);
    if (Exit.isFailure(badKind)) {
      expect(renderFailure(badKind.cause)).toContain("gemini");
    }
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

  it("rejects loopback, private, metadata hosts, and query or fragment parameters", async () => {
    for (const ssrfUrl of [
      "https://127.0.0.1/v1",
      "https://169.254.169.254/v1",
      "https://metadata.google.internal/v1",
      "https://[::1]/v1",
      "https://localhost/v1",
    ]) {
      const exit = await Effect.runPromiseExit(resolveEndpoint("openai", ssrfUrl));
      expect(Exit.isFailure(exit)).toBe(true);
    }

    for (const badParamUrl of [
      "https://api.example.com/v1?x=1",
      "https://api.example.com/v1#frag",
    ]) {
      const exit = await Effect.runPromiseExit(resolveEndpoint("openai", badParamUrl));
      expect(Exit.isFailure(exit)).toBe(true);
      if (Exit.isFailure(exit)) {
        expect(renderFailure(exit.cause)).toContain(
          "review base URL must not include query parameters or fragments",
        );
      }
    }
  });
});

describe("gemini provider", () => {
  it("sends x-goog-api-key header, generateContent JSON body, and sets layer id", async () => {
    const run = runCall(geminiEndpoint, Effect.succeed({ status: 200, body: geminiEnvelope }));
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (Exit.isSuccess(exit)) {
      expect(exit.value).toBe(modelText);
    }
    const call = run.calls[0];
    expect(call?.url).toBe(
      "https://generativelanguage.googleapis.com/v1beta/models/reviewer-model:generateContent",
    );
    expect(call?.headers["x-goog-api-key"]).toBe(sampleCredential);
    expect(call?.headers["authorization"]).toBeUndefined();
    expect(call?.headers["x-api-key"]).toBeUndefined();
    expect(call?.url).not.toContain(sampleCredential);
    expect(call?.body).not.toContain(sampleCredential);
    expect(JSON.parse(call?.body ?? "{}")).toEqual({
      system_instruction: { parts: [{ text: prompt.system }] },
      contents: [{ role: "user", parts: [{ text: prompt.user }] }],
      generationConfig: { temperature: 0, responseMimeType: "application/json" },
    });
    const entries = await Effect.runPromise(run.audit.read());
    expect(entries).toHaveLength(1);
    const layer = makeReviewLayer(geminiEndpoint, makeMemoryAuditLog());
    const provider = await Effect.runPromise(
      Effect.gen(function* () {
        return yield* ReviewProvider;
      }).pipe(Effect.provide(layer)),
    );
    expect(provider.id).toBe("gemini");
  });

  it("supports custom URL forms and fails closed before declassifying on bad models", async () => {
    const modelsCall = await Effect.runPromise(
      buildHttpCall({ kind: "gemini", url: "https://proxy.example.com/v1beta/models" }, prompt, sampleCredential),
    );
    expect(modelsCall.url).toBe("https://proxy.example.com/v1beta/models/reviewer-model:generateContent");
    const fullCall = await Effect.runPromise(
      buildHttpCall({ kind: "gemini", url: "https://proxy.example.com/v1beta/models/m:generateContent" }, prompt, sampleCredential),
    );
    expect(fullCall.url).toBe("https://proxy.example.com/v1beta/models/m:generateContent");

    for (const badModel of ["", "bad model", "../admin", "foo..bar", "models/m", "m?key=x", "m#f", "m%2f", "m\n"]) {
      const prepExit = await Effect.runPromiseExit(
        prepareHttpCall(geminiEndpoint, { ...prompt, model: badModel }),
      );
      expect(Exit.isFailure(prepExit)).toBe(true);
      const audit = makeMemoryAuditLog();
      const layer = Layer.mergeAll(
        Layer.succeed(HttpTransport, { request: () => Effect.succeed({ status: 200, body: geminiEnvelope }) }),
        Layer.succeed(AuditLog, audit),
        Layer.succeed(Clock, { nowIso: () => fixedTime }),
      );
      const runExit = await Effect.runPromiseExit(
        completeReview(geminiEndpoint, { ...prompt, model: badModel }, token()).pipe(Effect.provide(layer)),
      );
      expect(Exit.isFailure(runExit)).toBe(true);
      expect(failureDetails(runExit)).toContain("invalid");
      expect(await Effect.runPromise(audit.read())).toHaveLength(0);
    }
  });
});

describe("gemini response parsing", () => {
  it("concatenates text parts, skips non-text/thought parts, and redacts escaped keys", async () => {
    const multi = await Effect.runPromise(
      readGeminiText({
        candidates: [
          {
            content: {
              parts: [
                { thought: true, text: "internal" },
                { inlineData: { mimeType: "text/plain" } },
                { text: '{"fin' },
                { text: 'dings":[]}' },
              ],
            },
          },
        ],
      }),
    );
    expect(multi).toBe(modelText);

    const escaped = JSON.stringify({
      candidates: [{ content: { parts: [{ text: "leaked \\u0069roncage-review-test-key" }] } }],
    }).replace("\\\\u0069", "\\u0069");
    const run = runCall(geminiEndpoint, Effect.succeed({ status: 200, body: escaped }));
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (Exit.isSuccess(exit)) {
      expect(exit.value).toBe(`leaked ${REDACTED_TOKEN}`);
    }
  });

  it("rejects malformed or empty Gemini response envelopes", async () => {
    const badPayloads = [
      {},
      { candidates: [] },
      { candidates: [{}] },
      { candidates: [{ content: {} }] },
      { candidates: [{ content: { parts: [] } }] },
      { candidates: [{ content: { parts: ["not-obj"] } }] },
      { candidates: [{ content: { parts: [{ text: 123 }] } }] },
      { candidates: [{ content: { parts: [{ text: "   " }] } }] },
      { candidates: [{ content: { parts: [{ inlineData: {} }] } }] },
    ];
    for (const payload of badPayloads) {
      const exit = await Effect.runPromiseExit(readProviderText("gemini", payload));
      expect(Exit.isFailure(exit)).toBe(true);
    }
  });
});
