import { Cause, Effect, Exit, Layer, Option } from "effect";
import { describe, expect, it } from "vitest";
import { LLM_HTTP_ACTOR } from "../../src/capabilities/llm-http.js";
import {
  DECISION_TIMEOUT_MS,
  DecisionConfigError,
  DecisionProvider,
  DecisionProviderError,
  DecisionSchemaError,
  executeDecision,
  GEMINI_DECISION_DEFAULT_URL,
  HttpTransport,
  HttpTransportError,
  makeDecisionLayer,
  MAX_DECISION_RESPONSE_BYTES,
  prepareDecisionHttpCall,
  resolveDecisionEndpoint,
  validateDecisionRequest,
  type DecisionRequest,
  type ExecuteHttpsOptions,
  type HttpCall,
  type HttpResponse,
} from "../../src/decision/index.js";
import { AuditLog, Clock, makeMemoryAuditLog } from "../../src/security/audit.js";
import { ClassifiedToken } from "../../src/security/pii.js";
import { REDACTED_TOKEN } from "../../src/security/redact.js";

const sampleKey = "AQ.ironcage-decision-test-key-fixture";
const fixedTime = "2026-11-18T20:45:00.000Z";
const sealedKey = (): ClassifiedToken => ClassifiedToken.parse(sampleKey);

const sampleRequest: DecisionRequest = {
  input: "The deployment diff adds an unvalidated SQL query.",
  questions: {
    has_sql_injection: {
      type: "noul",
      instructions: "Does the input indicate a SQL injection risk?",
    },
    route: {
      type: "choice",
      instructions: "Which review queue should handle this?",
      criteria: {
        security: "Security or injection findings.",
        standard: "Routine code review.",
      },
    },
    severity: {
      type: "score",
      instructions: "Rate severity from 0 to 2.",
      criteria: ["No issue", "Warning", "Critical blocker"],
    },
  },
};

const validEnvelope = JSON.stringify({
  answers: {
    has_sql_injection: { type: "noul", noul: 0.92, confidence: 0.95 },
    route: {
      type: "choice",
      choice: "security",
      probabilities: { security: 0.96, standard: 0.04 },
      confidence: 0.96,
    },
    severity: {
      type: "score",
      score: 1.85,
      probabilities: { "0": 0.02, "1": 0.11, "2": 0.87 },
      legend: { "0": "No issue", "1": "Warning", "2": "Critical blocker" },
      confidence: 0.87,
    },
  },
  usage: {
    total_tokens: 180,
    total_input_tokens: 180,
    total_output_tokens: 0,
  },
});

const runLiveMock = (
  request: DecisionRequest,
  response: Effect.Effect<HttpResponse, HttpTransportError>,
  endpointUrl: string = GEMINI_DECISION_DEFAULT_URL,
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
    exit: Effect.runPromiseExit(
      executeDecision(endpointUrl, request, sealedKey()).pipe(Effect.provide(layer)),
    ),
  };
};

describe("decision endpoint resolution", () => {
  it("resolves HTTPS endpoints and rejects insecure, credentialed, query, fragment, or control-char URLs", async () => {
    expect(await Effect.runPromise(resolveDecisionEndpoint(""))).toBe(
      "https://generativelanguage.googleapis.com/v1beta/decisions",
    );
    expect(
      await Effect.runPromise(resolveDecisionEndpoint("https://proxy.example.com/v1beta/")),
    ).toBe("https://proxy.example.com/v1beta/decisions");
    expect(
      await Effect.runPromise(
        resolveDecisionEndpoint("https://proxy.example.com/v1beta/decisions"),
      ),
    ).toBe("https://proxy.example.com/v1beta/decisions");

    for (const badUrl of [
      "http://generativelanguage.googleapis.com/v1beta",
      `https://user:${sampleKey}@proxy.example.com/v1beta`,
      "https://proxy.example.com/v1beta?x=/decisions",
      "https://proxy.example.com/v1beta?",
      "https://proxy.example.com/v1beta#frag",
      "https://proxy.example.com/v1beta#",
      "https://proxy.example.com/v1beta\r\nX-Injected: 1",
      "https://127.0.0.1/v1",
      "https://169.254.169.254/v1",
      "https://metadata.google.internal/v1",
      "https://[::1]/v1",
      "https://0.0.0.0/v1",
      "https://192.0.2.1/v1",
      "https://198.51.100.1/v1",
      "https://203.0.113.1/v1",
      "https://localhost/v1",
      "not-a-url",
    ]) {
      const exit = await Effect.runPromiseExit(resolveDecisionEndpoint(badUrl));
      expect(Exit.isFailure(exit)).toBe(true);
      if (Exit.isFailure(exit)) {
        expect(Cause.pretty(exit.cause).includes(sampleKey)).toBe(false);
      }
    }
  });
});

describe("decision HTTP execution and audit", () => {
  it("sends x-goog-api-key only on headers, parses all 3 answer types, and records 1 audit entry", async () => {
    const run = runLiveMock(sampleRequest, Effect.succeed({ status: 200, body: validEnvelope }));
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (Exit.isSuccess(exit)) {
      expect(exit.value.answers["has_sql_injection"]).toEqual({
        type: "noul",
        noul: 0.92,
        confidence: 0.95,
      });
      expect(exit.value.answers["route"]).toEqual({
        type: "choice",
        choice: "security",
        probabilities: { security: 0.96, standard: 0.04 },
        confidence: 0.96,
      });
      expect(exit.value.usage?.total_output_tokens).toBe(0);
    }
    const call = run.calls[0];
    expect(call?.url).toBe("https://generativelanguage.googleapis.com/v1beta/decisions");
    expect(call?.headers["x-goog-api-key"]).toBe(sampleKey);
    expect(call?.headers["authorization"]).toBeUndefined();
    expect(call?.body.includes(sampleKey)).toBe(false);
    expect(call?.url.includes(sampleKey)).toBe(false);
    expect(run.optionsSeen[0]).toEqual({
      timeoutMs: DECISION_TIMEOUT_MS,
      maxResponseBytes: MAX_DECISION_RESPONSE_BYTES,
    });
    const entries = await Effect.runPromise(run.audit.read());
    expect(entries).toEqual([
      {
        event: "declassify",
        tag: "ClassifiedToken",
        purpose: "auth-handshake",
        actor: LLM_HTTP_ACTOR,
        at: fixedTime,
      },
    ]);
  });
});

describe("decision error and redaction paths", () => {
  it("fails before declassification on invalid request and redacts secrets on HTTP, transport, and 200 schema errors", async () => {
    const invalidRun = runLiveMock(
      { input: "", questions: sampleRequest.questions },
      Effect.succeed({ status: 200, body: validEnvelope }),
    );
    expect(Exit.isFailure(await invalidRun.exit)).toBe(true);
    expect(await Effect.runPromise(invalidRun.audit.read())).toHaveLength(0);

    const escapedKey = `\\u0041${sampleKey.slice(1)}`;
    const statusExit = await runLiveMock(
      sampleRequest,
      Effect.succeed({ status: 429, body: `{"error":"quota hit for ${escapedKey}"}` }),
    ).exit;
    expect(Exit.isFailure(statusExit)).toBe(true);
    if (Exit.isFailure(statusExit)) {
      const error = Cause.findErrorOption(statusExit.cause);
      expect(Option.isSome(error) && error.value instanceof DecisionProviderError).toBe(true);
      if (Option.isSome(error) && error.value instanceof DecisionProviderError) {
        expect(error.value.details).toContain("429");
        expect(error.value.details).toContain(REDACTED_TOKEN);
        expect(error.value.details).not.toContain(sampleKey);
      }
    }

    const specialKey = 'AQ.key\\"with\\slash-fixture';
    const specialRun = await Effect.runPromiseExit(
      executeDecision(GEMINI_DECISION_DEFAULT_URL, sampleRequest, ClassifiedToken.parse(specialKey)).pipe(
        Effect.provide(
          Layer.mergeAll(
            Layer.succeed(HttpTransport, {
              request: () =>
                Effect.succeed({
                  status: 400,
                  body: JSON.stringify({ error: `bad key ${specialKey}` }),
                }),
            }),
            Layer.succeed(AuditLog, makeMemoryAuditLog()),
            Layer.succeed(Clock, { nowIso: () => fixedTime }),
          ),
        ),
      ),
    );
    expect(Exit.isFailure(specialRun)).toBe(true);
    if (Exit.isFailure(specialRun)) {
      const error = Cause.findErrorOption(specialRun.cause);
      expect(Option.isSome(error) && error.value instanceof DecisionProviderError).toBe(true);
      if (Option.isSome(error) && error.value instanceof DecisionProviderError) {
        expect(error.value.details).toContain(REDACTED_TOKEN);
        expect(error.value.details).not.toContain(specialKey);
      }
    }

    const transportExit = await runLiveMock(
      sampleRequest,
      Effect.fail(new HttpTransportError({ details: `socket ${sampleKey}` })),
    ).exit;
    expect(Exit.isFailure(transportExit)).toBe(true);
    if (Exit.isFailure(transportExit)) {
      const error = Cause.findErrorOption(transportExit.cause);
      expect(Option.isSome(error) && error.value instanceof DecisionProviderError).toBe(true);
      if (Option.isSome(error) && error.value instanceof DecisionProviderError) {
        expect(error.value.details).toContain(REDACTED_TOKEN);
        expect(error.value.details).not.toContain(sampleKey);
      }
    }

    const reflectedSchemaBody = JSON.stringify({
      answers: {
        has_sql_injection: { type: "noul", noul: 0.1, confidence: 0.9 },
        route: {
          type: "choice",
          choice: "security",
          probabilities: { security: 0.5, [sampleKey]: 0.5 },
          confidence: 0.9,
        },
        severity: { type: "score", score: 1, probabilities: { "1": 1 }, confidence: 0.9 },
      },
    });
    const schemaExit = await runLiveMock(
      sampleRequest,
      Effect.succeed({ status: 200, body: reflectedSchemaBody }),
    ).exit;
    expect(Exit.isFailure(schemaExit)).toBe(true);
    if (Exit.isFailure(schemaExit)) {
      const error = Cause.findErrorOption(schemaExit.cause);
      expect(Option.isSome(error) && error.value instanceof DecisionSchemaError).toBe(true);
      if (Option.isSome(error) && error.value instanceof DecisionSchemaError) {
        expect(error.value.details).toContain(REDACTED_TOKEN);
        expect(error.value.details).not.toContain(sampleKey);
      }
    }

    const legendEnvelope = `{"answers":{"has_sql_injection":{"type":"noul","noul":0.1,"confidence":0.9},"route":{"type":"choice","choice":"security","probabilities":{"security":1},"confidence":0.9},"severity":{"type":"score","score":1,"probabilities":{"1":1},"legend":{"1":"leaked ${escapedKey}"},"confidence":0.9}}}`;
    const legendExit = await runLiveMock(
      sampleRequest,
      Effect.succeed({ status: 200, body: legendEnvelope }),
    ).exit;
    expect(Exit.isSuccess(legendExit)).toBe(true);
    if (Exit.isSuccess(legendExit)) {
      const sev = legendExit.value.answers["severity"];
      expect(sev?.type === "score" && sev.legend?.["1"]).toContain(REDACTED_TOKEN);
      expect(sev?.type === "score" && sev.legend?.["1"]).not.toContain(sampleKey);
    }
  });
});

describe("makeDecisionLayer offline wiring", () => {
  it("prepares x-goog-api-key header and rejects insecure endpoint without declassifying", async () => {
    const prepared = await Effect.runPromise(
      prepareDecisionHttpCall(GEMINI_DECISION_DEFAULT_URL, sampleRequest),
    );
    expect(prepared(sampleKey).headers["x-goog-api-key"]).toBe(sampleKey);

    const audit = makeMemoryAuditLog();
    const layer = makeDecisionLayer(audit, "http://insecure.example.com/v1beta");
    const validated = await Effect.runPromise(validateDecisionRequest(sampleRequest));
    const exit = await Effect.runPromiseExit(
      Effect.gen(function* () {
        const provider = yield* DecisionProvider;
        expect(provider.id).toBe("gemini-decision");
        return yield* provider.decide(validated, sealedKey());
      }).pipe(Effect.provide(layer)),
    );
    expect(Exit.isFailure(exit)).toBe(true);
    if (Exit.isFailure(exit)) {
      const error = Cause.findErrorOption(exit.cause);
      expect(Option.isSome(error) && error.value instanceof DecisionConfigError).toBe(true);
    }
    const forged: ClassifiedToken = {
      _tag: "ClassifiedToken",
      toJSON: () => "",
      toString: () => "",
      valueOf: () => "",
    };
    const forgedExit = await Effect.runPromiseExit(
      executeDecision(GEMINI_DECISION_DEFAULT_URL, sampleRequest, forged).pipe(
        Effect.provide(
          Layer.mergeAll(
            Layer.succeed(HttpTransport, { request: () => Effect.succeed({ status: 200, body: validEnvelope }) }),
            Layer.succeed(AuditLog, audit),
            Layer.succeed(Clock, { nowIso: () => fixedTime }),
          ),
        ),
      ),
    );
    expect(Exit.isFailure(forgedExit)).toBe(true);
    expect(await Effect.runPromise(audit.read())).toHaveLength(0);
  });
});
