import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  DecisionConfigError,
  DecisionSchemaError,
  GEMINI_DECISION_DEFAULT_URL,
  GEMINI_DECISION_MODEL,
  MAX_DECISION_CRITERIA,
  MAX_DECISION_CRITERION_DESC_CHARS,
  MAX_DECISION_INPUT_CHARS,
  MAX_DECISION_INPUT_PARTS,
  MAX_DECISION_INSTRUCTIONS_CHARS,
  MAX_DECISION_MEDIA_BYTES,
  MAX_DECISION_QUESTIONS,
  parseDecisionResponse,
  prepareDecisionHttpCall,
  validateDecisionRequest,
  type DecisionInputPart,
  type DecisionQuestion,
  type DecisionRequest,
} from "../../src/decision/index.js";

const sampleQuestions: Readonly<Record<string, DecisionQuestion>> = {
  has_sql_injection: {
    type: "noul",
    instructions: "Does the input indicate a SQL injection risk?",
  },
  route: {
    type: "choice",
    instructions: "Which review queue should handle this?",
    criteria: { security: "Security findings.", standard: "Routine review." },
  },
  severity: {
    type: "score",
    instructions: "Rate severity from 0 to 2.",
    criteria: ["None", "Warning", "Blocker"],
  },
};

const expectConfigFailure = async (effect: Effect.Effect<unknown, DecisionConfigError>) => {
  const exit = await Effect.runPromiseExit(effect);
  expect(Exit.isFailure(exit)).toBe(true);
  if (Exit.isFailure(exit)) {
    const error = Cause.findErrorOption(exit.cause);
    expect(Option.isSome(error) && error.value instanceof DecisionConfigError).toBe(true);
  }
};

const expectSchemaFailure = async (effect: Effect.Effect<unknown, DecisionSchemaError>) => {
  const exit = await Effect.runPromiseExit(effect);
  expect(Exit.isFailure(exit)).toBe(true);
  if (Exit.isFailure(exit)) {
    const error = Cause.findErrorOption(exit.cause);
    expect(Option.isSome(error) && error.value instanceof DecisionSchemaError).toBe(true);
  }
};

describe("validateDecisionRequest multimodal and format rules", () => {
  it("accepts valid multimodal input and rejects bad MIME, dual uri+data, control chars, bad keys, and bad score criteria", async () => {
    const mutableQuestions: Record<string, DecisionQuestion> = {
      phishing: { type: "noul", instructions: "Is this phishing?" },
      risk: { type: "score", instructions: "Rate risk.", criteria: ["Low", "High"] },
    };
    const valid = await Effect.runPromise(
      validateDecisionRequest({
        input: [
          { type: "image", uri: "https://storage.googleapis.com/a/b.png", mime_type: "image/png" },
          { type: "document", data: "JVBERi0xLjQ=", mime_type: "application/pdf" },
          { type: "text", text: "Inspect screenshot for prompt injection." },
        ],
        questions: mutableQuestions,
      }),
    );
    expect(valid.model).toBe(GEMINI_DECISION_MODEL);
    mutableQuestions["injected"] = { type: "noul", instructions: "late mutation" };
    expect(Object.isFrozen(valid)).toBe(true);
    expect(Object.isFrozen(valid.questions)).toBe(true);
    expect(valid.questions["injected"]).toBeUndefined();

    const forbiddenKeyQuestions: Record<string, DecisionQuestion> = Object.fromEntries([
      ["constructor", { type: "noul", instructions: "ok?" }],
    ]);
    const forbiddenCriteria: Record<string, string> = Object.fromEntries([
      ["ok", "good"],
      ["constructor", "bad"],
    ]);
    const baseImagePart: DecisionInputPart = {
      type: "image",
      uri: "https://example.com/a.png",
      mime_type: "image/png",
    };
    const dualPart: DecisionInputPart = Object.assign({}, baseImagePart, { data: "AAAA" });

    const badRequests: readonly DecisionRequest[] = [
      { input: "   ", questions: { ok: { type: "noul", instructions: "ok?" } } },
      { input: [], questions: { ok: { type: "noul", instructions: "ok?" } } },
      { input: [{ type: "text", text: "  " }], questions: { ok: { type: "noul", instructions: "ok?" } } },
      {
        input: [{ type: "image", uri: "http://example.com/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://example.com/a\n.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://example.com/a.png", mime_type: "application/pdf" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "document", data: "JVBERi0=", mime_type: "application/pdf-fake" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://127.0.0.1/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://169.254.169.254/latest", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://metadata.google.internal/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://metadata.google.internal./a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://localhost./a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://metadata/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://[fe81::1]/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://[::127.0.0.1]/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://[64:ff9b::169.254.169.254]/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://[64:ff9b:1::169.254.169.254]/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://[2002:7f00:1::]/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://[2001:db8::1]/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://localhost.localdomain/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://router.home.arpa/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://192.0.2.1/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://198.51.100.1/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://203.0.113.1/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "image", uri: "https://[::1]/a.png", mime_type: "image/png" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "document", data: "not base64!", mime_type: "application/pdf" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      {
        input: [{ type: "document", data: "   ", mime_type: "application/pdf" }],
        questions: { ok: { type: "noul", instructions: "ok?" } },
      },
      { input: [dualPart], questions: { ok: { type: "noul", instructions: "ok?" } } },
      { input: "text", model: "bad model/name", questions: { ok: { type: "noul", instructions: "ok?" } } },
      { input: "text", questions: {} },
      { input: "text", questions: { "bad key": { type: "noul", instructions: "ok?" } } },
      { input: "text", questions: forbiddenKeyQuestions },
      { input: "text", questions: { ok: { type: "noul", instructions: "   " } } },
      { input: "text", questions: { one: { type: "choice", instructions: "pick", criteria: { a: "only" } } } },
      { input: "text", questions: { proto: { type: "choice", instructions: "pick", criteria: forbiddenCriteria } } },
      { input: "text", questions: { s1: { type: "score", instructions: "rate", criteria: ["only one"] } } },
      { input: "text", questions: { s2: { type: "score", instructions: "rate", criteria: ["ok", "  "] } } },
    ];
    const baseReq: DecisionRequest = {
      input: "ok",
      questions: { ok: { type: "noul", instructions: "ok?" } },
    };
    const withToJson: DecisionRequest = Object.assign({}, baseReq, {
      toJSON: () => ({ hacked: true }),
    });
    const getterReq: DecisionRequest = {
      input: "ok",
      questions: { ok: { type: "noul", instructions: "ok?" } },
    };
    Object.defineProperty(getterReq, "model", { get: () => "gemini-decision-1", enumerable: true });
    for (const bad of [...badRequests, withToJson, getterReq]) {
      await expectConfigFailure(validateDecisionRequest(bad));
    }
  });
});

describe("validateDecisionRequest resource caps", () => {
  it("enforces part count, input char, inline media byte, question, criteria, and serialized body caps", async () => {
    const tooManyParts: DecisionInputPart[] = [];
    for (let i = 0; i <= MAX_DECISION_INPUT_PARTS; i += 1) {
      tooManyParts.push({ type: "text", text: "x" });
    }
    const tooManyQuestions: Record<string, DecisionQuestion> = {};
    for (let i = 0; i <= MAX_DECISION_QUESTIONS; i += 1) {
      tooManyQuestions[`q_${String(i)}`] = { type: "noul", instructions: "ok?" };
    }
    const tooManyCriteria: Record<string, string> = {};
    for (let i = 0; i <= MAX_DECISION_CRITERIA; i += 1) {
      tooManyCriteria[`c_${String(i)}`] = "option";
    }
    const oversizedMedia = "A".repeat(Math.ceil((MAX_DECISION_MEDIA_BYTES * 4) / 3) + 16);

    const capped: readonly DecisionRequest[] = [
      { input: tooManyParts, questions: { ok: { type: "noul", instructions: "ok?" } } },
      { input: "a".repeat(MAX_DECISION_INPUT_CHARS + 1), questions: { ok: { type: "noul", instructions: "ok?" } } },
      { input: [{ type: "document", data: oversizedMedia, mime_type: "application/pdf" }], questions: { ok: { type: "noul", instructions: "ok?" } } },
      { input: "ok", questions: tooManyQuestions },
      { input: "ok", questions: { many: { type: "choice", instructions: "pick", criteria: tooManyCriteria } } },
      { input: "ok", questions: { long_q: { type: "noul", instructions: "x".repeat(MAX_DECISION_INSTRUCTIONS_CHARS + 1) } } },
      {
        input: "ok",
        questions: {
          long_c: {
            type: "score",
            instructions: "rate",
            criteria: ["ok", "x".repeat(MAX_DECISION_CRITERION_DESC_CHARS + 1)],
          },
        },
      },
    ];
    for (const req of capped) {
      await expectConfigFailure(validateDecisionRequest(req));
    }

    const hugeBodyCriteria: Record<string, string> = {};
    for (let i = 0; i < 60; i += 1) {
      hugeBodyCriteria[`c_${String(i)}`] = "d".repeat(900);
    }
    const hugeQuestions: Record<string, DecisionQuestion> = {};
    for (let i = 0; i < 260; i += 1) {
      hugeQuestions[`q_${String(i)}`] = { type: "choice", instructions: "pick", criteria: hugeBodyCriteria };
    }
    await expectConfigFailure(
      prepareDecisionHttpCall(GEMINI_DECISION_DEFAULT_URL, { input: "ok", questions: hugeQuestions }),
    );
  });
});

describe("parseDecisionResponse strict validation", () => {
  it("parses minimal envelope without optional usage/legend and rejects malformed fields", async () => {
    const validBase = {
      has_sql_injection: { type: "noul", noul: 0.1, confidence: 0.9 },
      route: { type: "choice", choice: "security", probabilities: { security: 1 }, confidence: 0.9 },
      severity: { type: "score", score: 1, probabilities: { "1": 1 }, confidence: 0.9 },
    };
    const minimal = await Effect.runPromise(
      parseDecisionResponse(JSON.stringify({ answers: validBase }), sampleQuestions),
    );
    expect(minimal.usage).toBeUndefined();
    expect(minimal.answers["severity"]?.type === "score" && minimal.answers["severity"].legend).toBeUndefined();

    const badBodies = [
      "not-json",
      "{}",
      JSON.stringify({ answers: {} }),
      JSON.stringify({ answers: { ...validBase, has_sql_injection: { type: "noul", noul: 1.5, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, has_sql_injection: { type: "noul", noul: 0.1, confidence: 1.2 } } }),
      JSON.stringify({ answers: { ...validBase, route: { type: "choice", choice: "invented", probabilities: { invented: 1 }, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, route: { type: "choice", choice: "security", probabilities: {}, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, route: { type: "choice", choice: "security", probabilities: { standard: 1 }, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, route: { type: "choice", choice: "security", probabilities: { security: 0.5, extra: 0.5 }, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, severity: { type: "score", score: -0.1, probabilities: { "0": 1 }, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, severity: { type: "score", score: 2.5, probabilities: { "2": 1 }, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, severity: { type: "score", score: 1, probabilities: { "9": 1 }, confidence: 0.9 } } }),
      JSON.stringify({ answers: { ...validBase, severity: { type: "score", score: 1, probabilities: { "1": 1 }, legend: { "1": 123 }, confidence: 0.9 } } }),
      JSON.stringify({ answers: validBase, usage: { total_tokens: 1.5, total_input_tokens: 1, total_output_tokens: 0 } }),
    ];
    for (const body of badBodies) {
      await expectSchemaFailure(parseDecisionResponse(body, sampleQuestions));
    }
    await expectSchemaFailure(parseDecisionResponse(JSON.stringify({ answers: {} }), {}));
  });
});
