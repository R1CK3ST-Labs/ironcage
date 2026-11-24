import path from "node:path";
import { Effect, Layer } from "effect";
import { describe, expect, it } from "vitest";
import {
  runFastGatePreflight,
  runGateCommand,
  type GateCliContext,
} from "../../scripts/cli-gate.mjs";
import {
  DecisionProvider,
  DecisionProviderError,
  DIFF_SEVERITY_QUESTION_ID,
  PROMPT_INJECTION_QUESTION_ID,
} from "../../src/decision/index.js";
import {
  AUTHOR_MODEL_ENV,
  DECISION_BASE_URL_ENV,
  DECISION_CREDENTIAL_ENV,
  REVIEW_MODEL_ENV,
} from "../../src/review/env-names.js";
import { runIroncage, withTempDir, withTempDirAsync, writeText } from "../review/cli-harness.mjs";

const invalidPrefixFixture = "sk-wrong-prefix-for-gemini-fixture";
const validPrefixFixture = "AQ.ironcage-decision-cli-fixture-12345";

const makeCtx = (
  overrides: Partial<GateCliContext>,
): { readonly ctx: GateCliContext; readonly out: string[]; readonly err: string[] } => {
  const out: string[] = [];
  const err: string[] = [];
  const ctx: GateCliContext = {
    mode: "env",
    platform: "linux",
    helperPath: "",
    decisionEnvSecret: validPrefixFixture,
    providerEnvSecret: "",
    reviewProvider: "openai",
    decisionBaseUrl: "",
    isStdinTty: true,
    writeOut: (text) => out.push(text),
    writeErr: (text) => err.push(text),
    ...overrides,
  };
  return { ctx, out, err };
};

describe("ironcage gate CLI subprocess", () => {
  it("exits 2 on missing --policy, invalid policy JSON, or whitespace-only input", () => {
    withTempDir((dir) => {
      const badPolicy = path.join(dir, "bad.json");
      const validPolicy = path.join(dir, "policy.json");
      const emptyInput = path.join(dir, "empty.txt");
      writeText(badPolicy, "{not-json");
      writeText(validPolicy, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(emptyInput, "   \n  ");

      expect(runIroncage(["gate"], { env: {} }).status).toBe(2);
      expect(runIroncage(["gate", "--policy", badPolicy, "--input", emptyInput], { env: {} }).status).toBe(2);
      const emptyRes = runIroncage(
        ["gate", "--policy", validPolicy, "--input", emptyInput, "--key-source", "env"],
        { env: { [DECISION_CREDENTIAL_ENV]: validPrefixFixture } },
      );
      expect(emptyRes.status).toBe(2);
      expect(emptyRes.stderr).toContain("must not be empty");
    });
  }, 30_000);

  it("exits 2 on missing credential, bad key prefix (redacted), insecure URL, and review author collision", () => {
    withTempDir((dir) => {
      const validPolicy = path.join(dir, "policy.json");
      const inputFile = path.join(dir, "input.txt");
      const diffFile = path.join(dir, "sample.diff");
      writeText(validPolicy, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(inputFile, "drop table users;");
      writeText(diffFile, "diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -0,0 +1 @@\n+export const x = 1;\n");

      const missingCred = runIroncage(
        ["gate", "--policy", validPolicy, "--input", inputFile, "--key-source", "env"],
        { env: {} },
      );
      expect(missingCred.status).toBe(2);
      expect(missingCred.stderr).toContain("decision credential is missing");

      const badFormat = runIroncage(
        ["gate", "--policy", validPolicy, "--input", inputFile, "--key-source", "env"],
        { env: { [DECISION_CREDENTIAL_ENV]: invalidPrefixFixture } },
      );
      expect(badFormat.status).toBe(2);
      expect(badFormat.stderr).toContain("unexpected-prefix");
      expect(badFormat.stderr).not.toContain(invalidPrefixFixture);

      const insecureUrl = runIroncage(
        ["gate", "--policy", validPolicy, "--input", inputFile, "--key-source", "env"],
        {
          env: {
            [DECISION_CREDENTIAL_ENV]: validPrefixFixture,
            [DECISION_BASE_URL_ENV]: "http://insecure.example.com/v1beta",
          },
        },
      );
      expect(insecureUrl.status).toBe(2);
      expect(insecureUrl.stderr).toContain("https");

      const collision = runIroncage(
        ["review", "--diff", diffFile, "--fast-gate", "--key-source", "env"],
        {
          env: {
            [REVIEW_MODEL_ENV]: "same-model",
            [AUTHOR_MODEL_ENV]: "same-model",
          },
        },
      );
      expect(collision.status).toBe(2);
      expect(collision.stderr).toContain("IndependenceError");
    });
  }, 40_000);
});

describe("runGateCommand and runFastGatePreflight mocked provider paths", () => {
  it("returns exit 0 allow, 1 deny, 3 escalate and supports gemini IRONCAGE_API_KEY fallback", async () => {
    await withTempDirAsync(async (dir) => {
      const policyPath = path.join(dir, "policy.json");
      const inputPath = path.join(dir, "input.txt");
      writeText(policyPath, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(inputPath, "normal input");

      const allowRun = makeCtx({
        decisionEnvSecret: "",
        providerEnvSecret: validPrefixFixture,
        reviewProvider: "gemini",
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({ answers: { safe: { type: "noul", noul: 0.02, confidence: 0.96 } } }),
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath }, allowRun.ctx)).toBe(0);
      expect(allowRun.out.join("")).toContain('"verdict": "allow"');

      const denyRun = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({ answers: { safe: { type: "noul", noul: 0.95, confidence: 0.95 } } }),
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath }, denyRun.ctx)).toBe(1);

      const escalateRun = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () => Effect.fail(new DecisionProviderError({ details: "429" })),
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath }, escalateRun.ctx)).toBe(3);

      const checklistFiles = [
        { name: "version.yaml", text: "version: 1\n" },
        { name: "r1.yaml", text: "id: r1\nenforcement: reviewer\ndescription: >\n  Check.\nexample: |\n  const x = 1;\n" },
      ];
      const diffText = "diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -0,0 +1 @@\n+export const x = 1;\n";
      const fastDeny = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({
              answers: {
                [PROMPT_INJECTION_QUESTION_ID]: { type: "noul", noul: 0.95, confidence: 0.97 },
                "rule:r1": { type: "noul", noul: 0.02, confidence: 0.95 },
                [DIFF_SEVERITY_QUESTION_ID]: { type: "score", score: 0.1, probabilities: { "0": 1 }, confidence: 0.95 },
              },
            }),
        }),
      });
      const preflight = await runFastGatePreflight(diffText, checklistFiles, "sess-1", fastDeny.ctx);
      expect(preflight.ok && preflight.decision.verdict).toBe("deny");

      const fastAllow = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({
              answers: {
                [PROMPT_INJECTION_QUESTION_ID]: { type: "noul", noul: 0.01, confidence: 0.98 },
                "rule:r1": { type: "noul", noul: 0.01, confidence: 0.98 },
                [DIFF_SEVERITY_QUESTION_ID]: { type: "score", score: 0.05, probabilities: { "0": 1 }, confidence: 0.98 },
              },
            }),
        }),
      });
      const allowPreflight = await runFastGatePreflight(diffText, checklistFiles, "sess-2", fastAllow.ctx);
      expect(allowPreflight.ok && allowPreflight.decision.verdict).toBe("allow");

      const fastEscalate = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () => Effect.fail(new DecisionProviderError({ details: "timeout" })),
        }),
      });
      const escPreflight = await runFastGatePreflight(diffText, checklistFiles, "sess-3", fastEscalate.ctx);
      expect(escPreflight.ok && escPreflight.decision.verdict).toBe("escalate");
    });
  });

  it("reads piped stdin, rejects TTY without --input, and forwards policy.model", async () => {
    await withTempDirAsync(async (dir) => {
      const policyPath = path.join(dir, "model-policy.json");
      writeText(
        policyPath,
        JSON.stringify({
          model: "gemini-decision-custom",
          checks: [{ id: "safe", instructions: "Unsafe?" }],
        }),
      );

      const ttyRun = makeCtx({ isStdinTty: true });
      expect(await runGateCommand({ policyPath, inputPath: null }, ttyRun.ctx)).toBe(2);
      expect(ttyRun.err.join("")).toContain("gate input is required");

      const noStreamRun = makeCtx({ isStdinTty: false });
      expect(await runGateCommand({ policyPath, inputPath: null }, noStreamRun.ctx)).toBe(2);
      expect(noStreamRun.err.join("")).toContain("gate input is required");

      const hugePolicyPath = path.join(dir, "huge-policy.json");
      writeText(hugePolicyPath, "a".repeat(260_000));
      const hugePolicyRun = makeCtx({ isStdinTty: false });
      expect(await runGateCommand({ policyPath: hugePolicyPath, inputPath: null }, hugePolicyRun.ctx)).toBe(2);
      expect(hugePolicyRun.err.join("")).toContain("too-large");

      async function* hugePiped(): AsyncIterable<string> {
        yield await Promise.resolve("b".repeat(2_000_001));
      }
      const hugeInputRun = makeCtx({ isStdinTty: false, stdinStream: hugePiped() });
      expect(await runGateCommand({ policyPath, inputPath: null }, hugeInputRun.ctx)).toBe(2);
      expect(hugeInputRun.err.join("")).toContain("exceeds 2000000 bytes");

      const seenModels: (string | undefined)[] = [];
      const seenInputs: string[] = [];
      async function* piped(): AsyncIterable<string> {
        yield await Promise.resolve("piped gate payload");
      }
      const pipedRun = makeCtx({
        isStdinTty: false,
        stdinStream: piped(),
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: (req) => {
            seenModels.push(req.model);
            if (typeof req.input === "string") {
              seenInputs.push(req.input);
            }
            return Effect.succeed({
              answers: { safe: { type: "noul", noul: 0.01, confidence: 0.99 } },
            });
          },
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath: null }, pipedRun.ctx)).toBe(0);
      expect(seenModels).toEqual(["gemini-decision-custom"]);
      expect(seenInputs).toEqual(["piped gate payload"]);
    });
  });
});
