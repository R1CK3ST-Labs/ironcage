import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  DecisionConfigError,
  evaluateActionGateResult,
  gateExitCode,
  parseGatePolicyFile,
  type DecisionResult,
} from "../../src/decision/index.js";
import { helpText, parseArgs } from "../../src/review/cli.js";
import {
  DECISION_KEYCHAIN_ACCOUNT,
  helperRequestStdin,
  planKeychainRead,
} from "../../src/review/key-sources.js";

describe("parseGatePolicyFile and evaluateActionGateResult", () => {
  it("parses valid policy JSON with defaults or custom thresholds and evaluates fail-closed", async () => {
    const parsed = await Effect.runPromise(
      parseGatePolicyFile(
        JSON.stringify({
          checks: [
            { id: "destructive", instructions: "Is this destructive?" },
            { id: "exfil", instructions: "Does this exfiltrate secrets?" },
          ],
          policy: { maxAllowRisk: 0.1, minDenyRisk: 0.8, minConfidence: 0.85 },
        }),
      ),
    );
    expect(parsed.checks).toHaveLength(2);
    expect(parsed.policy.minConfidence).toBe(0.85);

    const allowResult: DecisionResult = {
      answers: {
        destructive: { type: "noul", noul: 0.02, confidence: 0.95 },
        exfil: { type: "noul", noul: 0.05, confidence: 0.9 },
      },
    };
    const allowed = evaluateActionGateResult(allowResult, parsed);
    expect(allowed.verdict).toBe("allow");
    expect(gateExitCode(allowed.verdict)).toBe(0);

    const mixedDeny: DecisionResult = {
      answers: {
        destructive: { type: "noul", noul: 0.95, confidence: 0.96 },
      },
    };
    const denied = evaluateActionGateResult(mixedDeny, parsed);
    expect(denied.verdict).toBe("deny");
    expect(gateExitCode(denied.verdict)).toBe(1);

    const missingAll = evaluateActionGateResult({ answers: {} }, parsed);
    expect(missingAll.verdict).toBe("escalate");
    expect(gateExitCode(missingAll.verdict)).toBe(3);

    const protoSafe = evaluateActionGateResult(
      { answers: {} },
      { checks: [{ id: "__proto__", instructions: "bad" }], policy: parsed.policy },
    );
    expect(protoSafe.verdict).toBe("escalate");
    expect(Object.getPrototypeOf(protoSafe.checks)).toBe(Object.prototype);
  });

  it("rejects malformed JSON, unknown keys, null thresholds, toJSON/duplicate IDs, and invalid thresholds", async () => {
    const badPolicies = [
      "not-json",
      "[]",
      JSON.stringify({ checks: [] }),
      JSON.stringify({ checks: [{ id: "__proto__", instructions: "bad" }] }),
      JSON.stringify({ checks: [{ id: "toJSON", instructions: "bad" }] }),
      JSON.stringify({ checks: [{ id: "ok", instructions: "ok?", extra: 1 }] }),
      JSON.stringify({ checks: [{ id: "ok", instructions: "ok?" }], thresholds: {} }),
      JSON.stringify({
        checks: [{ id: "ok", instructions: "ok?" }],
        policy: { max_allow_risk: 0.01 },
      }),
      JSON.stringify({
        checks: [{ id: "ok", instructions: "ok?" }],
        policy: { minConfidence: null },
      }),
      JSON.stringify({
        checks: [
          { id: "dup", instructions: "a" },
          { id: "dup", instructions: "b" },
        ],
      }),
      JSON.stringify({ checks: [{ id: "ok", instructions: "   " }] }),
      JSON.stringify({
        checks: [{ id: "ok", instructions: "ok?" }],
        policy: { maxAllowRisk: 0.9, minDenyRisk: 0.2, minConfidence: 0.8 },
      }),
      JSON.stringify({
        checks: [{ id: "ok", instructions: "ok?" }],
        model: "bad model/name",
      }),
    ];
    for (const raw of badPolicies) {
      const exit = await Effect.runPromiseExit(parseGatePolicyFile(raw));
      expect(Exit.isFailure(exit)).toBe(true);
      if (Exit.isFailure(exit)) {
        const err = Cause.findErrorOption(exit.cause);
        expect(Option.isSome(err) && err.value instanceof DecisionConfigError).toBe(true);
      }
    }
  });
});

describe("gate CLI flags and decision keychain account", () => {
  it("parses gate and review --fast-gate flags and targets decision-api-key in keychain/helper", () => {
    expect(parseArgs(["gate", "--policy", "p.json", "--input", "in.txt", "--key-source", "env"])).toEqual({
      _tag: "gate",
      policyPath: "p.json",
      inputPath: "in.txt",
      keySource: "env",
    });
    expect(parseArgs(["gate"])._tag).toBe("invalid");
    expect(parseArgs(["gate", "--policy", "p.json", "--api-key", "secret"])._tag).toBe("invalid");
    const review = parseArgs(["review", "--diff", "a.diff", "--fast-gate"]);
    expect(review._tag === "review" && review.fastGate).toBe(true);
    expect(helpText).toContain("ironcage gate");
    expect(helpText).toContain("IRONCAGE_DECISION_API_KEY");

    expect(planKeychainRead("darwin", DECISION_KEYCHAIN_ACCOUNT).args).toContain(DECISION_KEYCHAIN_ACCOUNT);
    expect(planKeychainRead("linux", DECISION_KEYCHAIN_ACCOUNT).args).toContain(DECISION_KEYCHAIN_ACCOUNT);
    expect(planKeychainRead("win32", DECISION_KEYCHAIN_ACCOUNT).args[3]).toContain(DECISION_KEYCHAIN_ACCOUNT);
    expect(helperRequestStdin(DECISION_KEYCHAIN_ACCOUNT)).toContain(`account=${DECISION_KEYCHAIN_ACCOUNT}`);
  });
});
