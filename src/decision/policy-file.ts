import { Effect, type Schema } from "effect";
import { isJsonRecord, isUnitIntervalNumber } from "../shared/type-guards.js";
import {
  hasOwn,
  isForbiddenObjectKey,
  isPlainArray,
  isSafePlainObject,
  parseStrictJson,
} from "../shared/validation.js";
import { DecisionConfigError } from "./errors.js";
import {
  combineGateDecisions,
  DEFAULT_NOUL_GATE_POLICY,
  evaluateNoulGate,
  type GateDecision,
  type GateVerdict,
  type NoulGatePolicy,
} from "./gate.js";
import type { ActionCheckSpec } from "./presets.js";
import {
  MAX_DECISION_INSTRUCTIONS_CHARS,
  MAX_DECISION_QUESTIONS,
  type DecisionResult,
} from "./schema.js";

type MutableJson = Schema.MutableJson;

export interface GatePolicyConfig {
  readonly checks: readonly ActionCheckSpec[];
  readonly policy: NoulGatePolicy;
  readonly model?: string;
}

export interface ActionGateSummary {
  readonly verdict: GateVerdict;
  readonly reason: string;
  readonly value: number | null;
  readonly confidence: number | null;
  readonly checks: Readonly<Record<string, GateDecision>>;
}

const MAX_POLICY_FILE_BYTES = 256_000;
const CHECK_ID_PATTERN = /^[A-Za-z0-9_.:-]+$/;
const MODEL_PATTERN = /^[A-Za-z0-9._-]+$/;
const ROOT_KEYS = new Set(["checks", "policy", "model"]);
const POLICY_KEYS = new Set(["maxAllowRisk", "minDenyRisk", "minConfidence"]);
const CHECK_KEYS = new Set(["id", "instructions"]);
const utf8Encoder = new TextEncoder();

const hasOnlyAllowedKeys = (obj: object, allowed: ReadonlySet<string>): boolean => {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      return false;
    }
  }
  return true;
};

const readOptionalThreshold = (
  raw: Schema.MutableJsonObject,
  key: "maxAllowRisk" | "minDenyRisk" | "minConfidence",
  fallback: number,
): number | null => {
  if (!hasOwn(raw, key)) {
    return fallback;
  }
  const value = new Map<string, unknown>(Object.entries(raw)).get(key);
  return isUnitIntervalNumber(value) ? value : null;
};

const parsePolicyThresholds = (
  raw: MutableJson | undefined,
): Effect.Effect<NoulGatePolicy, DecisionConfigError> => {
  if (raw === undefined) {
    return Effect.succeed(Object.freeze({ ...DEFAULT_NOUL_GATE_POLICY }));
  }
  if (!isJsonRecord(raw) || !isSafePlainObject(raw) || !hasOnlyAllowedKeys(raw, POLICY_KEYS)) {
    return Effect.fail(
      new DecisionConfigError({
        details: "policy thresholds must be a plain object with only maxAllowRisk, minDenyRisk, minConfidence",
      }),
    );
  }
  const maxAllowRisk = readOptionalThreshold(raw, "maxAllowRisk", DEFAULT_NOUL_GATE_POLICY.maxAllowRisk);
  const minDenyRisk = readOptionalThreshold(raw, "minDenyRisk", DEFAULT_NOUL_GATE_POLICY.minDenyRisk);
  const minConfidence = readOptionalThreshold(raw, "minConfidence", DEFAULT_NOUL_GATE_POLICY.minConfidence);
  if (
    maxAllowRisk === null ||
    minDenyRisk === null ||
    minConfidence === null ||
    maxAllowRisk > minDenyRisk
  ) {
    return Effect.fail(
      new DecisionConfigError({
        details: "policy thresholds must be finite numbers in [0, 1] with maxAllowRisk <= minDenyRisk",
      }),
    );
  }
  return Effect.succeed(Object.freeze({ maxAllowRisk, minDenyRisk, minConfidence }));
};

const parseChecks = (
  raw: MutableJson | undefined,
): Effect.Effect<readonly ActionCheckSpec[], DecisionConfigError> => {
  if (!Array.isArray(raw) || !isPlainArray(raw) || raw.length === 0 || raw.length > MAX_DECISION_QUESTIONS) {
    return Effect.fail(
      new DecisionConfigError({
        details: `policy checks must be an array of 1 to ${String(MAX_DECISION_QUESTIONS)} items`,
      }),
    );
  }
  const seen = new Set<string>();
  const checks: ActionCheckSpec[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw.at(i);
    if (
      item === undefined ||
      !isJsonRecord(item) ||
      !isSafePlainObject(item) ||
      !hasOnlyAllowedKeys(item, CHECK_KEYS)
    ) {
      return Effect.fail(
        new DecisionConfigError({ details: "each policy check must contain only id and instructions" }),
      );
    }
    const id = hasOwn(item, "id") ? item["id"] : undefined;
    const instructions = hasOwn(item, "instructions") ? item["instructions"] : undefined;
    if (
      typeof id !== "string" ||
      id === "toJSON" ||
      isForbiddenObjectKey(id) ||
      !CHECK_ID_PATTERN.test(id) ||
      seen.has(id)
    ) {
      return Effect.fail(
        new DecisionConfigError({ details: "each policy check requires a unique safe id" }),
      );
    }
    if (
      typeof instructions !== "string" ||
      instructions.trim().length === 0 ||
      instructions.length > MAX_DECISION_INSTRUCTIONS_CHARS
    ) {
      return Effect.fail(
        new DecisionConfigError({
          details: `check ${id} instructions must be 1 to ${String(MAX_DECISION_INSTRUCTIONS_CHARS)} characters`,
        }),
      );
    }
    seen.add(id);
    checks.push(Object.freeze({ id, instructions }));
  }
  return Effect.succeed(Object.freeze(checks));
};

/** Parse and strictly validate a JSON policy file for `ironcage gate --policy <file>`. */
export const parseGatePolicyFile = (
  text: string,
): Effect.Effect<GatePolicyConfig, DecisionConfigError> =>
  Effect.gen(function* () {
    if (utf8Encoder.encode(text).byteLength > MAX_POLICY_FILE_BYTES) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: `policy file exceeds ${String(MAX_POLICY_FILE_BYTES)} bytes`,
        }),
      );
    }
    const json = yield* parseStrictJson(text, "policy file was not valid JSON").pipe(
      Effect.mapError((details) => new DecisionConfigError({ details })),
    );
    if (!isJsonRecord(json) || !isSafePlainObject(json) || !hasOnlyAllowedKeys(json, ROOT_KEYS)) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: "policy file must be a JSON object with only checks, policy, and optional model",
        }),
      );
    }
    const checks = yield* parseChecks(json["checks"]);
    const policy = yield* parsePolicyThresholds(
      hasOwn(json, "policy") ? json["policy"] : undefined,
    );
    if (!hasOwn(json, "model")) {
      return Object.freeze({ checks, policy });
    }
    const rawModel = json["model"];
    if (typeof rawModel !== "string" || !MODEL_PATTERN.test(rawModel.trim())) {
      return yield* Effect.fail(
        new DecisionConfigError({ details: "policy model identifier is invalid" }),
      );
    }
    return Object.freeze({ checks, policy, model: rawModel.trim() });
  });

/** Evaluate all configured action checks fail-closed (`deny > escalate > allow`). */
export const evaluateActionGateResult = (
  result: DecisionResult,
  config: GatePolicyConfig,
): ActionGateSummary => {
  const answersMap = new Map(Object.entries(result.answers));
  const decisions: GateDecision[] = [];
  const checks = new Map<string, GateDecision>();
  for (const check of config.checks) {
    if (isForbiddenObjectKey(check.id)) {
      decisions.push({
        verdict: "escalate",
        reason: "forbidden-check-id",
        value: null,
        confidence: null,
      });
      continue;
    }
    const answer = hasOwn(result.answers, check.id) ? answersMap.get(check.id) : undefined;
    let decision: GateDecision;
    if (answer === undefined) {
      decision = {
        verdict: "escalate",
        reason: `missing-answer:${check.id}`,
        value: null,
        confidence: null,
      };
    } else if (answer.type !== "noul") {
      decision = {
        verdict: "escalate",
        reason: `unexpected-answer-type:${check.id}`,
        value: null,
        confidence: null,
      };
    } else {
      const evaluated = evaluateNoulGate(answer, config.policy);
      decision =
        evaluated.verdict === "allow"
          ? evaluated
          : { ...evaluated, reason: `${check.id}:${evaluated.reason}` };
    }
    checks.set(check.id, decision);
    decisions.push(decision);
  }
  const combined = combineGateDecisions(decisions);
  return {
    verdict: combined.verdict,
    reason: combined.reason,
    value: combined.value,
    confidence: combined.confidence,
    checks: Object.fromEntries(checks),
  };
};

/** CLI exit code for `ironcage gate`: 0 allow, 1 deny, 3 escalate. */
export const gateExitCode = (verdict: GateVerdict): 0 | 1 | 3 => {
  if (verdict === "allow") {
    return 0;
  }
  if (verdict === "deny") {
    return 1;
  }
  return 3;
};
