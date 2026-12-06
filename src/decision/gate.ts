import { Cause, Context, Effect, Option } from "effect";
import { isSealedClassifiedBox, type ClassifiedBox } from "../security/pii.js";
import { freezeServiceTag } from "../shared/type-guards.js";
import { DecisionConfigError, type DecisionError } from "./errors.js";
import {
  validateDecisionRequest,
  type DecisionRequest,
  type DecisionResult,
  type NoulAnswer,
  type ScoreAnswer,
  type ValidatedDecisionRequest,
} from "./schema.js";

export type GateVerdict = "allow" | "escalate" | "deny";

export interface NoulGatePolicy {
  readonly maxAllowRisk: number;
  readonly minDenyRisk: number;
  readonly minConfidence: number;
}

export interface ScoreGatePolicy {
  readonly maxAllowScore: number;
  readonly minDenyScore: number;
  readonly minConfidence: number;
}

export interface GateDecision {
  readonly verdict: GateVerdict;
  readonly reason: string;
  readonly value: number | null;
  readonly confidence: number | null;
}

export interface DecisionProviderService {
  readonly id: string;
  readonly decide: (
    request: ValidatedDecisionRequest,
    apiKey: ClassifiedBox<"ClassifiedToken">,
  ) => Effect.Effect<DecisionResult, DecisionError>;
}

export class DecisionProvider extends Context.Service<
  DecisionProvider,
  DecisionProviderService
>()("ironcage/DecisionProvider") {}
freezeServiceTag(DecisionProvider);

export const DEFAULT_NOUL_GATE_POLICY: NoulGatePolicy = Object.freeze({
  maxAllowRisk: 0.1,
  minDenyRisk: 0.8,
  minConfidence: 0.85,
});

export const DEFAULT_SCORE_GATE_POLICY: ScoreGatePolicy = Object.freeze({
  maxAllowScore: 0.25,
  minDenyScore: 1.5,
  minConfidence: 0.85,
});

const isUnitBound = (value: number): boolean =>
  Number.isFinite(value) && value >= 0 && value <= 1;

const evaluateThresholdGate = (
  value: number,
  confidence: number,
  maxAllow: number,
  minDeny: number,
  minConfidence: number,
  borderlineReason: string,
): GateDecision => {
  if (confidence < minConfidence) {
    return { verdict: "escalate", reason: "low-confidence", value, confidence };
  }
  // Check deny before allow so equal thresholds (maxAllow === minDeny) fail closed.
  if (value >= minDeny) {
    return { verdict: "deny", reason: "above-deny-threshold", value, confidence };
  }
  if (value <= maxAllow) {
    return { verdict: "allow", reason: "below-allow-threshold", value, confidence };
  }
  return { verdict: "escalate", reason: borderlineReason, value, confidence };
};

/**
 * Evaluate a `noul` risk answer on both `(noul, confidence)` fail-closed.
 * Any non-finite, out-of-range answer or invalid policy escalates.
 */
export const evaluateNoulGate = (
  answer: NoulAnswer,
  policy: NoulGatePolicy = DEFAULT_NOUL_GATE_POLICY,
): GateDecision => {
  if (!isUnitBound(answer.noul) || !isUnitBound(answer.confidence)) {
    return {
      verdict: "escalate",
      reason: "invalid-answer",
      value: null,
      confidence: null,
    };
  }
  if (
    !isUnitBound(policy.maxAllowRisk) ||
    !isUnitBound(policy.minDenyRisk) ||
    !isUnitBound(policy.minConfidence) ||
    policy.maxAllowRisk > policy.minDenyRisk
  ) {
    return {
      verdict: "escalate",
      reason: "invalid-policy",
      value: answer.noul,
      confidence: answer.confidence,
    };
  }
  return evaluateThresholdGate(
    answer.noul,
    answer.confidence,
    policy.maxAllowRisk,
    policy.minDenyRisk,
    policy.minConfidence,
    "borderline-risk",
  );
};

/**
 * Evaluate an ordered `score` rubric answer on `(score, confidence)` fail-closed.
 * Any negative, non-finite answer or invalid policy escalates.
 */
export const evaluateScoreGate = (
  answer: ScoreAnswer,
  policy: ScoreGatePolicy = DEFAULT_SCORE_GATE_POLICY,
): GateDecision => {
  if (!Number.isFinite(answer.score) || answer.score < 0 || !isUnitBound(answer.confidence)) {
    return {
      verdict: "escalate",
      reason: "invalid-answer",
      value: null,
      confidence: null,
    };
  }
  if (
    !Number.isFinite(policy.maxAllowScore) ||
    !Number.isFinite(policy.minDenyScore) ||
    policy.maxAllowScore < 0 ||
    !isUnitBound(policy.minConfidence) ||
    policy.maxAllowScore > policy.minDenyScore
  ) {
    return {
      verdict: "escalate",
      reason: "invalid-policy",
      value: answer.score,
      confidence: answer.confidence,
    };
  }
  return evaluateThresholdGate(
    answer.score,
    answer.confidence,
    policy.maxAllowScore,
    policy.minDenyScore,
    policy.minConfidence,
    "borderline-score",
  );
};

/**
 * Combine multiple gate decisions fail-closed (`deny` > `escalate` > `allow`).
 * An empty list escalates so zero-check policies never auto-allow.
 */
export const combineGateDecisions = (
  decisions: readonly GateDecision[],
): GateDecision => {
  if (decisions.length === 0) {
    return {
      verdict: "escalate",
      reason: "no-checks-evaluated",
      value: null,
      confidence: null,
    };
  }
  const denied = decisions.find((decision) => decision.verdict === "deny");
  if (denied !== undefined) {
    return denied;
  }
  const escalated = decisions.find((decision) => decision.verdict === "escalate");
  if (escalated !== undefined) {
    return escalated;
  }
  const first = decisions[0];
  return (
    first ?? {
      verdict: "escalate",
      reason: "no-checks-evaluated",
      value: null,
      confidence: null,
    }
  );
};

/** Validate request and sealed token, then invoke `DecisionProvider`. */
export const runDecision = (
  request: DecisionRequest,
  apiKey: ClassifiedBox<"ClassifiedToken">,
): Effect.Effect<DecisionResult, DecisionError, DecisionProvider> =>
  Effect.gen(function* () {
    const validated = yield* validateDecisionRequest(request);
    if (!isSealedClassifiedBox(apiKey, "ClassifiedToken")) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: "decision API key is missing or not a sealed ClassifiedToken",
        }),
      );
    }
    const provider = yield* DecisionProvider;
    return yield* provider.decide(validated, apiKey);
  });

const escalateProviderCause = (cause: Cause.Cause<DecisionError>): GateDecision => {
  const typed = Cause.findErrorOption(cause);
  if (Option.isSome(typed)) {
    const reason =
      typed.value._tag === "DecisionConfigError"
        ? "config-error"
        : `provider-failure:${typed.value._tag}`;
    return { verdict: "escalate", reason, value: null, confidence: null };
  }
  return {
    verdict: "escalate",
    reason: "provider-defect",
    value: null,
    confidence: null,
  };
};

/**
 * Execute a decision request fail-closed while preserving fiber interruption.
 * Distinguishes `config-error`, `provider-failure:<tag>`, `provider-defect`,
 * and `evaluator-error`.
 */
export const runFailClosedGate = (
  request: DecisionRequest,
  apiKey: ClassifiedBox<"ClassifiedToken">,
  evaluate: (result: DecisionResult) => GateDecision,
): Effect.Effect<GateDecision, never, DecisionProvider> =>
  runDecision(request, apiKey).pipe(
    Effect.matchCauseEffect({
      onFailure: (cause) =>
        Cause.hasInterruptsOnly(cause)
          ? Effect.interrupt
          : Effect.succeed(escalateProviderCause(cause)),
      onSuccess: (result) =>
        Effect.try({
          try: () => evaluate(result),
          catch: (): GateDecision => ({
            verdict: "escalate",
            reason: "evaluator-error",
            value: null,
            confidence: null,
          }),
        }).pipe(Effect.catch((fallback) => Effect.succeed(fallback))),
    }),
  );
