import { Effect, type Schema } from "effect";
import { hasOwn, isForbiddenObjectKey, parseStrictJson } from "../shared/validation.js";
import { DecisionSchemaError } from "./errors.js";
import type {
  ChoiceAnswer,
  DecisionAnswer,
  DecisionQuestion,
  DecisionResult,
  DecisionUsage,
  NoulAnswer,
  ScoreAnswer,
} from "./schema.js";

type MutableJson = Schema.MutableJson;

const isJsonRecord = (value: MutableJson): value is Schema.MutableJsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isProbability = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;

const isFiniteNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value);

const isNonNegativeInt = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

const parseJson = (text: string): Effect.Effect<MutableJson, DecisionSchemaError> =>
  parseStrictJson(text, "decision response was not valid JSON").pipe(
    Effect.mapError((details) => new DecisionSchemaError({ details })),
  );

const parseProbabilities = (
  raw: MutableJson | undefined,
  key: string,
  isAllowedKey: (label: string) => boolean,
): Effect.Effect<Readonly<Record<string, number>>, DecisionSchemaError> => {
  if (raw === undefined || !isJsonRecord(raw)) {
    return Effect.fail(
      new DecisionSchemaError({ details: `answer ${key} probabilities must be an object` }),
    );
  }
  const entries = Object.entries(raw);
  if (entries.length === 0) {
    return Effect.fail(
      new DecisionSchemaError({ details: `answer ${key} probabilities must not be empty` }),
    );
  }
  const result: Record<string, number> = {};
  for (const [label, prob] of entries) {
    if (isForbiddenObjectKey(label) || !isAllowedKey(label) || !isProbability(prob)) {
      return Effect.fail(
        new DecisionSchemaError({
          details: `answer ${key} probability for ${label} is invalid`,
        }),
      );
    }
    result[label] = prob;
  }
  return Effect.succeed(result);
};

const parseLegend = (
  raw: MutableJson | undefined,
  key: string,
  isAllowedKey: (label: string) => boolean,
): Effect.Effect<Readonly<Record<string, string>> | undefined, DecisionSchemaError> => {
  if (raw === undefined) {
    return Effect.succeed(undefined);
  }
  if (!isJsonRecord(raw)) {
    return Effect.fail(
      new DecisionSchemaError({ details: `answer ${key} legend must be an object` }),
    );
  }
  const legend: Record<string, string> = {};
  for (const [label, desc] of Object.entries(raw)) {
    if (isForbiddenObjectKey(label) || !isAllowedKey(label) || typeof desc !== "string") {
      return Effect.fail(
        new DecisionSchemaError({ details: `answer ${key} legend values must be valid strings` }),
      );
    }
    legend[label] = desc;
  }
  return Effect.succeed(legend);
};

const isScoreIndexKey = (label: string, levelCount: number): boolean => {
  if (!/^(0|[1-9]\d*)$/.test(label)) {
    return false;
  }
  const idx = Number(label);
  return Number.isInteger(idx) && idx >= 0 && idx < levelCount;
};

const parseNoulAnswer = (
  key: string,
  record: Schema.MutableJsonObject,
): Effect.Effect<NoulAnswer, DecisionSchemaError> => {
  const noul = record["noul"];
  const confidence = record["confidence"];
  if (record["type"] !== "noul" || !isProbability(noul) || !isProbability(confidence)) {
    return Effect.fail(
      new DecisionSchemaError({ details: `answer ${key} did not match noul schema` }),
    );
  }
  return Effect.succeed({ type: "noul", noul, confidence });
};

const parseChoiceAnswer = (
  key: string,
  record: Schema.MutableJsonObject,
  criteria: Readonly<Record<string, string>>,
): Effect.Effect<ChoiceAnswer, DecisionSchemaError> =>
  Effect.gen(function* () {
    const choice = record["choice"];
    const confidence = record["confidence"];
    if (
      record["type"] !== "choice" ||
      typeof choice !== "string" ||
      isForbiddenObjectKey(choice) ||
      !hasOwn(criteria, choice) ||
      !isProbability(confidence)
    ) {
      return yield* Effect.fail(
        new DecisionSchemaError({ details: `answer ${key} did not match choice schema` }),
      );
    }
    const probabilities = yield* parseProbabilities(
      record["probabilities"],
      key,
      (label) => hasOwn(criteria, label),
    );
    if (!hasOwn(probabilities, choice)) {
      return yield* Effect.fail(
        new DecisionSchemaError({
          details: `answer ${key} probabilities must include selected choice`,
        }),
      );
    }
    return { type: "choice", choice, probabilities, confidence };
  });

const parseScoreAnswer = (
  key: string,
  record: Schema.MutableJsonObject,
  criteria: readonly string[],
): Effect.Effect<ScoreAnswer, DecisionSchemaError> =>
  Effect.gen(function* () {
    const score = record["score"];
    const confidence = record["confidence"];
    if (record["type"] !== "score" || !isFiniteNumber(score) || !isProbability(confidence)) {
      return yield* Effect.fail(
        new DecisionSchemaError({ details: `answer ${key} did not match score schema` }),
      );
    }
    const maxScore = criteria.length - 1;
    if (maxScore < 1 || score < 0 || score > maxScore) {
      return yield* Effect.fail(
        new DecisionSchemaError({ details: `answer ${key} score is outside rubric bounds` }),
      );
    }
    const allowedIndex = (label: string) => isScoreIndexKey(label, criteria.length);
    const probabilities = yield* parseProbabilities(record["probabilities"], key, allowedIndex);
    const legend = yield* parseLegend(record["legend"], key, allowedIndex);
    return legend === undefined
      ? { type: "score", score, probabilities, confidence }
      : { type: "score", score, probabilities, legend, confidence };
  });

const parseUsage = (
  raw: MutableJson | undefined,
): Effect.Effect<DecisionUsage | undefined, DecisionSchemaError> => {
  if (raw === undefined) {
    return Effect.succeed(undefined);
  }
  if (!isJsonRecord(raw)) {
    return Effect.fail(
      new DecisionSchemaError({ details: "decision usage must be an object" }),
    );
  }
  const total = raw["total_tokens"];
  const input = raw["total_input_tokens"];
  const output = raw["total_output_tokens"];
  if (!isNonNegativeInt(total) || !isNonNegativeInt(input) || !isNonNegativeInt(output)) {
    return Effect.fail(
      new DecisionSchemaError({
        details: "decision usage token counts must be non-negative integers",
      }),
    );
  }
  return Effect.succeed({
    total_tokens: total,
    total_input_tokens: input,
    total_output_tokens: output,
  });
};

/** Parse and strictly validate a Gemini Decision 1 JSON response envelope. */
export const parseDecisionResponse = (
  body: string,
  expectedQuestions: Readonly<Record<string, DecisionQuestion>>,
): Effect.Effect<DecisionResult, DecisionSchemaError> =>
  Effect.gen(function* () {
    const json = yield* parseJson(body);
    if (!isJsonRecord(json)) {
      return yield* Effect.fail(
        new DecisionSchemaError({ details: "decision response must be a JSON object" }),
      );
    }
    const rawAnswers = json["answers"];
    if (rawAnswers === undefined || !isJsonRecord(rawAnswers)) {
      return yield* Effect.fail(
        new DecisionSchemaError({ details: "decision response did not include answers" }),
      );
    }
    const expectedEntries = Object.entries(expectedQuestions);
    if (expectedEntries.length === 0) {
      return yield* Effect.fail(
        new DecisionSchemaError({ details: "expectedQuestions must not be empty" }),
      );
    }
    const answers: Record<string, DecisionAnswer> = {};
    for (const [key, question] of expectedEntries) {
      if (isForbiddenObjectKey(key) || !hasOwn(rawAnswers, key)) {
        return yield* Effect.fail(
          new DecisionSchemaError({ details: `decision response missing answer for ${key}` }),
        );
      }
      const rawAnswer = rawAnswers[key];
      if (rawAnswer === undefined || !isJsonRecord(rawAnswer)) {
        return yield* Effect.fail(
          new DecisionSchemaError({ details: `decision response missing answer for ${key}` }),
        );
      }
      if (question.type === "noul") {
        answers[key] = yield* parseNoulAnswer(key, rawAnswer);
      } else if (question.type === "choice") {
        answers[key] = yield* parseChoiceAnswer(key, rawAnswer, question.criteria);
      } else {
        answers[key] = yield* parseScoreAnswer(key, rawAnswer, question.criteria);
      }
    }
    const usage = yield* parseUsage(json["usage"]);
    return usage === undefined ? { answers } : { answers, usage };
  });
