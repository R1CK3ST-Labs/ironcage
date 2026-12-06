import { Effect } from "effect";
import {
  GEMINI_API_BASE_URL,
  hasOwn,
  hasUnsafeDescriptors,
  isForbiddenObjectKey,
  isPlainArray,
  isSafePlainObject,
  parsePublicHttpsUrl,
} from "../shared/validation.js";
import { DecisionConfigError } from "./errors.js";
import type {
  DecisionInput,
  DecisionInputPart,
  DecisionMediaKind,
  DecisionQuestion,
  DecisionRequest,
} from "./types.js";

export type * from "./types.js";

export const GEMINI_DECISION_MODEL = "gemini-decision-1";
export const GEMINI_DECISION_DEFAULT_URL = GEMINI_API_BASE_URL;

export const MAX_DECISION_QUESTIONS = 1_000;
export const MIN_DECISION_CRITERIA = 2;
export const MAX_DECISION_CRITERIA = 255;
export const MAX_DECISION_INPUT_PARTS = 100;
export const MAX_DECISION_INPUT_CHARS = 500_000;
export const MAX_DECISION_MEDIA_BYTES = 8_000_000;
export const MAX_DECISION_INSTRUCTIONS_CHARS = 4_000;
export const MAX_DECISION_CRITERION_LABEL_CHARS = 120;
export const MAX_DECISION_CRITERION_DESC_CHARS = 1_000;
export const MAX_DECISION_BODY_BYTES = 12_000_000;
export const DECISION_TIMEOUT_MS = 30_000;
export const MAX_DECISION_RESPONSE_BYTES = 2_000_000;

class SealedValidatedDecisionRequest {
  readonly #validatedBrand = true;
  readonly model: string;
  readonly #input: DecisionInput;
  readonly questions: Readonly<Record<string, DecisionQuestion>>;

  constructor(
    model: string,
    input: DecisionInput,
    questions: Readonly<Record<string, DecisionQuestion>>,
  ) {
    this.model = model;
    this.#input = input;
    this.questions = questions;
    Object.freeze(this);
  }

  get input(): DecisionInput {
    return this.#input;
  }

  toWirePayload(): {
    readonly model: string;
    readonly input: DecisionInput;
    readonly questions: Readonly<Record<string, DecisionQuestion>>;
  } {
    return {
      model: this.model,
      input: this.#input,
      questions: this.questions,
    };
  }

  static hasBrand(candidate: object): boolean {
    return #validatedBrand in candidate;
  }
}

export type ValidatedDecisionRequest = SealedValidatedDecisionRequest;

const QUESTION_KEY_PATTERN = /^[A-Za-z0-9_.:-]+$/;
const MODEL_PATTERN = /^[A-Za-z0-9._-]+$/;
const SUBTYPE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const validatedRequests = new WeakMap<object, ValidatedDecisionRequest>();

const hasValidMediaMime = (kind: DecisionMediaKind, mime: string): boolean => {
  if (kind === "document") {
    return (
      mime === "application/pdf" ||
      (mime.startsWith("text/") && SUBTYPE_PATTERN.test(mime.slice("text/".length)))
    );
  }
  const prefix = `${kind}/`;
  return mime.startsWith(prefix) && SUBTYPE_PATTERN.test(mime.slice(prefix.length));
};

const validateInputPart = (
  part: unknown,
): Effect.Effect<
  { readonly part: DecisionInputPart; readonly chars: number; readonly mediaBytes: number },
  DecisionConfigError
> => {
  if (!isSafePlainObject(part)) {
    return Effect.fail(
      new DecisionConfigError({ details: "decision input part must be a plain data object" }),
    );
  }
  const kind = "type" in part ? part.type : undefined;
  if (kind === "text") {
    const text = "text" in part ? part.text : undefined;
    if (typeof text !== "string" || text.trim().length === 0) {
      return Effect.fail(
        new DecisionConfigError({ details: "decision text part must not be empty" }),
      );
    }
    return Effect.succeed({
      part: Object.freeze({ type: "text", text }),
      chars: text.length,
      mediaBytes: 0,
    });
  }
  if (
    kind !== "image" &&
    kind !== "audio" &&
    kind !== "video" &&
    kind !== "document"
  ) {
    return Effect.fail(
      new DecisionConfigError({ details: "decision media mime_type is not supported" }),
    );
  }
  const mime = "mime_type" in part ? part.mime_type : undefined;
  if (typeof mime !== "string" || !hasValidMediaMime(kind, mime)) {
    return Effect.fail(
      new DecisionConfigError({ details: "decision media mime_type is not supported" }),
    );
  }
  const hasUri = hasOwn(part, "uri");
  const hasData = hasOwn(part, "data");
  if (hasUri === hasData) {
    return Effect.fail(
      new DecisionConfigError({
        details: "decision media part must provide exactly one of uri or data",
      }),
    );
  }
  if (hasUri && "uri" in part) {
    const rawUri = part.uri;
    if (typeof rawUri !== "string") {
      return Effect.fail(
        new DecisionConfigError({ details: "decision media uri must be a string" }),
      );
    }
    return parsePublicHttpsUrl(rawUri, "decision media uri").pipe(
      Effect.mapError((details) => new DecisionConfigError({ details })),
      Effect.map((url) => {
        const normalizedUri = url.toString();
        return {
          part: Object.freeze({ type: kind, uri: normalizedUri, mime_type: mime }),
          chars: normalizedUri.length,
          mediaBytes: 0,
        };
      }),
    );
  }
  const rawData = "data" in part ? part.data : undefined;
  if (
    typeof rawData !== "string" ||
    rawData.length === 0 ||
    rawData.length % 4 !== 0 ||
    !BASE64_PATTERN.test(rawData)
  ) {
    return Effect.fail(
      new DecisionConfigError({ details: "decision inline media data must be valid base64" }),
    );
  }
  const estimatedBytes = Math.ceil((rawData.length * 3) / 4);
  return Effect.succeed({
    part: Object.freeze({ type: kind, data: rawData, mime_type: mime }),
    chars: 0,
    mediaBytes: estimatedBytes,
  });
};

const validateInput = (
  raw: unknown,
): Effect.Effect<DecisionInput, DecisionConfigError> =>
  Effect.gen(function* () {
    if (typeof raw === "string") {
      if (raw.trim().length === 0) {
        return yield* Effect.fail(
          new DecisionConfigError({ details: "decision input must not be empty" }),
        );
      }
      if (raw.length > MAX_DECISION_INPUT_CHARS) {
        return yield* Effect.fail(
          new DecisionConfigError({
            details: `decision input exceeds ${String(MAX_DECISION_INPUT_CHARS)} characters`,
          }),
        );
      }
      return raw;
    }
    if (!isPlainArray(raw) || hasUnsafeDescriptors(raw)) {
      return yield* Effect.fail(
        new DecisionConfigError({ details: "decision input must be a string or plain array" }),
      );
    }
    if (raw.length === 0 || raw.length > MAX_DECISION_INPUT_PARTS) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: `decision input parts must include 1 to ${String(MAX_DECISION_INPUT_PARTS)} items`,
        }),
      );
    }
    let totalChars = 0;
    let totalMediaBytes = 0;
    const clonedParts: DecisionInputPart[] = [];
    for (let i = 0; i < raw.length; i += 1) {
      const part: unknown = raw.at(i);
      if (part === undefined) {
        return yield* Effect.fail(
          new DecisionConfigError({ details: "decision input parts must not contain holes" }),
        );
      }
      const checked = yield* validateInputPart(part);
      clonedParts.push(checked.part);
      totalChars += checked.chars;
      totalMediaBytes += checked.mediaBytes;
    }
    if (totalChars > MAX_DECISION_INPUT_CHARS) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: `decision text input exceeds ${String(MAX_DECISION_INPUT_CHARS)} characters`,
        }),
      );
    }
    if (totalMediaBytes > MAX_DECISION_MEDIA_BYTES) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: `decision inline media exceeds ${String(MAX_DECISION_MEDIA_BYTES)} bytes`,
        }),
      );
    }
    return Object.freeze(clonedParts);
  });

const cloneChoiceCriteria = (
  key: string,
  criteria: Readonly<Record<string, string>>,
): Effect.Effect<Readonly<Record<string, string>>, DecisionConfigError> => {
  if (!isSafePlainObject(criteria)) {
    return Effect.fail(
      new DecisionConfigError({ details: `question ${key} criteria must be a plain object` }),
    );
  }
  const entries = Object.entries(criteria);
  if (entries.length < MIN_DECISION_CRITERIA || entries.length > MAX_DECISION_CRITERIA) {
    return Effect.fail(
      new DecisionConfigError({
        details: `question ${key} must define between ${String(MIN_DECISION_CRITERIA)} and ${String(MAX_DECISION_CRITERIA)} criteria`,
      }),
    );
  }
  const cloned = new Map<string, string>();
  for (const [label, description] of entries) {
    if (
      isForbiddenObjectKey(label) ||
      label.trim().length === 0 ||
      label.length > MAX_DECISION_CRITERION_LABEL_CHARS ||
      typeof description !== "string" ||
      description.trim().length === 0 ||
      description.length > MAX_DECISION_CRITERION_DESC_CHARS
    ) {
      return Effect.fail(
        new DecisionConfigError({
          details: `question ${key} criteria labels and descriptions must be safe bounded text`,
        }),
      );
    }
    cloned.set(label, description);
  }
  return Effect.succeed(Object.freeze(Object.fromEntries(cloned)));
};

const cloneScoreCriteria = (
  key: string,
  criteria: readonly string[],
): Effect.Effect<readonly string[], DecisionConfigError> => {
  if (
    !isPlainArray(criteria) ||
    hasUnsafeDescriptors(criteria) ||
    criteria.length < MIN_DECISION_CRITERIA ||
    criteria.length > MAX_DECISION_CRITERIA
  ) {
    return Effect.fail(
      new DecisionConfigError({
        details: `question ${key} must define between ${String(MIN_DECISION_CRITERIA)} and ${String(MAX_DECISION_CRITERIA)} ordered score criteria`,
      }),
    );
  }
  const cloned: string[] = [];
  for (const level of criteria) {
    if (
      typeof level !== "string" ||
      level.trim().length === 0 ||
      level.length > MAX_DECISION_CRITERION_DESC_CHARS
    ) {
      return Effect.fail(
        new DecisionConfigError({
          details: `question ${key} score criteria entries must be non-empty bounded text`,
        }),
      );
    }
    cloned.push(level);
  }
  return Effect.succeed(Object.freeze(cloned));
};

const cloneValidatedQuestion = (
  key: string,
  question: DecisionQuestion,
): Effect.Effect<DecisionQuestion, DecisionConfigError> => {
  if (!isSafePlainObject(question)) {
    return Effect.fail(
      new DecisionConfigError({ details: `question ${key} must be a plain data object` }),
    );
  }
  if (isForbiddenObjectKey(key) || !QUESTION_KEY_PATTERN.test(key)) {
    return Effect.fail(
      new DecisionConfigError({ details: "decision question key must be a safe identifier" }),
    );
  }
  const instructions = question.instructions;
  if (
    typeof instructions !== "string" ||
    instructions.trim().length === 0 ||
    instructions.length > MAX_DECISION_INSTRUCTIONS_CHARS
  ) {
    return Effect.fail(
      new DecisionConfigError({
        details: `question ${key} instructions must be 1 to ${String(MAX_DECISION_INSTRUCTIONS_CHARS)} characters`,
      }),
    );
  }
  if (question.type === "choice") {
    return cloneChoiceCriteria(key, question.criteria).pipe(
      Effect.map((criteria) => Object.freeze({ type: "choice", instructions, criteria })),
    );
  }
  if (question.type === "score") {
    return cloneScoreCriteria(key, question.criteria).pipe(
      Effect.map((criteria) => Object.freeze({ type: "score", instructions, criteria })),
    );
  }
  const questionType: string = question.type;
  if (questionType === "noul") {
    return Effect.succeed(Object.freeze({ type: "noul", instructions }));
  }
  return Effect.fail(
    new DecisionConfigError({ details: `question ${key} has an unsupported type` }),
  );
};

/**
 * Validate and deep-freeze a Gemini Decision 1 request before credential
 * declassification. Returns a WeakSet-tracked `ValidatedDecisionRequest`.
 */
export const validateDecisionRequest = (
  request: DecisionRequest,
): Effect.Effect<ValidatedDecisionRequest, DecisionConfigError> =>
  Effect.gen(function* () {
    if (!isSafePlainObject(request)) {
      return yield* Effect.fail(
        new DecisionConfigError({ details: "decision request must be plain data objects" }),
      );
    }
    const rawQuestions = request.questions;
    if (!isSafePlainObject(rawQuestions)) {
      return yield* Effect.fail(
        new DecisionConfigError({ details: "decision request must be plain data objects" }),
      );
    }
    const rawModel = request.model ?? GEMINI_DECISION_MODEL;
    if (typeof rawModel !== "string") {
      return yield* Effect.fail(
        new DecisionConfigError({ details: "decision model identifier is invalid" }),
      );
    }
    const model = rawModel.trim();
    if (model.length === 0 || !MODEL_PATTERN.test(model)) {
      return yield* Effect.fail(
        new DecisionConfigError({ details: "decision model identifier is invalid" }),
      );
    }
    const rawInput: unknown = new Map<string, unknown>(Object.entries(request)).get("input");
    const normalizedInput = yield* validateInput(rawInput);
    const entries = Object.entries(rawQuestions);
    if (entries.length === 0 || entries.length > MAX_DECISION_QUESTIONS) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: `decision request must include 1 to ${String(MAX_DECISION_QUESTIONS)} questions`,
        }),
      );
    }
    const clonedQuestions = new Map<string, DecisionQuestion>();
    for (const [key, question] of entries) {
      clonedQuestions.set(key, yield* cloneValidatedQuestion(key, question));
    }
    const validated: ValidatedDecisionRequest = new SealedValidatedDecisionRequest(
      model,
      normalizedInput,
      Object.freeze(Object.fromEntries(clonedQuestions)),
    );
    validatedRequests.set(validated, validated);
    return validated;
  });

/** Verify WeakMap provenance or re-validate an unverified request object. */
export const ensureValidatedDecisionRequest = (
  request: DecisionRequest | ValidatedDecisionRequest,
): Effect.Effect<ValidatedDecisionRequest, DecisionConfigError> => {
  if (SealedValidatedDecisionRequest.hasBrand(request)) {
    const existing = validatedRequests.get(request);
    if (existing !== undefined) {
      return Effect.succeed(existing);
    }
  }
  return validateDecisionRequest(request);
};
