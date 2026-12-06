import { Effect, Layer } from "effect";
import {
  executeAuthorizedHttp,
  HttpTransport,
  HttpTransportLive,
} from "../capabilities/llm-http.js";
import { AuditLog, Clock, ClockLive, type AuditLogService } from "../security/audit.js";
import { isSealedClassifiedBox, type ClassifiedBox } from "../security/pii.js";
import {
  DecisionConfigError,
  DecisionProviderError,
  DecisionSchemaError,
  type DecisionError,
} from "./errors.js";
import { DecisionProvider, type DecisionProviderService } from "./gate.js";
import {
  prepareValidatedDecisionHttpCall,
  type PreparedDecisionCall,
} from "./request.js";
import { parseDecisionResponse } from "./response.js";
import {
  DECISION_TIMEOUT_MS,
  GEMINI_DECISION_DEFAULT_URL,
  MAX_DECISION_RESPONSE_BYTES,
  type DecisionAnswer,
  type DecisionRequest,
  type DecisionResult,
  type ValidatedDecisionRequest,
} from "./schema.js";

const SIMPLE_JSON_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['"', '"'],
  ["\\", "\\"],
  ["/", "/"],
  ["b", "\b"],
  ["f", "\f"],
  ["n", "\n"],
  ["r", "\r"],
  ["t", "\t"],
]);

const decodeJsonEscapes = (text: string): string =>
  text.replace(
    /\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))/g,
    (match, hex: string | undefined, simple: string | undefined) => {
      if (hex !== undefined) {
        return String.fromCharCode(Number.parseInt(hex, 16));
      }
      return simple !== undefined ? (SIMPLE_JSON_ESCAPES.get(simple) ?? match) : match;
    },
  );

const redactResultLegends = (
  result: DecisionResult,
  redact: (text: string) => string,
): DecisionResult => {
  const answers = new Map<string, DecisionAnswer>();
  for (const [key, answer] of Object.entries(result.answers)) {
    if (answer.type === "score" && answer.legend !== undefined) {
      const legend = new Map<string, string>();
      for (const [level, desc] of Object.entries(answer.legend)) {
        legend.set(level, redact(desc));
      }
      answers.set(key, { ...answer, legend: Object.fromEntries(legend) });
    } else {
      answers.set(key, answer);
    }
  }
  const answersRecord = Object.fromEntries(answers);
  return result.usage === undefined ? { answers: answersRecord } : { answers: answersRecord, usage: result.usage };
};

const sendPreparedDecision = (
  prepared: PreparedDecisionCall,
  apiKey: ClassifiedBox<"ClassifiedToken">,
): Effect.Effect<DecisionResult, DecisionError, HttpTransport | AuditLog | Clock> =>
  Effect.gen(function* () {
    if (!isSealedClassifiedBox(apiKey, "ClassifiedToken")) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: "decision API key is missing or not a sealed ClassifiedToken",
        }),
      );
    }
    const response = yield* executeAuthorizedHttp(apiKey, prepared.buildCall, {
      timeoutMs: DECISION_TIMEOUT_MS,
      maxResponseBytes: MAX_DECISION_RESPONSE_BYTES,
    }).pipe(
      Effect.mapError((error) => new DecisionProviderError({ details: error.details })),
    );
    if (response.status < 200 || response.status >= 300) {
      const sanitized = response.redact(decodeJsonEscapes(response.body)).slice(0, 300);
      return yield* Effect.fail(
        new DecisionProviderError({
          details: `decision provider returned HTTP ${String(response.status)}: ${sanitized}`,
        }),
      );
    }
    const parsed = yield* parseDecisionResponse(
      response.body,
      prepared.validated.questions,
    ).pipe(
      Effect.mapError(
        (error) => new DecisionSchemaError({ details: response.redact(error.details) }),
      ),
    );
    return redactResultLegends(parsed, response.redact);
  });

/**
 * Execute a Gemini Decision 1 call through `executeAuthorizedHttp`.
 * Validation and token seal checks run before declassification; secrets are
 * redacted from all errors and parsed response text (including JSON-escaped copies).
 */
export const executeDecision = (
  endpointUrl: string,
  request: DecisionRequest | ValidatedDecisionRequest,
  apiKey: ClassifiedBox<"ClassifiedToken">,
): Effect.Effect<DecisionResult, DecisionError, HttpTransport | AuditLog | Clock> =>
  prepareValidatedDecisionHttpCall(endpointUrl, request).pipe(
    Effect.flatMap((prepared) => sendPreparedDecision(prepared, apiKey)),
  );

/** Live Gemini Decision 1 provider wired through `HttpTransportLive`. */
export const makeDecisionLayer = (
  audit: AuditLogService,
  endpointUrl: string = GEMINI_DECISION_DEFAULT_URL,
): Layer.Layer<DecisionProvider> => {
  const deps = Layer.mergeAll(
    HttpTransportLive,
    Layer.succeed(AuditLog, audit),
    ClockLive,
  );
  const service: DecisionProviderService = Object.freeze({
    id: "gemini-decision",
    decide: (request: ValidatedDecisionRequest, apiKey: ClassifiedBox<"ClassifiedToken">) =>
      executeDecision(endpointUrl, request, apiKey).pipe(Effect.provide(deps)),
  });
  return Object.freeze(Layer.succeed(DecisionProvider, service));
};
