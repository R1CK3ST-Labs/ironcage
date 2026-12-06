import { Effect } from "effect";
import type { HttpCall } from "../capabilities/llm-http.js";
import { parsePublicHttpsUrl } from "../shared/validation.js";
import { DecisionConfigError } from "./errors.js";
import {
  ensureValidatedDecisionRequest,
  GEMINI_DECISION_DEFAULT_URL,
  MAX_DECISION_BODY_BYTES,
  validateDecisionRequest,
  type DecisionRequest,
  type ValidatedDecisionRequest,
} from "./schema.js";

const DECISIONS_SUFFIX = "/decisions";
const utf8Encoder = new TextEncoder();

export interface PreparedDecisionCall {
  readonly validated: ValidatedDecisionRequest;
  readonly buildCall: (secret: string) => HttpCall;
}

/** Resolve and validate the HTTPS Decision 1 endpoint URL (no query/hash). */
export const resolveDecisionEndpoint = (
  baseUrlRaw: string,
): Effect.Effect<string, DecisionConfigError> =>
  Effect.gen(function* () {
    const trimmed = baseUrlRaw.trim();
    const raw = trimmed.length > 0 ? trimmed : GEMINI_DECISION_DEFAULT_URL;
    if (raw.includes("?") || raw.includes("#")) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: "decision base URL must not include query parameters or fragments",
        }),
      );
    }
    const url = yield* parsePublicHttpsUrl(raw, "decision base URL").pipe(
      Effect.mapError((details) => new DecisionConfigError({ details })),
    );
    const trimmedPath = url.pathname.endsWith("/")
      ? url.pathname.slice(0, -1)
      : url.pathname;
    url.pathname = trimmedPath.endsWith(DECISIONS_SUFFIX)
      ? trimmedPath
      : `${trimmedPath}${DECISIONS_SUFFIX}`;
    return url.toString();
  });

/** Internal builder returning the frozen validated snapshot + deferred `HttpCall`. */
export const prepareValidatedDecisionHttpCall = (
  endpointUrl: string,
  request: DecisionRequest | ValidatedDecisionRequest,
): Effect.Effect<PreparedDecisionCall, DecisionConfigError> =>
  Effect.gen(function* () {
    const validated = yield* ensureValidatedDecisionRequest(request);
    const url = yield* resolveDecisionEndpoint(endpointUrl);
    const body = JSON.stringify({
      model: validated.model,
      input: validated.input,
      questions: validated.questions,
    });
    if (utf8Encoder.encode(body).byteLength > MAX_DECISION_BODY_BYTES) {
      return yield* Effect.fail(
        new DecisionConfigError({
          details: `decision request body exceeds ${String(MAX_DECISION_BODY_BYTES)} bytes`,
        }),
      );
    }
    return {
      validated,
      buildCall: (secret: string): HttpCall => ({
        method: "POST",
        url,
        headers: {
          "content-type": "application/json",
          "x-goog-api-key": secret,
        },
        body,
      }),
    };
  });

/**
 * Validate endpoint, request, and serialized body cap before declassifying the
 * API key, returning a deferred builder that injects `secret` onto `x-goog-api-key`.
 */
export const prepareDecisionHttpCall = (
  endpointUrl: string,
  request: DecisionRequest,
): Effect.Effect<(secret: string) => HttpCall, DecisionConfigError> =>
  validateDecisionRequest(request).pipe(
    Effect.flatMap((validated) => prepareValidatedDecisionHttpCall(endpointUrl, validated)),
    Effect.map((prepared) => prepared.buildCall),
  );
