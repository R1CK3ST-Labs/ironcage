import { Effect, Layer } from "effect";
import {
  executeAuthorizedHttp,
  HttpTransport,
  HttpTransportLive,
} from "../capabilities/llm-http.js";
import { AuditLog, Clock, ClockLive, type AuditLogService } from "../security/audit.js";
import type { ClassifiedToken } from "../security/pii.js";
import { ReviewProviderError } from "./errors.js";
import { parseJsonValue } from "./json.js";
import { MAX_RESPONSE_BYTES, REVIEW_TIMEOUT_MS } from "./limits.js";
import { prepareHttpCall, readProviderText, type LlmEndpoint } from "./llm-request.js";
import type { ReviewPrompt } from "./prompt.js";
import { ReviewProvider, type ReviewProviderService } from "./provider.js";

/**
 * Execute an independent review completion via the authorized HTTP capability,
 * keeping secret declassification inside `capabilities/llm-http.ts`.
 */
export const completeReview = (
  endpoint: LlmEndpoint,
  prompt: ReviewPrompt,
  apiKey: ClassifiedToken,
): Effect.Effect<string, ReviewProviderError, HttpTransport | AuditLog | Clock> =>
  Effect.gen(function* () {
    const buildCall = yield* prepareHttpCall(endpoint, prompt);
    const response = yield* executeAuthorizedHttp(
      apiKey,
      buildCall,
      { timeoutMs: REVIEW_TIMEOUT_MS, maxResponseBytes: MAX_RESPONSE_BYTES },
    ).pipe(
      Effect.mapError((error) => new ReviewProviderError({ details: error.details })),
    );
    if (response.status < 200 || response.status >= 300) {
      const snippet = response.body.slice(0, 300);
      return yield* Effect.fail(
        new ReviewProviderError({
          details: response.redact(
            `review provider returned HTTP ${String(response.status)}: ${snippet}`,
          ),
        }),
      );
    }
    const json = yield* parseJsonValue(response.body).pipe(
      Effect.mapError(
        (error) => new ReviewProviderError({ details: response.redact(error.details) }),
      ),
    );
    const text = yield* readProviderText(endpoint.kind, json).pipe(
      Effect.mapError(
        (error) => new ReviewProviderError({ details: response.redact(error.details) }),
      ),
    );
    return response.redact(text);
  });

/** Live reviewer provider. The audit log is the caller's memory log. */
export const makeReviewLayer = (
  endpoint: LlmEndpoint,
  audit: AuditLogService,
): Layer.Layer<ReviewProvider> => {
  const deps = Layer.mergeAll(
    HttpTransportLive,
    Layer.succeed(AuditLog, audit),
    ClockLive,
  );
  const service: ReviewProviderService = Object.freeze({
    id: endpoint.kind,
    complete: (prompt: ReviewPrompt, apiKey: ClassifiedToken) =>
      completeReview(endpoint, prompt, apiKey).pipe(Effect.provide(deps)),
  });
  return Object.freeze(Layer.succeed(ReviewProvider, service));
};
