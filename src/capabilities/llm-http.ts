import { Context, Effect, Layer } from "effect";
import { request } from "node:https";
import { ReviewProviderError } from "../review/errors.js";
import { parseJsonValue } from "../review/json.js";
import { MAX_RESPONSE_BYTES, REVIEW_TIMEOUT_MS } from "../review/limits.js";
import { buildHttpCall, readProviderText, type LlmEndpoint } from "../review/llm-request.js";
import type { ReviewPrompt } from "../review/prompt.js";
import { ReviewProvider, type ReviewProviderService } from "../review/provider.js";
import { AuditLog, Clock, ClockLive, type AuditLogService } from "../security/audit.js";
import { declassify, type ClassifiedToken } from "../security/pii.js";
import { redactSecret } from "../security/redact.js";

export const LLM_HTTP_ACTOR = "capabilities.llm-http";

export interface HttpCall {
  readonly method: "POST";
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface HttpResponse {
  readonly status: number;
  readonly body: string;
}

export interface HttpTransportService {
  readonly request: (call: HttpCall) => Effect.Effect<HttpResponse, ReviewProviderError>;
}

export class HttpTransport extends Context.Service<HttpTransport, HttpTransportService>()(
  "ironcage/HttpTransport",
) {}

const bytesOf = (chunk: Buffer | string): Buffer =>
  typeof chunk === "string" ? Buffer.from(chunk) : chunk;

/**
 * HTTPS POST. Redirects are not followed. The error text is the Node message
 * only, with no headers attached. The caller redacts the credential.
 */
export const executeHttps = (
  call: HttpCall,
): Effect.Effect<HttpResponse, ReviewProviderError> =>
  Effect.tryPromise({
    try: () =>
      new Promise<HttpResponse>((resolve, reject) => {
        let settled = false;
        let timer: ReturnType<typeof setTimeout> | null = null;
        const clear = (): void => {
          if (timer !== null) {
            clearTimeout(timer);
            timer = null;
          }
        };
        const fail = (error: Error): void => {
          if (settled) {
            return;
          }
          settled = true;
          clear();
          reject(error);
        };
        const succeed = (value: HttpResponse): void => {
          if (settled) {
            return;
          }
          settled = true;
          clear();
          resolve(value);
        };
        const req = request(
          call.url,
          {
            method: call.method,
            headers: {
              ...call.headers,
              "content-length": String(Buffer.byteLength(call.body)),
            },
          },
          (response) => {
            const chunks: Buffer[] = [];
            let size = 0;
            response.on("data", (chunk: Buffer | string) => {
              const bytes = bytesOf(chunk);
              size += bytes.byteLength;
              if (size > MAX_RESPONSE_BYTES) {
                req.destroy();
                fail(new Error("review response exceeded the size limit"));
                return;
              }
              chunks.push(bytes);
            });
            response.on("end", () => {
              succeed({
                status: response.statusCode ?? 0,
                body: Buffer.concat(chunks).toString("utf8"),
              });
            });
            response.on("error", (error: Error) => {
              fail(error);
            });
          },
        );
        req.setTimeout(REVIEW_TIMEOUT_MS, () => {
          fail(new Error("review request timed out"));
          req.destroy();
        });
        req.on("error", (error: Error) => {
          fail(error);
        });
        timer = setTimeout(() => {
          req.destroy();
          fail(new Error("review request timed out"));
        }, REVIEW_TIMEOUT_MS);
        req.write(call.body);
        req.end();
      }),
    catch: (error: unknown) =>
      new ReviewProviderError({
        details:
          error instanceof Error && error.message.length > 0
            ? error.message
            : "https request failed",
      }),
  });

export const HttpTransportLive = Layer.succeed(HttpTransport, {
  request: (call) => executeHttps(call),
});

/**
 * Declassify the key for the Authorization or x-api-key header, call the
 * transport, and redact the key from anything that might be returned.
 */
export const completeReview = (
  endpoint: LlmEndpoint,
  prompt: ReviewPrompt,
  apiKey: ClassifiedToken,
): Effect.Effect<string, ReviewProviderError, HttpTransport | AuditLog | Clock> =>
  Effect.gen(function* () {
    const secret = yield* declassify(apiKey, {
      purpose: "auth-handshake",
      actor: LLM_HTTP_ACTOR,
    }).pipe(
      Effect.mapError((error) => new ReviewProviderError({ details: error.details })),
    );
    const call = buildHttpCall(endpoint, prompt, secret);
    const transport = yield* HttpTransport;
    const response = yield* transport.request(call).pipe(
      Effect.mapError(
        (error) =>
          new ReviewProviderError({ details: redactSecret(error.details, secret) }),
      ),
    );
    if (response.status < 200 || response.status >= 300) {
      const snippet = redactSecret(response.body, secret).slice(0, 300);
      return yield* Effect.fail(
        new ReviewProviderError({
          details: `review provider returned HTTP ${String(response.status)}: ${snippet}`,
        }),
      );
    }
    const json = yield* parseJsonValue(redactSecret(response.body, secret)).pipe(
      Effect.mapError(
        (error) => new ReviewProviderError({ details: redactSecret(error.details, secret) }),
      ),
    );
    const text = yield* readProviderText(endpoint.kind, json);
    return redactSecret(text, secret);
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
  const service: ReviewProviderService = {
    id: endpoint.kind,
    complete: (prompt, apiKey) => completeReview(endpoint, prompt, apiKey).pipe(Effect.provide(deps)),
  };
  return Layer.succeed(ReviewProvider, service);
};
