import { Context, Data, Effect, Layer } from "effect";
import { request } from "node:https";
import { AuditLog, Clock } from "../security/audit.js";
import { declassify, redactSealedText, type ClassifiedToken } from "../security/pii.js";
import { redactSecret } from "../security/redact.js";

export const LLM_HTTP_ACTOR = "capabilities.llm-http";
export const DEFAULT_HTTP_TIMEOUT_MS = 30_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 1_000_000;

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

export interface ExecuteHttpsOptions {
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
}

export class HttpTransportError extends Data.TaggedError("HttpTransportError")<{
  readonly details: string;
}> {}

export interface HttpTransportService {
  readonly request: (
    call: HttpCall,
    options?: ExecuteHttpsOptions,
  ) => Effect.Effect<HttpResponse, HttpTransportError>;
}

export class HttpTransport extends Context.Service<HttpTransport, HttpTransportService>()(
  "ironcage/HttpTransport",
) {}

export interface AuthorizedHttpResponse {
  readonly status: number;
  readonly body: string;
  readonly redact: (text: string) => string;
}

const bytesOf = (chunk: Buffer | string): Buffer =>
  typeof chunk === "string" ? Buffer.from(chunk) : chunk;

const performHttpsPost = (
  call: HttpCall,
  timeoutMs: number,
  maxResponseBytes: number,
): Promise<HttpResponse> =>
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
          if (size > maxResponseBytes) {
            req.destroy();
            fail(new Error("https response exceeded the size limit"));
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
    req.setTimeout(timeoutMs, () => {
      fail(new Error("https request timed out"));
      req.destroy();
    });
    req.on("error", (error: Error) => {
      fail(error);
    });
    timer = setTimeout(() => {
      req.destroy();
      fail(new Error("https request timed out"));
    }, timeoutMs);
    req.write(call.body);
    req.end();
  });

/**
 * HTTPS POST. Redirects are not followed. The error text is the Node message
 * only, with no headers attached. The caller redacts the credential.
 */
export const executeHttps = (
  call: HttpCall,
  options?: ExecuteHttpsOptions,
): Effect.Effect<HttpResponse, HttpTransportError> => {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const maxResponseBytes = options?.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (
    !Number.isFinite(timeoutMs) ||
    timeoutMs <= 0 ||
    !Number.isFinite(maxResponseBytes) ||
    maxResponseBytes <= 0
  ) {
    return Effect.fail(new HttpTransportError({ details: "invalid https transport options" }));
  }
  return Effect.tryPromise({
    try: () => performHttpsPost(call, timeoutMs, maxResponseBytes),
    catch: (error: unknown) =>
      new HttpTransportError({
        details:
          error instanceof Error && error.message.length > 0
            ? error.message
            : "https request failed",
      }),
  });
};

export const HttpTransportLive = Layer.succeed(HttpTransport, {
  request: (call, options) => executeHttps(call, options),
});

/**
 * Declassify the key for the request, execute through `HttpTransport`, and
 * redact the credential from errors, response body, and downstream text.
 */
export const executeAuthorizedHttp = (
  apiKey: ClassifiedToken,
  buildCall: (secret: string) => HttpCall,
  options?: ExecuteHttpsOptions,
): Effect.Effect<
  AuthorizedHttpResponse,
  HttpTransportError,
  HttpTransport | AuditLog | Clock
> =>
  Effect.gen(function* () {
    const secret = yield* declassify(apiKey, {
      purpose: "auth-handshake",
      actor: LLM_HTTP_ACTOR,
    }).pipe(
      Effect.mapError(
        (error) =>
          new HttpTransportError({ details: redactSealedText(apiKey, error.details) }),
      ),
    );
    const call = buildCall(secret);
    const transport = yield* HttpTransport;
    const response = yield* transport.request(call, options).pipe(
      Effect.mapError(
        (error) =>
          new HttpTransportError({ details: redactSecret(error.details, secret) }),
      ),
    );
    return {
      status: response.status,
      body: redactSecret(response.body, secret),
      redact: (text: string) => redactSecret(text, secret),
    };
  });
