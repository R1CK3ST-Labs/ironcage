import { Context, Data, Effect, Layer } from "effect";
import { lookup as nodeDnsLookup, type LookupAddress } from "node:dns";
import type { IncomingMessage } from "node:http";
import { request } from "node:https";
import { isIP, type LookupFunction } from "node:net";
import { AuditLog, Clock } from "../security/audit.js";
import {
  declassify,
  isSealedClassifiedBox,
  type ClassifiedToken,
} from "../security/pii.js";
import { redactSecret } from "../security/redact.js";
import { freezeErrorClass, freezeServiceTag } from "../shared/type-guards.js";
import { isNonPublicIpAddress, parsePublicHttpsUrl } from "../shared/validation.js";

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

export interface ResolvedHostAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export type HostLookup = (hostname: string) => Promise<readonly ResolvedHostAddress[]>;

export interface ExecuteHttpsOptions {
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly lookup?: HostLookup;
}

export class HttpTransportError extends Data.TaggedError("HttpTransportError")<{
  readonly details: string;
}> {}
freezeErrorClass(HttpTransportError);

export interface HttpTransportService {
  readonly request: (
    call: HttpCall,
    options?: ExecuteHttpsOptions,
  ) => Effect.Effect<HttpResponse, HttpTransportError>;
}

export class HttpTransport extends Context.Service<HttpTransport, HttpTransportService>()(
  "ironcage/HttpTransport",
) {}
freezeServiceTag(HttpTransport);

export interface AuthorizedHttpResponse {
  readonly status: number;
  readonly body: string;
  readonly redact: (text: string) => string;
}

const bytesOf = (chunk: Buffer | string): Buffer =>
  typeof chunk === "string" ? Buffer.from(chunk) : chunk;

const collectHttpsResponse = (
  req: ReturnType<typeof request>,
  response: IncomingMessage,
  maxResponseBytes: number,
  succeed: (value: HttpResponse) => void,
  fail: (error: Error) => void,
): void => {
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
};

const stripBrackets = (hostname: string): string =>
  hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;

const defaultDnsLookup: HostLookup = (hostname) =>
  new Promise<readonly ResolvedHostAddress[]>((resolve, reject) => {
    nodeDnsLookup(hostname, { all: true, order: "verbatim" }, (error, addresses) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve(
        addresses.map((entry) => ({
          address: entry.address,
          family: entry.family === 6 ? 6 : 4,
        })),
      );
    });
  });

export const resolvePinnedAddress = (
  hostname: string,
  lookup: HostLookup | undefined,
): Promise<ResolvedHostAddress> => {
  const cleanHost = stripBrackets(hostname);
  const literalFamily = isIP(cleanHost);
  if (lookup === undefined && literalFamily !== 0) {
    if (isNonPublicIpAddress(cleanHost)) {
      return Promise.reject(new Error("https transport host resolved to a non-public address"));
    }
    return Promise.resolve({ address: cleanHost, family: literalFamily === 6 ? 6 : 4 });
  }
  const runLookup = lookup ?? defaultDnsLookup;
  return runLookup(cleanHost).then((addresses) => {
    if (addresses.length === 0 || addresses.some((entry) => isNonPublicIpAddress(entry.address))) {
      return Promise.reject(new Error("https transport host resolved to a non-public address"));
    }
    const first = addresses[0];
    if (first === undefined) {
      return Promise.reject(new Error("https transport host resolution returned no addresses"));
    }
    return first;
  });
};

export const makePinnedLookup =
  (pinned: ResolvedHostAddress): LookupFunction =>
  (_hostname, lookupOptions, callback) => {
    if (lookupOptions.all === true) {
      const list: LookupAddress[] = [{ address: pinned.address, family: pinned.family }];
      callback(null, list);
      return;
    }
    callback(null, pinned.address, pinned.family);
  };

const performHttpsPost = (
  url: URL,
  call: HttpCall,
  timeoutMs: number,
  maxResponseBytes: number,
  lookup: HostLookup | undefined,
  signal?: AbortSignal,
): Promise<HttpResponse> =>
  new Promise<HttpResponse>((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let reqRef: ReturnType<typeof request> | null = null;
    const onAbort = (): void => {
      reqRef?.destroy();
      fail(new Error("https request aborted"));
    };
    const clear = (): void => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      signal?.removeEventListener("abort", onAbort);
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
    if (signal?.aborted) {
      fail(new Error("https request aborted"));
      return;
    }
    signal?.addEventListener("abort", onAbort, { once: true });
    timer = setTimeout(() => {
      reqRef?.destroy();
      fail(new Error("https request timed out"));
    }, timeoutMs);
    resolvePinnedAddress(url.hostname, lookup).then(
      (pinned) => {
        if (settled) {
          return;
        }
        const cleanHost = stripBrackets(url.hostname);
        const req = request(
          url,
          {
            method: call.method,
            headers: {
              ...call.headers,
              "content-length": String(Buffer.byteLength(call.body)),
            },
            lookup: makePinnedLookup(pinned),
            ...(isIP(cleanHost) === 0 ? { servername: cleanHost } : {}),
          },
          (response) => {
            collectHttpsResponse(req, response, maxResponseBytes, succeed, fail);
          },
        );
        reqRef = req;
        req.setTimeout(timeoutMs, () => {
          fail(new Error("https request timed out"));
          req.destroy();
        });
        req.on("error", (error: Error) => {
          fail(error);
        });
        req.write(call.body);
        req.end();
      },
      (error: unknown) => {
        fail(error instanceof Error ? error : new Error("https host resolution failed"));
      },
    );
  });

/**
 * HTTPS POST. Redirects are not followed. Validates public HTTPS URL, rejects
 * private/non-public DNS resolutions, and pins the vetted socket address.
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
  return parsePublicHttpsUrl(call.url, "https transport URL").pipe(
    Effect.mapError((details) => new HttpTransportError({ details })),
    Effect.flatMap((url) =>
      Effect.tryPromise({
        try: (signal) =>
          performHttpsPost(url, call, timeoutMs, maxResponseBytes, options?.lookup, signal),
        catch: (error: unknown) =>
          new HttpTransportError({
            details:
              error instanceof Error && error.message.length > 0
                ? error.message
                : "https request failed",
          }),
      }),
    ),
  );
};

export const HttpTransportLive = Object.freeze(
  Layer.succeed(
    HttpTransport,
    Object.freeze({
      request: (call: HttpCall, options?: ExecuteHttpsOptions) => executeHttps(call, options),
    }),
  ),
);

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
    if (!isSealedClassifiedBox(apiKey, "ClassifiedToken")) {
      return yield* Effect.fail(
        new HttpTransportError({
          details: "ClassifiedToken was not issued by a classified schema",
        }),
      );
    }
    const secret = yield* declassify(apiKey, {
      purpose: "auth-handshake",
      actor: LLM_HTTP_ACTOR,
    }).pipe(
      Effect.mapError(
        (error) =>
          new HttpTransportError({
            details: `credential declassification refused (${error._tag})`,
          }),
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
    return Object.freeze({
      status: response.status,
      body: redactSecret(response.body, secret),
      redact: (text: string) => redactSecret(text, secret),
    });
  });
