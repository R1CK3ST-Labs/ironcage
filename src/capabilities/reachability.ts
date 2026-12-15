import { request } from "node:https";
import { isIP } from "node:net";
import { Context, Effect, Layer } from "effect";
import { freezeServiceTag } from "../shared/type-guards.js";
import { parsePublicHttpsUrl } from "../shared/validation.js";
import { makePinnedLookup, resolvePinnedAddress, type HostLookup } from "./llm-http.js";

export const DEFAULT_REACHABILITY_TIMEOUT_MS = 10_000;

export interface ProbeHttpsOptions {
  readonly timeoutMs?: number;
  readonly lookup?: HostLookup;
}

/**
 * Unauthenticated HTTPS GET.
 *
 * The probe takes a URL and no credential. A response of any status means the
 * host answered. Timeouts and connection failures stay on the success channel
 * as `unreachable`, and the Node error text is dropped.
 */
export interface ReachabilityObservation {
  readonly outcome: "reachable" | "unreachable";
  readonly httpStatus: number | null;
  readonly reason: "http" | "timeout" | "connection";
}

export interface ReachabilityService {
  readonly probe: (
    url: string,
    options?: ProbeHttpsOptions,
  ) => Effect.Effect<ReachabilityObservation>;
}

export class Reachability extends Context.Service<Reachability, ReachabilityService>()(
  "ironcage/Reachability",
) {}
freezeServiceTag(Reachability);

const unreachable = (
  reason: "timeout" | "connection",
): ReachabilityObservation => ({
  outcome: "unreachable",
  httpStatus: null,
  reason,
});

const stripBrackets = (hostname: string): string =>
  hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;

export const probeHttps = (
  url: string,
  options?: ProbeHttpsOptions,
): Effect.Effect<ReachabilityObservation> => {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_REACHABILITY_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return Effect.succeed(unreachable("timeout"));
  }
  return parsePublicHttpsUrl(url, "reachability URL").pipe(
    Effect.flatMap((parsedUrl) =>
      Effect.tryPromise((signal) =>
        new Promise<ReachabilityObservation>((resolve) => {
          let settled = false;
          let timer: ReturnType<typeof setTimeout> | null = null;
          let reqRef: ReturnType<typeof request> | null = null;
          const onAbort = (): void => {
            reqRef?.destroy();
            finish(unreachable("connection"));
          };
          const finish = (value: ReachabilityObservation): void => {
            if (settled) {
              return;
            }
            settled = true;
            if (timer !== null) {
              clearTimeout(timer);
              timer = null;
            }
            signal.removeEventListener("abort", onAbort);
            resolve(value);
          };
          if (signal.aborted) {
            finish(unreachable("connection"));
            return;
          }
          signal.addEventListener("abort", onAbort, { once: true });
          timer = setTimeout(() => {
            reqRef?.destroy();
            finish(unreachable("timeout"));
          }, timeoutMs);
          resolvePinnedAddress(parsedUrl.hostname, options?.lookup).then(
            (pinned) => {
              if (settled) {
                return;
              }
              const cleanHost = stripBrackets(parsedUrl.hostname);
              const req = request(
                parsedUrl,
                {
                  method: "GET",
                  headers: { accept: "application/json" },
                  lookup: makePinnedLookup(pinned),
                  ...(isIP(cleanHost) === 0 ? { servername: cleanHost } : {}),
                },
                (response) => {
                  response.resume();
                  const status = response.statusCode;
                  finish({
                    outcome: "reachable",
                    httpStatus: typeof status === "number" ? status : null,
                    reason: "http",
                  });
                },
              );
              reqRef = req;
              req.setTimeout(timeoutMs, () => {
                req.destroy();
                finish(unreachable("timeout"));
              });
              req.on("error", () => {
                finish(unreachable("connection"));
              });
              req.end();
            },
            () => {
              finish(unreachable("connection"));
            },
          );
        }),
      ),
    ),
    Effect.match({
      onFailure: (): ReachabilityObservation => unreachable("connection"),
      onSuccess: (value) => value,
    }),
  );
};

export const ReachabilityLive = Object.freeze(
  Layer.succeed(
    Reachability,
    Object.freeze({
      probe: (url: string, options?: ProbeHttpsOptions) => probeHttps(url, options),
    }),
  ),
);
