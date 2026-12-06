import { request } from "node:https";
import { Context, Effect, Layer } from "effect";
import { freezeServiceTag } from "../shared/type-guards.js";

export const DEFAULT_REACHABILITY_TIMEOUT_MS = 10_000;

export interface ProbeHttpsOptions {
  readonly timeoutMs?: number;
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

export const probeHttps = (
  url: string,
  options?: ProbeHttpsOptions,
): Effect.Effect<ReachabilityObservation> => {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_REACHABILITY_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return Effect.succeed(unreachable("timeout"));
  }
  return Effect.tryPromise(
    () =>
      new Promise<ReachabilityObservation>((resolve) => {
        let settled = false;
        let timer: ReturnType<typeof setTimeout> | null = null;
        const finish = (value: ReachabilityObservation): void => {
          if (settled) {
            return;
          }
          settled = true;
          if (timer !== null) {
            clearTimeout(timer);
            timer = null;
          }
          resolve(value);
        };
        const req = request(
          url,
          {
            method: "GET",
            headers: { accept: "application/json" },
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
        timer = setTimeout(() => {
          req.destroy();
          finish(unreachable("timeout"));
        }, timeoutMs);
        req.on("error", () => {
          finish(unreachable("connection"));
        });
        req.end();
      }),
  ).pipe(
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
