import { request } from "node:https";
import { Context, Effect, Layer } from "effect";
import { REACHABILITY_TIMEOUT_MS } from "../review/limits.js";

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
  readonly probe: (url: string) => Effect.Effect<ReachabilityObservation>;
}

export class Reachability extends Context.Service<Reachability, ReachabilityService>()(
  "ironcage/Reachability",
) {}

const unreachable = (
  reason: "timeout" | "connection",
): ReachabilityObservation => ({
  outcome: "unreachable",
  httpStatus: null,
  reason,
});

export const probeHttps = (url: string): Effect.Effect<ReachabilityObservation> =>
  Effect.tryPromise(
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
        }, REACHABILITY_TIMEOUT_MS);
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

export const ReachabilityLive = Layer.succeed(Reachability, {
  probe: (url) => probeHttps(url),
});
