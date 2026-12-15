import { Effect } from "effect";
import { Reachability } from "../capabilities/reachability.js";
import { SecretExec } from "../capabilities/secret-exec.js";
import type { AuthorRecord } from "./author-manifest.js";
import {
  resolveCredentialForCli,
  type CredentialResolution,
  type CredentialSourceId,
  type SourceMode,
  type SourcePresence,
} from "./credentials.js";
import { ReviewConfigError } from "./errors.js";
import { reachabilityUrl, type KeyFormatReason } from "./key-format.js";
import { REACHABILITY_TIMEOUT_MS } from "./limits.js";
import { endpointHost, type LlmEndpoint, type ProviderKind } from "./llm-request.js";
import { redactSecret } from "../security/redact.js";

export interface DoctorInput {
  readonly mode: SourceMode;
  readonly platform: string;
  readonly helperPath: string;
  readonly envSecret: string;
  readonly endpoint: LlmEndpoint;
  readonly offline: boolean;
  readonly author: AuthorRecord;
  readonly systemRoot?: string | undefined;
  readonly windir?: string | undefined;
}

export interface DoctorKeyReport {
  readonly presence: "set" | "missing";
  readonly source: CredentialSourceId | "none";
  readonly format: "ok" | "invalid";
  readonly formatReason: KeyFormatReason;
}

export interface DoctorProviderReport {
  readonly kind: ProviderKind;
  readonly host: string;
  readonly reachability: "reachable" | "unreachable" | "skipped";
  readonly reason: "http" | "timeout" | "connection" | "offline";
  readonly httpStatus: number | null;
}

export interface DoctorAuthorReport {
  readonly source: AuthorRecord["source"];
  readonly model: "set" | "missing";
  readonly session: "set" | "missing";
}

/**
 * Safe to print. The credential is not a field on this object.
 * `key.presence` is `set` or `missing` and nothing else about the secret.
 */
export interface DoctorReport {
  readonly key: DoctorKeyReport;
  readonly sources: readonly SourcePresence[];
  readonly provider: DoctorProviderReport;
  readonly author: DoctorAuthorReport;
}

export interface DoctorResult {
  readonly report: DoctorReport;
  readonly redact: (text: string) => string;
}

const keyReport = (resolved: CredentialResolution): DoctorKeyReport => ({
  presence: resolved.presence,
  source: resolved.selected,
  format: resolved.format.format,
  formatReason: resolved.format.formatReason,
});

const authorReport = (author: AuthorRecord): DoctorAuthorReport => ({
  source: author.source,
  model: author.model.length === 0 ? "missing" : "set",
  session: author.sessionId.length === 0 ? "missing" : "set",
});

/**
 * Setup check.
 *
 * The provider probe is a GET with no credential. `redactionNeedle` is returned
 * beside the report so the CLI can scrub stdout if a defect ever echoed it.
 */
export const runDoctor = (
  input: DoctorInput,
): Effect.Effect<DoctorResult, ReviewConfigError, SecretExec | Reachability> =>
  Effect.gen(function* () {
    const resolved = yield* resolveCredentialForCli({
      mode: input.mode,
      platform: input.platform,
      helperPath: input.helperPath,
      envSecret: input.envSecret,
      endpoint: input.endpoint,
      systemRoot: input.systemRoot,
      windir: input.windir,
    });
    const host = yield* endpointHost(input.endpoint.url);
    let provider: DoctorProviderReport;
    if (input.offline) {
      provider = {
        kind: input.endpoint.kind,
        host,
        reachability: "skipped",
        reason: "offline",
        httpStatus: null,
      };
    } else {
      const probe = yield* Reachability;
      const observation = yield* probe.probe(reachabilityUrl(input.endpoint), {
        timeoutMs: REACHABILITY_TIMEOUT_MS,
      });
      provider = {
        kind: input.endpoint.kind,
        host,
        reachability: observation.outcome,
        reason: observation.reason,
        httpStatus: observation.httpStatus,
      };
    }
    const report: DoctorReport = {
      key: keyReport(resolved),
      sources: resolved.attempts,
      provider,
      author: authorReport(input.author),
    };
    const result: DoctorResult = {
      report,
      redact: resolved.redact,
    };
    return result;
  });

export const renderDoctorJson = (
  report: DoctorReport,
  redactOrNeedle: ((text: string) => string) | string,
): string => {
  const json = JSON.stringify(report, null, 2);
  return typeof redactOrNeedle === "function"
    ? redactOrNeedle(json)
    : redactSecret(json, redactOrNeedle);
};

/**
 * Exit 0 means the credential is present, its format is accepted, and the
 * provider answered or the probe was skipped. Exit 2 is a local setup problem.
 */
export const doctorExitCode = (report: DoctorReport): number => {
  if (report.key.presence !== "set" || report.key.format !== "ok") {
    return 2;
  }
  if (report.provider.reachability === "unreachable") {
    return 2;
  }
  return 0;
};
