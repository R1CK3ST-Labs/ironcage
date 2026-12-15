import { ClassifiedToken, type ClassifiedBox } from "../security/pii.js";
import { redactSecret } from "../security/redact.js";
import { inspectKeyFormat, type KeyFormatResult } from "./key-format.js";
import type { LlmEndpoint } from "./llm-request.js";
import { Data, Effect } from "effect";
import { SecretExec, type SecretExecService } from "../capabilities/secret-exec.js";
import { freezeErrorClass } from "../shared/type-guards.js";
import { ReviewConfigError } from "./errors.js";
import {
  helperRequestStdin,
  KEYCHAIN_ACCOUNT,
  parseHelperStdout,
  parsePlatform,
  planKeychainRead,
  sourceOrder,
  trimCommandNewline,
  type CredentialSourceId,
  type KeychainAccount,
  type SourceMode,
} from "./key-sources.js";
import { CREDENTIAL_COMMAND_TIMEOUT_MS, MAX_CREDENTIAL_BYTES } from "./limits.js";

export type { CredentialSourceId, SourceMode } from "./key-sources.js";

/**
 * A credential source failed before it could say whether a secret exists.
 * The code is fixed. Command output is not stored on the error.
 */
export class CredentialSourceError extends Data.TaggedError("CredentialSourceError")<{
  readonly code: "unavailable";
}> {}
freezeErrorClass(CredentialSourceError);

export interface CredentialSource {
  readonly id: CredentialSourceId;
  readonly read: () => Effect.Effect<string | null, CredentialSourceError>;
}

export type SourcePresenceValue = "set" | "missing" | "unavailable" | "skipped";

export interface SourcePresence {
  readonly id: CredentialSourceId;
  readonly presence: SourcePresenceValue;
}

export interface CredentialResolution {
  readonly attempts: readonly SourcePresence[];
  readonly selected: CredentialSourceId | "none";
  readonly presence: "set" | "missing";
  readonly token: ClassifiedBox<"ClassifiedToken"> | null;
  readonly format: KeyFormatResult;
  readonly redact: (text: string) => string;
}

export interface CredentialReaders {
  readonly keychain: CredentialSource;
  readonly helper: CredentialSource;
  readonly env: CredentialSource;
}

export interface CredentialCliInput {
  readonly mode: SourceMode;
  readonly platform: string;
  readonly helperPath: string;
  readonly envSecret: string;
  readonly endpoint?: LlmEndpoint;
  readonly account?: KeychainAccount;
  readonly systemRoot?: string | undefined;
  readonly windir?: string | undefined;
}

type ReadAttempt =
  | { readonly _tag: "unavailable" }
  | { readonly _tag: "missing" }
  | { readonly _tag: "set"; readonly secret: string };

const unavailable = (): CredentialSourceError =>
  new CredentialSourceError({ code: "unavailable" });

export const validateHelperPath = (
  helperPath: string,
): Effect.Effect<string, ReviewConfigError> => {
  if (helperPath.length === 0) {
    return Effect.succeed("");
  }
  if (
    helperPath.includes("\0") ||
    helperPath.includes("\n") ||
    helperPath.includes("\r") ||
    helperPath.startsWith("-")
  ) {
    return Effect.fail(
      new ReviewConfigError({
        details: "IRONCAGE_CREDENTIAL_HELPER must be an executable path",
      }),
    );
  }
  return Effect.succeed(helperPath);
};

export const envCredentialSource = (envSecret: string): CredentialSource => ({
  id: "env",
  read: () => {
    const trimmed = envSecret.trim();
    return Effect.succeed(trimmed.length === 0 ? null : trimmed);
  },
});

export const keychainCredentialSource = (
  platform: string,
  exec: SecretExecService,
  account: KeychainAccount = KEYCHAIN_ACCOUNT,
  systemRoot?: string,
  windir?: string,
): CredentialSource => {
  const plan = planKeychainRead(parsePlatform(platform), account, systemRoot, windir);
  return {
    id: "keychain",
    read: () => {
      if (!plan.supported) {
        return Effect.fail(unavailable());
      }
      return exec
        .run({
          command: plan.command,
          args: plan.args,
          stdin: plan.stdin,
          timeoutMs: plan.timeoutMs,
          maxBytes: MAX_CREDENTIAL_BYTES,
        })
        .pipe(
          Effect.mapError(() => unavailable()),
          Effect.flatMap((result) => {
            if (result.exitCode !== 0) {
              return Effect.fail(unavailable());
            }
            const secret = trimCommandNewline(result.stdout);
            return Effect.succeed(secret.length === 0 ? null : secret);
          }),
        );
    },
  };
};

export const helperCredentialSource = (
  helperPath: string,
  exec: SecretExecService,
  account: KeychainAccount = KEYCHAIN_ACCOUNT,
): CredentialSource => ({
  id: "helper",
  read: () => {
    if (helperPath.length === 0) {
      return Effect.fail(unavailable());
    }
    return exec
      .run({
        command: helperPath,
        args: [],
        stdin: helperRequestStdin(account),
        timeoutMs: CREDENTIAL_COMMAND_TIMEOUT_MS,
        maxBytes: MAX_CREDENTIAL_BYTES,
        envProfile: "credential-helper",
      })
      .pipe(
        Effect.mapError(() => unavailable()),
        Effect.flatMap((result) => {
          if (result.exitCode !== 0) {
            return Effect.fail(unavailable());
          }
          const parsed = parseHelperStdout(result.stdout);
          if (parsed.status === "invalid") {
            return Effect.fail(unavailable());
          }
          if (parsed.status === "missing") {
            return Effect.succeed(null);
          }
          return Effect.succeed(parsed.secret);
        }),
      );
  },
});

const readAttempt = (
  source: CredentialSource,
): Effect.Effect<ReadAttempt> =>
  Effect.match(source.read(), {
    onFailure: (): ReadAttempt => ({ _tag: "unavailable" }),
    onSuccess: (secret): ReadAttempt => {
      if (secret === null || secret.length === 0) {
        return { _tag: "missing" };
      }
      return { _tag: "set", secret };
    },
  });

/**
 * Load the first source that has a credential.
 *
 * Later sources are reported as `skipped` and are not read, so a keychain hit
 * does not also pull the environment into memory.
 */
const readerForSource = (
  readers: CredentialReaders,
  id: CredentialSourceId,
): CredentialSource => {
  switch (id) {
    case "env":
      return readers.env;
    case "keychain":
      return readers.keychain;
    case "helper":
      return readers.helper;
  }
};

export const resolveCredential = (
  mode: SourceMode,
  readers: CredentialReaders,
  endpoint?: LlmEndpoint,
): Effect.Effect<CredentialResolution> =>
  Effect.gen(function* () {
    const order = sourceOrder(mode);
    const attempts: SourcePresence[] = [];
    let selected: CredentialSourceId | "none" = "none";
    let token: ClassifiedBox<"ClassifiedToken"> | null = null;
    let format: KeyFormatResult = { format: "invalid", formatReason: "empty" };
    let redact: (text: string) => string = (t) => t;
    for (const id of order) {
      if (selected !== "none") {
        attempts.push({ id, presence: "skipped" });
        continue;
      }
      const attempt = yield* readAttempt(readerForSource(readers, id));
      if (attempt._tag === "set") {
        attempts.push({ id, presence: "set" });
        selected = id;
        format = endpoint
          ? inspectKeyFormat(attempt.secret, endpoint)
          : inspectKeyFormat(attempt.secret, { kind: "openai", url: "" });
        const parsed = ClassifiedToken.safeParse(attempt.secret);
        if (parsed.success) {
          token = parsed.data;
        }
        const captured = attempt.secret;
        redact = (text: string) => redactSecret(text, captured);
        continue;
      }
      attempts.push({ id, presence: attempt._tag === "missing" ? "missing" : "unavailable" });
    }
    const resolution: CredentialResolution = {
      attempts,
      selected,
      presence: selected === "none" ? "missing" : "set",
      token,
      format,
      redact,
    };
    return resolution;
  });

export const resolveCredentialForCli = (
  input: CredentialCliInput,
): Effect.Effect<CredentialResolution, ReviewConfigError, SecretExec> =>
  Effect.gen(function* () {
    const helperPath = yield* validateHelperPath(input.helperPath);
    const exec = yield* SecretExec;
    const account = input.account ?? KEYCHAIN_ACCOUNT;
    return yield* resolveCredential(
      input.mode,
      {
        keychain: keychainCredentialSource(
          input.platform,
          exec,
          account,
          input.systemRoot,
          input.windir,
        ),
        helper: helperCredentialSource(helperPath, exec, account),
        env: envCredentialSource(input.envSecret),
      },
      input.endpoint,
    );
  });
