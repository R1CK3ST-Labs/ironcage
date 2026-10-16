import { z } from "zod";
import { Data, Effect } from "effect";
import { Logger, LoggerLive } from "./capabilities/logger.js";
import {
  ClassifiedEmail,
  ClassifiedToken,
  declassify,
  safeLog,
} from "./security/pii.js";

// Domain Schema using Opaque ClassifiedBox PII types
export const UserPayload = z.object({
  id: z.string().min(1),
  email: ClassifiedEmail,
  token: ClassifiedToken,
});
export type UserPayload = z.infer<typeof UserPayload>;

// Strongly-typed Domain Error
export class ValidationError extends Data.TaggedError("ValidationError")<{
  readonly message: string;
}> {}

/**
 * Pure Effect-TS business logic executing strictly within the Ironcage sandbox.
 * Demonstrates:
 * 1. Zero type escape hatches or assertions.
 * 2. Host I/O mediated via capability tokens (Logger).
 * 3. Opaque ClassifiedBox PII validation and audited declassification logging.
 */
export const processUserPayload = (
  rawInput: unknown
): Effect.Effect<UserPayload, ValidationError, Logger> =>
  Effect.gen(function* () {
    const parseResult = UserPayload.safeParse(rawInput);

    if (!parseResult.success) {
      return yield* Effect.fail(
        new ValidationError({
          message: parseResult.error.message,
        })
      );
    }

    const payload = parseResult.data;

    // 1. Safe diagnostic log
    yield* safeLog("Processing incoming user payload...");

    // 2. PII Safety Demonstration:
    // - Passing `payload.email` directly to `safeLog(payload.email)` causes a compile error.
    // - Interpolating `${payload.email}` in a template string fails restrict-template-expressions.
    // - Direct property access (`payload.email.__classifiedValue`) is banned via ESLint AST rules.
    // - Declassification requires an explicit audit purpose:
    const safeEmailLog = `Validated user id=${payload.id} with email=${declassify(payload.email, { purpose: "audit-log" })}`;
    yield* safeLog(safeEmailLog);

    // 3. Final containment checkpoint log
    yield* safeLog("User payload successfully validated and logged under Ironcage containment.");

    return payload;
  });

// Runnable pipeline provided with the audited Host Logger capability layer
export const runnableWorkflow = processUserPayload({
  id: "usr_1024",
  email: "operator@ironcage.dev",
  token: "sec_tok_84920491",
}).pipe(Effect.provide(LoggerLive));
