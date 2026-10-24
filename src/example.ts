import { z } from "zod";
import { Data, Effect, Layer } from "effect";
import { Logger, LoggerLive } from "./capabilities/logger.js";
import { AuditLog, AuditLogLive, Clock, ClockLive, type AuditError } from "./security/audit.js";
import {
  ClassifiedEmail,
  ClassifiedToken,
  declassify,
  safeLog,
} from "./security/pii.js";

export const UserPayload = z.object({
  id: z.string().min(1),
  email: ClassifiedEmail,
  token: ClassifiedToken,
});
export type UserPayload = z.infer<typeof UserPayload>;

export class ValidationError extends Data.TaggedError("ValidationError")<{
  readonly message: string;
}> {}

/**
 * Reference workflow inside the fence.
 *
 * Host logging goes through Logger. The email is declassified for display,
 * which records who/why/when and does not put the address in the audit entry.
 * The log line records only the id and the length of the revealed address.
 */
export const processUserPayload = (
  rawInput: unknown,
): Effect.Effect<
  UserPayload,
  ValidationError | AuditError,
  Logger | AuditLog | Clock
> =>
  Effect.gen(function* () {
    const parseResult = UserPayload.safeParse(rawInput);

    if (!parseResult.success) {
      return yield* Effect.fail(
        new ValidationError({
          message: parseResult.error.message,
        }),
      );
    }

    const payload = parseResult.data;
    yield* safeLog("Processing incoming user payload...");

    const emailForDisplay = yield* declassify(payload.email, {
      purpose: "user-facing-display",
      actor: "example.processUserPayload",
    });
    yield* safeLog(
      `Validated user id=${payload.id}; email characters=${String(emailForDisplay.length)}`,
    );
    yield* safeLog(
      "User payload successfully validated and logged under Ironcage containment.",
    );

    return payload;
  });

const AppLayer = Layer.mergeAll(
  LoggerLive,
  ClockLive,
  AuditLogLive.pipe(Layer.provide(LoggerLive)),
);

export const runnableWorkflow = processUserPayload({
  id: "usr_1024",
  email: "operator@ironcage.dev",
  token: "sec_tok_84920491",
}).pipe(Effect.provide(AppLayer));
