import { Context, Data, Effect, Layer } from "effect";
import { Logger } from "../capabilities/logger.js";
import { freezeErrorClass, freezeServiceTag } from "../shared/type-guards.js";

/**
 * Why a classified value was revealed.
 * The audit record stores this label, never the value itself.
 */
export type DeclassifyPurpose =
  | "billing"
  | "auth-handshake"
  | "user-facing-display"
  | "audit-log";

/** Who asked, and why. When is supplied by {@link Clock}. */
export interface DeclassifyAudit {
  readonly actor: string;
  readonly purpose: DeclassifyPurpose;
}

/**
 * Structured declassification record.
 *
 * `actor` is who, `purpose` is why, `at` is when.
 * There is no field for the classified value.
 */
export interface DeclassifyAuditEntry {
  readonly event: "declassify";
  readonly tag: string;
  readonly purpose: DeclassifyPurpose;
  readonly actor: string;
  readonly at: string;
}

export class AuditError extends Data.TaggedError("AuditError")<{
  readonly details: string;
}> {}
freezeErrorClass(AuditError);

/** Synchronous clock so audit timestamps stay out of the error channel. */
export interface ClockService {
  readonly nowIso: () => string;
}

export class Clock extends Context.Service<Clock, ClockService>()(
  "ironcage/Clock",
) {}
freezeServiceTag(Clock);

export const ClockLive = Object.freeze(
  Layer.succeed(
    Clock,
    Object.freeze({
      nowIso: () => new Date().toISOString(),
    }),
  ),
);

export interface AuditLogService {
  readonly record: (entry: DeclassifyAuditEntry) => Effect.Effect<void>;
  readonly read: () => Effect.Effect<ReadonlyArray<DeclassifyAuditEntry>>;
}

export class AuditLog extends Context.Service<AuditLog, AuditLogService>()(
  "ironcage/AuditLog",
) {}
freezeServiceTag(AuditLog);

/** In-memory log. Entries are appended in order and returned by copy. */
export const makeMemoryAuditLog = (): AuditLogService => {
  const entries: DeclassifyAuditEntry[] = [];
  return Object.freeze({
    record: (entry: DeclassifyAuditEntry) =>
      Effect.sync(() => {
        entries.push(Object.freeze({ ...entry }));
      }),
    read: () => Effect.sync(() => entries.slice()),
  });
};

/**
 * Live audit log. The structured entry is stored and a metadata line is
 * written through Logger. The line is built only from entry fields.
 */
export const AuditLogLive = Object.freeze(
  Layer.effect(
    AuditLog,
    Effect.gen(function* () {
      const logger = yield* Logger;
      const memory = makeMemoryAuditLog();
      return Object.freeze({
        record: (entry: DeclassifyAuditEntry) =>
          Effect.gen(function* () {
            yield* memory.record(entry);
            yield* logger.info(
              `audit event=${entry.event} tag=${entry.tag} purpose=${entry.purpose} actor=${entry.actor} at=${entry.at}`,
            );
          }),
        read: () => memory.read(),
      });
    }),
  ),
);
