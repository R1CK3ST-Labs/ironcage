import { Effect } from "effect";
import { z } from "zod";
import { Logger } from "../capabilities/logger.js";
import { registerClassifiedBrandCheck } from "../shared/type-guards.js";
import {
  AuditError,
  AuditLog,
  Clock,
  type DeclassifyAudit,
  type DeclassifyAuditEntry,
} from "./audit.js";

/**
 * Opaque classified value.
 *
 * The plaintext lives in an ECMAScript private class field on a frozen `SealedBox`,
 * eliminating `WeakMap.prototype` storage hooks; full protection against prototype
 * hooks (such as `String.prototype.includes` during `declassify`) holds in the CLI
 * after `scripts/bootstrap-harden.mjs` freezes intrinsics, and requires library
 * callers importing `dist/` to invoke `hardenRuntime()` themselves. The object
 * itself only exposes redacted `toJSON`, `toString`, `valueOf`, and Node inspect
 * hooks.
 * A non-enumerable `__classifiedValue` getter returns the redacted label so
 * property access cannot reveal the plaintext. `declassify` returns the
 * plaintext and writes an audit entry that does not contain the value.
 */
export interface ClassifiedBox<Tag extends string> {
  readonly _tag: Tag;
  readonly toJSON: () => string;
  readonly toString: () => string;
  readonly valueOf: () => string;
}

const redactedFor = (tag: string): string => `[REDACTED_${tag}]`;

/**
 * Substring checks false-positive when a very short value is contained in an
 * ordinary actor name. Values shorter than this are compared for equality.
 */
const SUBSTRING_LEAK_FLOOR = 4;

const containsValue = (field: string, secret: string): boolean => {
  if (secret.length === 0) {
    return false;
  }
  if (secret.length < SUBSTRING_LEAK_FLOOR) {
    return field === secret;
  }
  return field.includes(secret);
};

class SealedBox<Tag extends string> implements ClassifiedBox<Tag> {
  readonly #value: string;
  readonly _tag: Tag;
  readonly toJSON: () => string;
  readonly toString: () => string;
  readonly valueOf: () => string;

  constructor(tag: Tag, value: string) {
    const redacted = redactedFor(tag);
    this.#value = value;
    this._tag = tag;
    this.toJSON = () => redacted;
    this.toString = () => redacted;
    this.valueOf = () => redacted;
    Object.defineProperty(this, "__classifiedValue", {
      enumerable: false,
      configurable: false,
      get: () => redacted,
    });
    Object.defineProperty(this, Symbol.for("nodejs.util.inspect.custom"), {
      enumerable: false,
      configurable: false,
      writable: false,
      value: () => redacted,
    });
    Object.defineProperty(this, Symbol.toPrimitive, {
      enumerable: false,
      configurable: false,
      writable: false,
      value: () => redacted,
    });
    Object.freeze(this);
  }

  static hasSecret(value: unknown): boolean {
    return typeof value === "object" && value !== null && #value in value;
  }

  static read(value: unknown): string | undefined {
    return typeof value === "object" && value !== null && #value in value
      ? value.#value
      : undefined;
  }
}

registerClassifiedBrandCheck((value: unknown) => SealedBox.hasSecret(value));

const seal = <Tag extends string>(tag: Tag, value: string): ClassifiedBox<Tag> =>
  new SealedBox(tag, value);

export interface ClassifiedSchema<Tag extends string> {
  readonly parse: (value: unknown) => ClassifiedBox<Tag>;
  readonly safeParse: (value: unknown) => z.ZodSafeParseResult<ClassifiedBox<Tag>>;
}

export const makeClassifiedSchema = <Tag extends string>(
  tag: Tag,
  schema: z.ZodType<string>,
): ClassifiedSchema<Tag> => {
  const inner = schema.transform((val): ClassifiedBox<Tag> => seal(tag, val));
  return Object.freeze({
    parse: (value: unknown): ClassifiedBox<Tag> => inner.parse(value),
    safeParse: (value: unknown): z.ZodSafeParseResult<ClassifiedBox<Tag>> => inner.safeParse(value),
  });
};

const RegExpCtor = RegExp;
const EMAIL_PATTERN_SOURCE =
  "^(?:[A-Za-z0-9_'+\\-]+\\.)*[A-Za-z0-9_'+\\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\\-]*\\.)+[A-Za-z]{2,}$";
const EMAIL_PATTERN: RegExp = Object.freeze(new RegExpCtor(EMAIL_PATTERN_SOURCE));
const execEmailPattern = RegExpCtor.prototype.exec.bind(EMAIL_PATTERN);

export const ClassifiedEmail: ClassifiedSchema<"ClassifiedEmail"> = makeClassifiedSchema(
  "ClassifiedEmail",
  z.string().refine((val) => execEmailPattern(val) !== null, { message: "Invalid email address" }),
);
export type ClassifiedEmail = ClassifiedBox<"ClassifiedEmail">;

export const ClassifiedToken: ClassifiedSchema<"ClassifiedToken"> = makeClassifiedSchema(
  "ClassifiedToken",
  z.string().min(1),
);
export type ClassifiedToken = ClassifiedBox<"ClassifiedToken">;

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) {
      return true;
    }
  }
  return false;
};

export const ClassifiedPhone: ClassifiedSchema<"ClassifiedPhone"> = makeClassifiedSchema(
  "ClassifiedPhone",
  z
    .string()
    .refine((val) => !hasControlChar(val), {
      message: "Phone must not contain control characters",
    })
    .transform((val) => val.trim())
    .pipe(
      z
        .string()
        .min(7)
        .max(32)
        .regex(/^\+?[\d(][\d ().-]*\d$/)
        .refine(
          (val) => {
            const digits = val.replace(/\D/g, "");
            return digits.length >= 7 && digits.length <= 15;
          },
          { message: "Invalid phone number" },
        ),
    ),
);
export type ClassifiedPhone = ClassifiedBox<"ClassifiedPhone">;

export const ClassifiedSecret: ClassifiedSchema<"ClassifiedSecret"> = makeClassifiedSchema(
  "ClassifiedSecret",
  z
    .string()
    .min(1)
    .refine((val) => val.trim().length > 0, {
      message: "Secret must not be empty",
    }),
);
export type ClassifiedSecret = ClassifiedBox<"ClassifiedSecret">;

export type ClassifiedPII = ClassifiedBox<string>;

/** Runtime brand check for boxes sealed by this module. Does not reveal the secret. */
export function hasSealedClassifiedBox(value: unknown): boolean {
  return SealedBox.hasSecret(value);
}

export { isSealedClassifiedBox, type SealedClassifiedBoxGuard } from "../shared/type-guards.js";

const entryLeaks = (entry: DeclassifyAuditEntry, secret: string): boolean =>
  containsValue(entry.actor, secret) ||
  entry.at === secret ||
  entry.tag === secret ||
  entry.purpose === secret ||
  entry.event === secret;

/**
 * Reveal a classified value and append a structured audit entry.
 *
 * The entry records who (`actor`), why (`purpose`), and when (`Clock`).
 * It is refused when any recorded field would contain the value.
 */
export const declassify = (
  box: ClassifiedPII,
  audit: DeclassifyAudit,
): Effect.Effect<string, AuditError, AuditLog | Clock> =>
  Effect.gen(function* () {
    const secret = SealedBox.read(box);
    if (secret === undefined) {
      return yield* Effect.fail(
        new AuditError({
          details: "classified box was not issued by ironcage",
        }),
      );
    }
    const actor = audit.actor.trim();
    if (actor.length === 0) {
      return yield* Effect.fail(
        new AuditError({ details: "declassify requires a non-empty actor" }),
      );
    }
    if (containsValue(audit.actor, secret) || containsValue(actor, secret)) {
      return yield* Effect.fail(
        new AuditError({
          details: "declassify actor must not contain the classified value",
        }),
      );
    }
    const clock = yield* Clock;
    const at = clock.nowIso();
    if (at === secret) {
      return yield* Effect.fail(
        new AuditError({
          details: "declassify timestamp must not be the classified value",
        }),
      );
    }
    const entry: DeclassifyAuditEntry = {
      event: "declassify",
      tag: box._tag,
      purpose: audit.purpose,
      actor,
      at,
    };
    if (entryLeaks(entry, secret)) {
      return yield* Effect.fail(
        new AuditError({
          details: "audit entry would have contained the classified value",
        }),
      );
    }
    const log = yield* AuditLog;
    yield* log.record(entry);
    return secret;
  });

type IsClassified<T> = [T] extends [ClassifiedPII] ? true : false;

type ValidateSafe<T> = IsClassified<T> extends true
  ? "COMPILE_ERROR: Direct logging of classified PII is banned. Pass through declassify() first."
  : T;

let droppedLogCount = 0;

/** How many non-string safeLog values have been refused in this process. */
export const readDroppedLogCount = (): number => droppedLogCount;

/**
 * Runtime gate used by `safeLog`.
 *
 * Strings are written. Every other value increments the drop counter and
 * emits a warning that does not include the value.
 */
export const safeLogRuntime = (
  message: unknown,
): Effect.Effect<void, never, Logger> =>
  Effect.gen(function* () {
    const logger = yield* Logger;
    if (typeof message === "string") {
      yield* logger.log(message);
      return;
    }
    droppedLogCount += 1;
    const dropped = droppedLogCount;
    yield* logger.warn(
      `safeLog dropped a non-string message; classified values are never written (dropped=${String(dropped)})`,
    );
  });

/** Typed log facade. A ClassifiedBox argument is a compile error. */
export function safeLog<T extends string | ClassifiedPII>(
  message: ValidateSafe<T>,
): Effect.Effect<void, never, Logger> {
  return safeLogRuntime(message);
}
