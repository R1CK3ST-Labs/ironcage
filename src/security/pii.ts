import { Effect } from "effect";
import { z } from "zod";
import { Logger } from "../capabilities/logger.js";
import { redactSecret } from "./redact.js";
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
 * The plaintext lives in a module-private WeakMap. The object itself only
 * exposes redacted `toJSON`, `toString`, `valueOf`, and Node inspect hooks.
 * A non-enumerable `__classifiedValue` getter returns the redacted label so
 * property access cannot reveal the plaintext. `declassify` returns the
 * plaintext and writes an audit entry that does not contain the value.
 * `redactSealedText` is the other reader: it passes the plaintext only to
 * `redactSecret` and does not return it.
 */
export interface ClassifiedBox<Tag extends string> {
  readonly _tag: Tag;
  readonly toJSON: () => string;
  readonly toString: () => string;
  readonly valueOf: () => string;
}

const sealedValues = new WeakMap<object, string>();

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

const seal = <Tag extends string>(tag: Tag, value: string): ClassifiedBox<Tag> => {
  const redacted = redactedFor(tag);
  const box: ClassifiedBox<Tag> = {
    _tag: tag,
    toJSON: () => redacted,
    toString: () => redacted,
    valueOf: () => redacted,
  };
  Object.defineProperty(box, "__classifiedValue", {
    enumerable: false,
    configurable: false,
    get: () => redacted,
  });
  Object.defineProperty(box, Symbol.for("nodejs.util.inspect.custom"), {
    enumerable: false,
    configurable: false,
    writable: false,
    value: () => redacted,
  });
  Object.defineProperty(box, Symbol.toPrimitive, {
    enumerable: false,
    configurable: false,
    writable: false,
    value: () => redacted,
  });
  sealedValues.set(box, value);
  return Object.freeze(box);
};

export const makeClassifiedSchema = <Tag extends string>(
  tag: Tag,
  schema: z.ZodType<string>,
): z.ZodPipe<z.ZodType<string>, z.ZodTransform<ClassifiedBox<Tag>, string>> =>
  schema.transform((val): ClassifiedBox<Tag> => seal(tag, val));

export const ClassifiedEmail = makeClassifiedSchema("ClassifiedEmail", z.email());
export type ClassifiedEmail = z.infer<typeof ClassifiedEmail>;

export const ClassifiedToken = makeClassifiedSchema("ClassifiedToken", z.string().min(1));
export type ClassifiedToken = z.infer<typeof ClassifiedToken>;

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) {
      return true;
    }
  }
  return false;
};

export const ClassifiedPhone = makeClassifiedSchema(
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
export type ClassifiedPhone = z.infer<typeof ClassifiedPhone>;

export const ClassifiedSecret = makeClassifiedSchema(
  "ClassifiedSecret",
  z
    .string()
    .min(1)
    .refine((val) => val.trim().length > 0, {
      message: "Secret must not be empty",
    }),
);
export type ClassifiedSecret = z.infer<typeof ClassifiedSecret>;

export type ClassifiedPII = ClassifiedBox<string>;

const hasBoxShape = (value: object): value is ClassifiedBox<string> =>
  "_tag" in value &&
  typeof value._tag === "string" &&
  "toJSON" in value &&
  typeof value.toJSON === "function" &&
  "toString" in value &&
  typeof value.toString === "function" &&
  "valueOf" in value &&
  typeof value.valueOf === "function";

export function isSealedClassifiedBox<Tag extends string>(
  value: unknown,
  tag: Tag,
): value is ClassifiedBox<Tag>;
export function isSealedClassifiedBox(
  value: unknown,
  tag?: string,
): value is ClassifiedBox<string>;
export function isSealedClassifiedBox(
  value: unknown,
  tag?: string,
): value is ClassifiedBox<string> {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  if (!sealedValues.has(value)) {
    return false;
  }
  if (!hasBoxShape(value)) {
    return false;
  }
  if (tag !== undefined && value._tag !== tag) {
    return false;
  }
  return true;
}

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
/**
 * Remove a sealed value from `text` when a failure happens before the
 * plaintext can be returned. An unsealed box is left unchanged.
 */
export const redactSealedText = (box: ClassifiedPII, text: string): string => {
  const secret = sealedValues.get(box);
  if (secret === undefined || secret.length === 0) {
    return text;
  }
  return redactSecret(text, secret);
};

export const declassify = (
  box: ClassifiedPII,
  audit: DeclassifyAudit,
): Effect.Effect<string, AuditError, AuditLog | Clock> =>
  Effect.gen(function* () {
    const secret = sealedValues.get(box);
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
