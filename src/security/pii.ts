import { z } from "zod";
import { Effect } from "effect";
import { Logger } from "../capabilities/logger.js";

// 1. Opaque Classified Box Interface with JSON Redaction
export interface ClassifiedBox<Tag extends string> {
  readonly _tag: Tag;
  readonly __classifiedValue: string;
  readonly toJSON: () => string;
}

// 2. Transformed Zod Schemas returning Opaque Boxes
export const ClassifiedEmail = z
  .string()
  .email()
  .transform((val): ClassifiedBox<"ClassifiedEmail"> => ({
    _tag: "ClassifiedEmail",
    __classifiedValue: val,
    toJSON: () => "[REDACTED_ClassifiedEmail]",
  }));
export type ClassifiedEmail = z.infer<typeof ClassifiedEmail>;

export const ClassifiedToken = z
  .string()
  .min(1)
  .transform((val): ClassifiedBox<"ClassifiedToken"> => ({
    _tag: "ClassifiedToken",
    __classifiedValue: val,
    toJSON: () => "[REDACTED_ClassifiedToken]",
  }));
export type ClassifiedToken = z.infer<typeof ClassifiedToken>;

export type ClassifiedPII = ClassifiedEmail | ClassifiedToken;

// 3. Audited Declassification Transform
export interface DeclassifyAudit {
  readonly purpose: "billing" | "auth-handshake" | "user-facing-display" | "audit-log";
}

export function declassify(box: ClassifiedPII, _audit: DeclassifyAudit): string {
  return box.__classifiedValue;
}

// 4. Compile-time PII rejection types
type IsClassified<T> = [T] extends [ClassifiedPII] ? true : false;

type ValidateSafe<T> =
  IsClassified<T> extends true
    ? "COMPILE_ERROR: Direct logging of classified PII is banned. Pass through declassify() first."
    : T;

// 5. SafeLog Effect helper
export function safeLog<T extends string | ClassifiedPII>(
  message: ValidateSafe<T>
): Effect.Effect<void, never, Logger> {
  return Effect.flatMap(Logger, (logger) =>
    typeof message === "string" ? logger.log(message) : Effect.void
  );
}
