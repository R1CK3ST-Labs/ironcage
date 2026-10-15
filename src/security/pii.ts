import { z } from "zod";
import { Effect } from "effect";
import { Logger } from "../capabilities/logger.js";

// 1. Branded Zod Schemas
export const ClassifiedEmail = z
  .string()
  .email()
  .brand<"ClassifiedEmail">();
export type ClassifiedEmail = z.infer<typeof ClassifiedEmail>;

export const ClassifiedToken = z
  .string()
  .min(1)
  .brand<"ClassifiedToken">();
export type ClassifiedToken = z.infer<typeof ClassifiedToken>;

export type ClassifiedPII = ClassifiedEmail | ClassifiedToken;

// 2. Declassification Transform (Strips the brand cleanly without type assertions)
export function declassify(value: ClassifiedPII): string {
  return value.slice();
}

// 3. Compile-time PII rejection types
type IsClassified<T> = [T] extends [ClassifiedPII] ? true : false;

type ValidateSafe<T> =
  IsClassified<T> extends true
    ? "COMPILE_ERROR: Direct logging of classified PII is banned. Pass through declassify() first."
    : T;

// 4. SafeLog Effect helper
export function safeLog<T extends string>(
  message: ValidateSafe<T>
): Effect.Effect<void, never, Logger> {
  return Effect.flatMap(Logger, (logger) => logger.log(message));
}
