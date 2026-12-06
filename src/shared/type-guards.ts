import type { Schema } from "effect";
import type { SourceMode } from "../review/key-sources.js";
import type { ClassifiedBox } from "../security/pii.js";

const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/** Returns true for prototype-pollution hazard keys. */
export const isForbiddenObjectKey = (key: string): boolean =>
  FORBIDDEN_OBJECT_KEYS.has(key);

/** Safe own-property check without trusting prototype chains. */
export const hasOwn = (obj: object, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(obj, key);

/** Returns true if `value` is a plain object (`Object.prototype` or `null` prototype). */
export const isPlainObject = (value: unknown): value is object => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

/** Returns true if `value` is a standard `Array` with `Array.prototype`. */
export const isPlainArray = (value: unknown): value is readonly unknown[] =>
  Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype;

/** Rejects objects with own `toJSON` hooks or getter/setter descriptors. */
export const hasUnsafeDescriptors = (obj: object): boolean => {
  if (hasOwn(obj, "toJSON")) {
    return true;
  }
  for (const desc of Object.values(Object.getOwnPropertyDescriptors(obj))) {
    if (desc.get !== undefined || desc.set !== undefined) {
      return true;
    }
  }
  return false;
};

/** Plain object with no own `toJSON` hook or accessor descriptors. */
export const isSafePlainObject = (value: unknown): value is object =>
  isPlainObject(value) && !hasUnsafeDescriptors(value);

/** Narrows a `MutableJson` value to a non-null, non-array JSON object. */
export const isJsonRecord = (
  value: Schema.MutableJson,
): value is Schema.MutableJsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Returns true when `value` is a finite number. */
export const isFiniteNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value);

/** Returns true when `value` is a finite number in the closed interval `[0, 1]`. */
export const isUnitIntervalNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;

/** Returns true when `value` is a non-negative integer. */
export const isNonNegativeInteger = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

/** Narrows a raw string to an allowed credential `SourceMode`. */
export const isSourceMode = (value: string): value is SourceMode =>
  value === "auto" || value === "env" || value === "keychain" || value === "helper";

export interface SealedClassifiedBoxGuard {
  <Tag extends string = string>(value: unknown, tag?: Tag): value is ClassifiedBox<Tag>;
}

const hasBoxShape = (value: object): value is ClassifiedBox<string> =>
  "_tag" in value &&
  typeof value._tag === "string" &&
  "toJSON" in value &&
  typeof value.toJSON === "function" &&
  "toString" in value &&
  typeof value.toString === "function" &&
  "valueOf" in value &&
  typeof value.valueOf === "function";

let registeredBrandCheck: ((value: unknown) => boolean) | null = null;

/** One-shot registration hook for `src/security/pii.ts` to bind `SealedBox.hasSecret` without a value import cycle. */
export const registerClassifiedBrandCheck = (fn: (value: unknown) => boolean): void => {
  if (registeredBrandCheck !== null) {
    throw new Error("classified brand check already registered");
  }
  registeredBrandCheck = fn;
};

/** Runtime guard for `ClassifiedBox` instances sealed by `src/security/pii.ts`. */
export function isSealedClassifiedBox<Tag extends string = string>(
  value: unknown,
  tag?: Tag,
): value is ClassifiedBox<Tag> {
  if (
    typeof value !== "object" ||
    value === null ||
    registeredBrandCheck === null ||
    !registeredBrandCheck(value) ||
    !hasBoxShape(value)
  ) {
    return false;
  }
  return tag === undefined || value._tag === tag;
}

/** Freeze a `Context.Service` tag class, its prototype, and its parent `KeyClass` and prototype. */
export function freezeServiceTag(tag: { readonly prototype: object }): void {
  Object.freeze(tag.prototype);
  Object.freeze(tag);
  const parentProto: unknown = Object.getPrototypeOf(tag.prototype);
  if (
    parentProto !== null &&
    parentProto !== Object.prototype &&
    (typeof parentProto === "object" || typeof parentProto === "function")
  ) {
    Object.freeze(parentProto);
  }
  const fnProto: unknown = Object.getPrototypeOf(freezeServiceTag);
  const parent: unknown = Object.getPrototypeOf(tag);
  if (
    parent !== null &&
    parent !== fnProto &&
    parent !== Object.prototype &&
    (typeof parent === "object" || typeof parent === "function")
  ) {
    Object.freeze(parent);
  }
}

/** Freeze a `Data.TaggedError` class, its prototype, and its intermediate ancestor chain up to `Error` / `Error.prototype`. */
export function freezeErrorClass(errCtor: { readonly prototype: object }): void {
  Object.freeze(errCtor.prototype);
  Object.freeze(errCtor);
  const fnProto: unknown = Object.getPrototypeOf(freezeErrorClass);
  let curProto: unknown = Object.getPrototypeOf(errCtor.prototype);
  for (let depth = 0; depth < 6; depth += 1) {
    if (
      curProto === null ||
      curProto === Error.prototype ||
      curProto === Object.prototype ||
      (typeof curProto !== "object" && typeof curProto !== "function")
    ) {
      break;
    }
    Object.freeze(curProto);
    curProto = Object.getPrototypeOf(curProto);
  }
  let curCtor: unknown = Object.getPrototypeOf(errCtor);
  for (let depth = 0; depth < 6; depth += 1) {
    if (
      curCtor === null ||
      curCtor === Error ||
      curCtor === fnProto ||
      curCtor === Object.prototype ||
      (typeof curCtor !== "object" && typeof curCtor !== "function")
    ) {
      break;
    }
    Object.freeze(curCtor);
    curCtor = Object.getPrototypeOf(curCtor);
  }
}
