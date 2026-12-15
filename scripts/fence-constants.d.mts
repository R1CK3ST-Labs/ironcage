/** @internal */
export const ALLOWED_SRC_EFFECT_IMPORTS: readonly string[];
/** @internal */
export const VALUE_FREEZE_EXEMPT_GLOBALS: readonly string[];
/** @internal */
export const OBJECT_PROTOTYPE_LEGACY_ACCESSORS: readonly string[];
/** @internal */
export const REGEXP_LEGACY_STATICS: readonly string[];
/** @internal */
export const EXPLICIT_INTRINSIC_NAMES: readonly string[];
/** @internal */
export const UNLOCKED_GLOBAL_BINDING_ALLOWLIST: readonly string[];
/** @internal */
export const KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS: readonly string[];
export const UNLOCK_ELIGIBLE_HOST_GLOBALS: readonly string[];
/** @internal */
export const LOCKED_GLOBAL_CROWN_JEWELS: readonly string[];
/** @internal */
export const LOCKED_HOST_GLOBAL_NAMES: readonly string[];
export const LOCKED_GLOBAL_DENYLIST: readonly string[];
/** @internal */
export const EAGER_KNOWN_GLOBAL_ACCESSORS: readonly string[];
/**
 * Membership check against the closure-private Depth-0/1/2 + prototype-chain + safe `process`
 * accessor value snapshot of platform/runtime globals (`LOCKED_GLOBAL_DENYLIST` ∪
 * `UNLOCK_ELIGIBLE_HOST_GLOBALS` ∪ own `globalThis` Symbols, excluding descent into
 * `globalThis`/`global`).
 * @internal
 */
export function isInitialGlobalSnapshotValue(value: unknown): boolean;
/**
 * Look up the closure-private import-time value of an unlock-eligible host global.
 * @internal
 */
export function getInitialEligibleHostGlobalValue(name: string): unknown;

/** @internal */
export interface ProvenanceNativeGlobalEntry {
  readonly key: string | symbol;
  readonly label: string;
  readonly value: object;
  readonly kind: "native-fn" | "webidl-ctor" | "native-obj";
}

/** @internal */
export function isNativeFunction(value: unknown): boolean;
/** @internal */
export function isNativePlatformObject(value: unknown): boolean;
/** @internal */
export function isWebIdlConstructor(value: unknown): boolean;
/** @internal */
export function collectProvenanceNativeGlobals(): readonly ProvenanceNativeGlobalEntry[];
