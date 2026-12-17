/** @internal */
export const ALLOWED_SRC_EFFECT_IMPORTS: readonly string[];
/** @internal */
export const SUPPORTED_EFFECT_RANGE: string;
/** @internal */
export function isSupportedEffectVersion(version: unknown, range?: string): boolean;
/** @internal */
export const DISCOVERY_EFFECT_NAMESPACE_NAMES: readonly string[];
/** @internal */
export const VALUE_FREEZE_EXEMPT_GLOBALS: readonly string[];
/** @internal */
export const OBJECT_PROTOTYPE_LEGACY_ACCESSORS: readonly string[];
/** @internal */
export const REGEXP_LEGACY_STATICS: readonly string[];
/** @internal */
export const EXPLICIT_INTRINSIC_NAMES: readonly string[];
/** @internal */
export const KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS: readonly string[];
/**
 * Host global names eligible to remain unlocked via `options.unlockedGlobals` when retaining
 * their original import-time identity (`fetch`, `setTimeout`, `clearTimeout`, `setInterval`,
 * `clearInterval`).
 */
export const UNLOCK_ELIGIBLE_HOST_GLOBALS: readonly string[];
/** @internal */
export const LOCKED_GLOBAL_CROWN_JEWELS: readonly string[];
/** @internal */
export const UNLOCKED_GLOBAL_BINDING_ALLOWLIST: readonly string[];
/**
 * Derived sorted denylist of intrinsic, Web/Node, crown-jewel, and provenance-discovered native
 * `globalThis` bindings that cannot be left unlocked via `options.unlockedGlobals`.
 */
export const LOCKED_GLOBAL_DENYLIST: readonly string[];
/** @internal */
export const LOCKED_HOST_GLOBAL_NAMES: readonly string[];
/** @internal */
export const SKIPPED_PROTOTYPES: readonly string[];
/** @internal */
export const INTRINSIC_NAMES: readonly string[];

export interface HardenReport {
  readonly frozen: readonly string[];
  readonly skipped: readonly string[];
  readonly sealedRegexes: readonly string[];
  readonly unlockedGlobals: readonly string[];
  readonly failed: readonly { readonly label: string; readonly error: string }[];
}

export interface HardenOptions {
  /** Throw fail-closed when any hardening target or guard check fails. Defaults to `true`. */
  readonly throwOnFailure?: boolean;
  /** Lock `Error.prepareStackTrace` non-writable/non-configurable. Defaults to `true`. */
  readonly lockPrepareStackTrace?: boolean;
  /**
   * Verify `--disallow-code-generation-from-strings` is active via a behavioral `EvalError`
   * probe and record a `process.codegenFlag` failure when inactive.
   * When `throwOnFailure` is `true` (the default), fails fast before freezing or mutating any
   * prototype or global; if a later target freeze fails (`extraTargets`, etc.), prior freezes
   * are not rolled back and any throw must be treated as fatal.
   * Defaults to `true` in {@link hardenRuntime} and `false` in {@link hardenIntrinsics}.
   */
  readonly requireCodegenFlag?: boolean;
  /**
   * Optional list of non-denylisted own `globalThis` binding names to leave unlocked and unfrozen
   * (both the `globalThis` descriptor and the global's value and prototype remain unfrozen).
   * Only the 5 host globals in {@link UNLOCK_ELIGIBLE_HOST_GLOBALS} (`"fetch"`, `"setTimeout"`,
   * `"clearTimeout"`, `"setInterval"`, `"clearInterval"`) retaining their original import-time
   * identity and consumer-defined non-native, non-WebIDL own globals (whether defined before or
   * after importing `ironcage/harden`, provided their value is not in the closure-private
   * Depth-0/1/2 + prototype-chain + safe `process` accessor snapshot, `node:*` builtin/require
   * set, or native/WebIDL heuristic set) are eligible.
   * Validated fail-fast before freezing: non-array values, invalid/untrimmed names, names not
   * present as own properties on `globalThis`, any entry on the derived
   * {@link LOCKED_GLOBAL_DENYLIST} (union of `EXPLICIT_INTRINSIC_NAMES`,
   * `KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS`, `LOCKED_GLOBAL_CROWN_JEWELS`, non-eligible
   * `LOCKED_HOST_GLOBAL_NAMES`, and provenance-discovered native functions, native platform
   * objects, and WebIDL constructors), any entry whose current value aliases any platform/runtime
   * global value, Depth-1/Depth-2 own data member, safe `process` accessor (`process.stdin`,
   * `process.stdout`, `process.stderr`, `process.report`), prototype-chain method (such as
   * `process.stdout.write`, `Buffer.prototype.write`, `Buffer.prototype.writeUInt8`,
   * `Buffer.prototype.copy`), `process.report.getReport`, `process.chdir`, `createRequire(...)`
   * result, CJS `process.getBuiltinModule(...)` / ESM `import * as ns from "node:*"` builtin
   * module namespace or member (including `node:fs`, `node:child_process`, `node:net`,
   * `node:http`, `node:https`, `node:dns`, `node:inspector`), or `z` / `z.core` member (except the
   * 5 eligible host globals under their own names with original identity), or any non-eligible own
   * `globalThis` binding resolving at call time to a native function, native platform object, or
   * WebIDL constructor throw `TypeError`.
   */
  readonly unlockedGlobals?: readonly string[];
  readonly extraTargets?: ReadonlyArray<readonly [string, unknown]>;
  /**
   * Verification-only Effect prototypes checked after hardening by
   * {@link inspectEffectFreezeStatus} (not frozen by {@link hardenRuntime}).
   */
  readonly extraEffectTargets?: ReadonlyArray<readonly [string, unknown]>;
  /**
   * Verification-only Zod targets checked after hardening by
   * {@link inspectZodFreezeStatus} (not frozen by {@link hardenRuntime}).
   */
  readonly extraZodTargets?: ReadonlyArray<readonly [string, unknown]>;
}

export type HardenIntrinsicsOptions = HardenOptions;

/**
 * Freeze built-in JavaScript intrinsics, prototypes, and `globalThis` intrinsic/host bindings.
 * Defaults to `{ throwOnFailure: true, lockPrepareStackTrace: true, requireCodegenFlag: false }`.
 * When `throwOnFailure` and `requireCodegenFlag` are both `true`, fails fast before freezing any
 * prototype or global. If a later target freeze fails (`extraTargets`, etc.), prior freezes are
 * not rolled back, so any throw must be treated as fatal.
 */
export function hardenIntrinsics(options?: HardenOptions): HardenReport;

/** Inspect freeze and descriptor-lock status across built-in intrinsics and `globalThis` bindings. */
export function inspectIntrinsicFreezeStatus(options?: {
  readonly unlockedGlobals?: readonly string[];
}): {
  readonly weakMapProtoFrozen: boolean;
  readonly prepareStackTraceWritable: boolean;
  readonly prepareStackTraceConfigurable: boolean;
  readonly objectLegacyAccessorsRemoved: boolean;
  readonly regexpLegacyStaticsRemoved: boolean;
  readonly regexpCompileRemoved: boolean;
  readonly globalBindingsLocked: boolean;
  readonly frozenStatus: Readonly<Record<string, boolean>>;
};

export interface SubHardenReport {
  readonly frozen: readonly string[];
  readonly failed: readonly { readonly label: string; readonly error: string }[];
}

export interface EffectHardeningTarget {
  readonly label: string;
  readonly target: object;
  readonly kind: "tamed-proto" | "value" | "context-ref";
}

/** @internal */
export function allocateUniqueInventoryLabel(seenLabels: Set<string>, rawLabel: string): string;

/** @internal */
export function enumerateEffectZeroAritySingletons(): ReadonlyArray<readonly [string, object]>;

/** @internal */
export function hasRawCollectionInternalSlot(val: unknown): boolean;

/** Collect the deterministic Effect prototype, singleton-value, and `Context.Reference` hardening inventory. */
export function collectEffectHardeningTargets(): readonly EffectHardeningTarget[];

/** Harden Effect prototypes, exported singletons, `Context.empty()`, and `Context.Reference` instances. */
export function hardenEffectPrimitives(): SubHardenReport;

/** Inspect post-hardening freeze and descriptor-lock status across the Effect hardening inventory. */
export function inspectEffectFreezeStatus(
  extraTargets?: ReadonlyArray<readonly [string, unknown]>,
): Readonly<Record<string, boolean>>;

/** Walk reachable Effect namespaces and report any unhardened prototypes or singleton targets. */
export function findUnhardenedReachableEffectPrototypes(): readonly {
  readonly label: string;
  readonly error: string;
}[];

export interface ZodHardeningTarget {
  readonly label: string;
  readonly target: object;
  readonly kind: "ctor" | "proto" | "value";
}

/** Collect the deterministic Zod constructor, prototype, and value hardening inventory. */
export function collectZodHardeningTargets(): readonly ZodHardeningTarget[];

export interface ZodHardenReport extends SubHardenReport {
  readonly sealedRegexes: readonly string[];
}

/** Freeze Zod config, memoizer, constructors, prototypes, registries, and read-only `z.core.util` sets. */
export function hardenZodGlobals(options?: {
  readonly unlockedGlobals?: readonly string[];
}): ZodHardenReport;

/** Inspect post-hardening freeze, guarded `Set.prototype`, and exact `z.core.util` set-content status for Zod. */
export function inspectZodFreezeStatus(
  extraTargets?: ReadonlyArray<readonly [string, unknown]>,
): Readonly<Record<string, boolean>>;

/**
 * Full fail-closed runtime hardening for library consumers importing `dist/`: freezes built-in
 * intrinsics and `globalThis` bindings, Effect primitives/error bases, and Zod globals.
 * Defaults to `{ throwOnFailure: true, lockPrepareStackTrace: true, requireCodegenFlag: true }`
 * (fails fast before freezing any prototype or global when Node was not started with
 * `--disallow-code-generation-from-strings`). If a later target freeze fails (`extraTargets`,
 * etc.), prior freezes are not rolled back, so any `hardenRuntime()` throw must be treated as
 * fatal.
 */
export function hardenRuntime(options?: HardenOptions): HardenReport;

/** @internal Overrides for duplicate-Effect check legs in tests. */
export interface DuplicateCheckTestOverrides {
  /** Override `node:inspector` script URL collection. */
  readonly collectInspectorUrls?: () =>
    | { readonly ok: true; readonly urls: readonly string[] }
    | {
        readonly ok: false;
        readonly failure: { readonly label: string; readonly error: string };
      };
  /** Override CJS `require.cache` candidate keys. */
  readonly requireCacheKeys?: Iterable<string>;
  /** Override pre-hardening `loadedModuleFileUrls` candidates. */
  readonly loadedUrls?: Iterable<string>;
}

/** @internal Run duplicate-Effect checks with optional leg overrides (test seam). */
export function checkEffectDuplicateInstancesForTest(
  overrides?: DuplicateCheckTestOverrides,
): readonly { readonly label: string; readonly error: string }[];

/** @internal Inspect this module instance's duplicate-Effect hook counters (test seam). */
export function inspectDuplicateEffectHookStateForTest(): {
  readonly loadedModuleFileUrlsSize: number;
  readonly loadedModuleFileUrlsOverflowed: boolean;
  readonly dirToEffectPkgMetaCacheSize: number;
};
