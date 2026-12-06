export const REGEXP_LEGACY_STATICS: readonly string[];
export const EXPLICIT_INTRINSIC_NAMES: readonly string[];
export const KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS: readonly string[];
export const UNLOCKED_GLOBAL_BINDING_ALLOWLIST: readonly string[];
export const LOCKED_HOST_GLOBAL_NAMES: readonly string[];
export const SKIPPED_PROTOTYPES: readonly string[];
export const INTRINSIC_NAMES: readonly string[];

export interface HardenReport {
  readonly frozen: readonly string[];
  readonly skipped: readonly string[];
  readonly sealedRegexes: readonly string[];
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
   * Defaults to `true` in {@link hardenRuntime} and `false` in {@link hardenIntrinsics}.
   */
  readonly requireCodegenFlag?: boolean;
  readonly extraTargets?: ReadonlyArray<readonly [string, unknown]>;
}

export type HardenIntrinsicsOptions = HardenOptions;

/**
 * Freeze built-in JavaScript intrinsics, prototypes, and `globalThis` intrinsic/host bindings.
 * Defaults to `{ throwOnFailure: true, lockPrepareStackTrace: true, requireCodegenFlag: false }`.
 */
export function hardenIntrinsics(options?: HardenOptions): HardenReport;

export function inspectIntrinsicFreezeStatus(): {
  readonly weakMapProtoFrozen: boolean;
  readonly prepareStackTraceWritable: boolean;
  readonly prepareStackTraceConfigurable: boolean;
  readonly regexpLegacyStaticsRemoved: boolean;
  readonly regexpCompileRemoved: boolean;
  readonly globalBindingsLocked: boolean;
  readonly frozenStatus: Readonly<Record<string, boolean>>;
};

export interface SubHardenReport {
  readonly frozen: readonly string[];
  readonly failed: readonly { readonly label: string; readonly error: string }[];
}

export function hardenEffectPrimitives(): SubHardenReport;

export function inspectEffectFreezeStatus(): Readonly<Record<string, boolean>>;

export interface ZodHardenReport extends SubHardenReport {
  readonly sealedRegexes: readonly string[];
}

export function hardenZodGlobals(): ZodHardenReport;

export function inspectZodFreezeStatus(): Readonly<Record<string, boolean>>;

/**
 * Full fail-closed runtime hardening for library consumers importing `dist/`: freezes built-in
 * intrinsics and `globalThis` bindings, Effect primitives/error bases, and Zod globals.
 * Defaults to `{ throwOnFailure: true, lockPrepareStackTrace: true, requireCodegenFlag: true }`
 * (throws fail-closed when Node was not started with `--disallow-code-generation-from-strings`).
 */
export function hardenRuntime(options?: HardenOptions): HardenReport;
