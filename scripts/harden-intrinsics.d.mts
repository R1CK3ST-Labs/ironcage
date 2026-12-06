export const REGEXP_LEGACY_STATICS: readonly string[];
export const EXPLICIT_INTRINSIC_NAMES: readonly string[];
export const LOCKED_HOST_GLOBAL_NAMES: readonly string[];
export const SKIPPED_PROTOTYPES: readonly string[];
export const INTRINSIC_NAMES: readonly string[];

export interface HardenReport {
  readonly frozen: readonly string[];
  readonly skipped: readonly string[];
  readonly failed: readonly { readonly label: string; readonly error: string }[];
}

export interface HardenOptions {
  readonly throwOnFailure?: boolean;
  readonly lockPrepareStackTrace?: boolean;
  readonly requireCodegenFlag?: boolean;
  readonly extraTargets?: ReadonlyArray<readonly [string, unknown]>;
}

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

export function hardenRuntime(options?: HardenOptions): HardenReport;
