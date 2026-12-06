export const EXPLICIT_INTRINSIC_NAMES: readonly string[];
export const SKIPPED_PROTOTYPES: readonly string[];
export const INTRINSIC_NAMES: readonly string[];

export interface HardenReport {
  readonly frozen: readonly string[];
  readonly skipped: readonly string[];
  readonly failed: readonly { readonly label: string; readonly error: string }[];
}

export function hardenIntrinsics(): HardenReport;

export function inspectIntrinsicFreezeStatus(): {
  readonly weakMapProtoFrozen: boolean;
  readonly prepareStackTraceWritable: boolean;
  readonly prepareStackTraceConfigurable: boolean;
  readonly frozenStatus: Readonly<Record<string, boolean>>;
};
