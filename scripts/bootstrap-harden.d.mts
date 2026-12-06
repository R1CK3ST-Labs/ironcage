import type { HardenReport } from "./harden-intrinsics.mjs";

export interface EffectHardenReport {
  readonly frozen: readonly string[];
  readonly failed: readonly { readonly label: string; readonly error: string }[];
}

export function hardenEffectPrimitives(): EffectHardenReport;

export function inspectEffectFreezeStatus(): Readonly<Record<string, boolean>>;

export function runBootstrapHarden(deps?: {
  readonly hardenFn?: () => HardenReport;
  readonly effectHardenFn?: () => EffectHardenReport;
  readonly proc?: unknown;
}): HardenReport;

export const bootstrapHardeningReport: HardenReport;
