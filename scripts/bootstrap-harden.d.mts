import type { HardenOptions, HardenReport, SubHardenReport } from "./harden-intrinsics.mjs";

export type EffectHardenReport = SubHardenReport;

export {
  hardenEffectPrimitives,
  hardenRuntime,
  hardenZodGlobals,
  inspectEffectFreezeStatus,
  inspectZodFreezeStatus,
} from "./harden-intrinsics.mjs";

export function runBootstrapHarden(deps?: {
  readonly hardenFn?: (options?: HardenOptions) => HardenReport;
  readonly proc?: unknown;
}): HardenReport;

export const bootstrapHardeningReport: HardenReport;
