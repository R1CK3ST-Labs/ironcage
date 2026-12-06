import type { HardenReport } from "./harden-intrinsics.mjs";

export function runBootstrapHarden(deps?: {
  readonly hardenFn?: () => HardenReport;
  readonly proc?: unknown;
}): HardenReport;

export const bootstrapHardeningReport: HardenReport;
