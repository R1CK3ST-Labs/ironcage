import { hardenIntrinsics } from "./harden-intrinsics.mjs";

export const runBootstrapHarden = (deps = {}) => {
  const hardenFn = deps.hardenFn ?? hardenIntrinsics;
  const proc = deps.proc ?? process;
  const report = hardenFn();
  if (Array.isArray(report?.failed) && report.failed.length > 0) {
    const first = report.failed[0];
    const label = typeof first?.label === "string" ? first.label : "unknown";
    const err = typeof first?.error === "string" ? first.error : "freeze failed";
    proc.stderr.write(`ironcage: failed to harden runtime intrinsics (${label}: ${err})\n`);
    proc.exit(1);
  }
  return report;
};

export const bootstrapHardeningReport = runBootstrapHarden();
