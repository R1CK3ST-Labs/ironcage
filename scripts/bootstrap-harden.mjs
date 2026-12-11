import { isReexecChildRunning } from "./bootstrap-codegen.mjs";
import { installCliRootContainmentHook } from "./cli-runtime.mjs";
import {
  hardenEffectPrimitives,
  hardenRuntime,
  hardenZodGlobals,
  inspectEffectFreezeStatus,
  inspectZodFreezeStatus,
} from "./harden-intrinsics.mjs";

export {
  hardenEffectPrimitives,
  hardenRuntime,
  hardenZodGlobals,
  inspectEffectFreezeStatus,
  inspectZodFreezeStatus,
};

export const runBootstrapHarden = (deps = {}) => {
  if (deps.hardenFn === undefined) {
    installCliRootContainmentHook();
  }
  const hardenFn = deps.hardenFn ?? hardenRuntime;
  const proc = deps.proc ?? process;
  const isReexecParent = deps.isReexecParent ?? isReexecChildRunning;
  const report = hardenFn({
    throwOnFailure: false,
    lockPrepareStackTrace: true,
    requireCodegenFlag: !isReexecParent,
  });
  const allFailures = Array.isArray(report?.failed) ? report.failed : [];
  if (allFailures.length > 0) {
    const first = allFailures[0];
    const label = typeof first?.label === "string" ? first.label : "unknown";
    const err = typeof first?.error === "string" ? first.error : "freeze failed";
    const message =
      label === "process.codegenFlag" || err.startsWith("Post-hardening ")
        ? err.includes(`(${label})`)
          ? `ironcage: runtime hardening check failed (${err})\n`
          : `ironcage: runtime hardening check failed (${label}: ${err})\n`
        : `ironcage: failed to harden runtime intrinsics (${label}: ${err})\n`;
    proc.stderr.write(message);
    proc.exit(1);
  }
  return report;
};

export const bootstrapHardeningReport = runBootstrapHarden();
