import { Context, Effect, Layer } from "effect";
import { hardenIntrinsics, hardenZodGlobals } from "./harden-intrinsics.mjs";

const EFFECT_PRIMITIVE_TARGETS = [
  [
    "ServiceProto",
    Object.getPrototypeOf(Context.Service("ironcage/__BootstrapServiceProtoProbe")),
  ],
  ["Layer.empty", Layer.empty],
  ["Effect.void", Effect.void],
  ["Effect.undefined", Effect.undefined],
  ["Effect.succeedNone", Effect.succeedNone],
  ["Effect.yieldNow", Effect.yieldNow],
  ["Effect.never", Effect.never],
  ["Effect.interrupt", Effect.interrupt],
  ["Effect.Do", Effect.Do],
  ["Effect.abortSignal", Effect.abortSignal],
  ["Effect.currentParentSpan", Effect.currentParentSpan],
  ["Effect.currentSpan", Effect.currentSpan],
  ["Effect.fiber", Effect.fiber],
  ["Effect.fiberId", Effect.fiberId],
  ["Effect.tracer", Effect.tracer],
  ["Effect.txRetry", Effect.txRetry],
];

export const hardenEffectPrimitives = () => {
  const frozen = [];
  const failed = [];
  for (const [label, target] of EFFECT_PRIMITIVE_TARGETS) {
    if (
      target === null ||
      target === undefined ||
      (typeof target !== "object" && typeof target !== "function")
    ) {
      continue;
    }
    try {
      Object.freeze(target);
      frozen.push(label);
    } catch (error) {
      failed.push({
        label,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }
  return { frozen, failed };
};

export const inspectEffectFreezeStatus = () => {
  const frozenStatus = {};
  for (const [label, target] of EFFECT_PRIMITIVE_TARGETS) {
    frozenStatus[label] = Object.isFrozen(target);
  }
  return frozenStatus;
};

export const runBootstrapHarden = (deps = {}) => {
  const hardenFn = deps.hardenFn ?? hardenIntrinsics;
  const effectHardenFn = deps.effectHardenFn ?? hardenEffectPrimitives;
  const zodHardenFn = deps.zodHardenFn ?? hardenZodGlobals;
  const proc = deps.proc ?? process;
  const report = hardenFn({ throwOnFailure: false });
  const effectReport = effectHardenFn();
  const zodReport = zodHardenFn();
  const allFailures = [
    ...(Array.isArray(report?.failed) ? report.failed : []),
    ...(Array.isArray(effectReport?.failed) ? effectReport.failed : []),
    ...(Array.isArray(zodReport?.failed) ? zodReport.failed : []),
  ];
  if (allFailures.length > 0) {
    const first = allFailures[0];
    const label = typeof first?.label === "string" ? first.label : "unknown";
    const err = typeof first?.error === "string" ? first.error : "freeze failed";
    proc.stderr.write(`ironcage: failed to harden runtime intrinsics (${label}: ${err})\n`);
    proc.exit(1);
  }
  return report;
};

export const bootstrapHardeningReport = runBootstrapHarden();
