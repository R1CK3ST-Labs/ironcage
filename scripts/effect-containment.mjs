import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { ConfigProvider, Console, Context, Effect, Layer, Logger } from "effect";

const noop = () => {};

export const silentConsole = Object.freeze({
  assert: noop,
  clear: noop,
  count: noop,
  countReset: noop,
  debug: noop,
  dir: noop,
  dirxml: noop,
  error: noop,
  group: noop,
  groupCollapsed: noop,
  groupEnd: noop,
  info: noop,
  log: noop,
  table: noop,
  time: noop,
  timeEnd: noop,
  timeLog: noop,
  trace: noop,
  warn: noop,
});

export const CONTAINED_CONFIG_PROVIDER = ConfigProvider.fromEnvRecord({});
export const CONTAINED_LOGGER_LAYER = Logger.layer([]);

export const CLI_CONTAINMENT_LAYER = Object.freeze(
  Layer.mergeAll(
    ConfigProvider.layer(CONTAINED_CONFIG_PROVIDER),
    CONTAINED_LOGGER_LAYER,
    Layer.succeed(Console.Console, silentConsole),
  ),
);

export const DEFAULT_VALUE_CACHE_KEY = "~effect/Context/defaultValue";
export const CLI_HOOK_ORDERING_ERROR =
  "ironcage: CLI containment hook must be installed before hardenRuntime()";

export const CLI_CONTAINMENT_REFS = Object.freeze([
  Object.freeze(["loggers", Logger.CurrentLoggers]),
  Object.freeze(["console", Console.Console]),
  Object.freeze(["config", ConfigProvider.ConfigProvider]),
]);

let cliHookInstalled = false;
let capabilityIssued = false;
let hardeningStarted = false;
let hardeningCompleted = false;
let activeCliOverrides = null;
const cliHookGetterByRef = new WeakMap();
const cliHookDefaultFnByRef = new WeakMap();
const cliHookStateByRef = new WeakMap();

export const notifyHardeningStarted = () => {
  hardeningStarted = true;
};

export const notifyHardeningCompleted = () => {
  hardeningCompleted = true;
};

export const isCliRootContainmentHookInstalled = () => cliHookInstalled;

export const isRegisteredCliContainmentGetter = (ref, key, getter) =>
  ref !== null &&
  ref !== undefined &&
  (typeof ref === "object" || typeof ref === "function") &&
  key === DEFAULT_VALUE_CACHE_KEY &&
  cliHookGetterByRef.get(ref) === getter;

export const isRegisteredCliContainmentDefaultValue = (ref, fn) =>
  ref !== null &&
  ref !== undefined &&
  (typeof ref === "object" || typeof ref === "function") &&
  cliHookDefaultFnByRef.get(ref) === fn;

export const upgradeCliContainmentDefault = (ref, upgrader) => {
  if (hardeningCompleted) {
    throw new TypeError("ironcage: CLI containment defaults are locked after runtime hardening");
  }
  const state = cliHookStateByRef.get(ref);
  if (state === undefined) {
    throw new TypeError("ironcage: ref does not have an installed CLI containment hook");
  }
  if (state.sealed) {
    throw new TypeError("ironcage: CLI containment default is already sealed");
  }
  if (typeof upgrader !== "function") {
    throw new TypeError("ironcage: CLI containment upgrader must be a function");
  }
  const upgraded = upgrader(state.cachedValue, state.defaultValueFn);
  if (
    upgraded === null ||
    upgraded === undefined ||
    typeof upgraded !== "object" ||
    typeof upgraded.defaultValueFn !== "function"
  ) {
    throw new TypeError("ironcage: CLI containment upgrader returned invalid upgrade");
  }
  state.cachedValue = upgraded.cachedValue;
  state.defaultValueFn = upgraded.defaultValueFn;
  state.sealed = true;
  return state.cachedValue;
};

export const getCliContainmentFallback = (ref) => {
  const state = cliHookStateByRef.get(ref);
  if (state === undefined) {
    return null;
  }
  return Object.freeze({
    cachedValue: state.cachedValue,
    defaultValueFn: state.defaultValueFn,
    sealed: state.sealed,
  });
};

export const installCliRootContainmentHook = () => {
  if (hardeningStarted && !cliHookInstalled) {
    throw new Error(CLI_HOOK_ORDERING_ERROR);
  }
  if (capabilityIssued) {
    throw new Error("ironcage: CLI containment capability has already been acquired");
  }
  for (const [, ref] of CLI_CONTAINMENT_REFS) {
    const defaultValueDesc = Object.getOwnPropertyDescriptor(ref, "defaultValue");
    const cacheDesc = Object.getOwnPropertyDescriptor(ref, DEFAULT_VALUE_CACHE_KEY);
    if (
      Object.isFrozen(ref) ||
      !Object.isExtensible(ref) ||
      (defaultValueDesc !== undefined && defaultValueDesc.configurable === false) ||
      (cacheDesc !== undefined && cacheDesc.configurable === false)
    ) {
      throw new Error(CLI_HOOK_ORDERING_ERROR);
    }
  }
  for (const [slot, ref] of CLI_CONTAINMENT_REFS) {
    const origDefaultValueFn = ref.defaultValue;
    const origCachedValue = Context.get(Context.empty(), ref);
    const state = {
      slot,
      cachedValue: origCachedValue,
      defaultValueFn: origDefaultValueFn,
      sealed: false,
    };
    cliHookStateByRef.set(ref, state);
    const wrappedDefaultValueFn = Object.freeze(() =>
      activeCliOverrides !== null ? activeCliOverrides[slot] : state.defaultValueFn(),
    );
    cliHookDefaultFnByRef.set(ref, wrappedDefaultValueFn);
    Object.defineProperty(ref, "defaultValue", {
      value: wrappedDefaultValueFn,
      writable: false,
      enumerable: true,
      configurable: false,
    });
    const cacheGetter = Object.freeze(() =>
      activeCliOverrides !== null ? activeCliOverrides[slot] : state.cachedValue,
    );
    cliHookGetterByRef.set(ref, cacheGetter);
    Object.defineProperty(ref, DEFAULT_VALUE_CACHE_KEY, {
      get: cacheGetter,
      set: undefined,
      enumerable: true,
      configurable: false,
    });
  }
  cliHookInstalled = true;
  capabilityIssued = true;
  return Object.freeze({
    setOverrides: Object.freeze((overrides) => {
      activeCliOverrides = overrides;
    }),
  });
};

export const runContainedSync = (effect) =>
  Effect.runSync(Effect.provide(effect, CLI_CONTAINMENT_LAYER));

export const runContainedFork = (effect) =>
  Effect.runFork(Effect.provide(effect, CLI_CONTAINMENT_LAYER));

export const assertRegisterHooksSupported = (mod) => {
  if (typeof mod?.registerHooks !== "function") {
    throw new Error(
      `ironcage/harden requires Node.js >=22.15.0 (node:module.registerHooks is unavailable on ${process.version})`,
    );
  }
};

const HARDEN_INTRINSICS_URL = new URL("./harden-intrinsics.mjs", import.meta.url);
const HARDEN_INTRINSICS_HOST = HARDEN_INTRINSICS_URL.host.toLowerCase();
const HARDEN_INTRINSICS_PATHNAME = HARDEN_INTRINSICS_URL.pathname;
const IS_WIN32 = process.platform === "win32";
const EXPECTED_HARDEN_INTRINSICS_PATHNAME = IS_WIN32
  ? HARDEN_INTRINSICS_PATHNAME.toLowerCase()
  : HARDEN_INTRINSICS_PATHNAME;
const OriginalError = Error;
const OriginalURL = URL;
const captureStackTrace = Error.captureStackTrace;

const isHardenIntrinsicsUrl = (candidate) => {
  if (typeof candidate !== "string" || candidate.length === 0) {
    return false;
  }
  try {
    const parsed = new OriginalURL(candidate);
    if (parsed.protocol !== "file:" || parsed.host.toLowerCase() !== HARDEN_INTRINSICS_HOST) {
      return false;
    }
    const candidatePathname = IS_WIN32 ? parsed.pathname.toLowerCase() : parsed.pathname;
    return candidatePathname === EXPECTED_HARDEN_INTRINSICS_PATHNAME;
  } catch {
    return false;
  }
};

const readImmediateCallerUrl = (boundaryFn) => {
  const holder = Object.create(null);
  const previousLimit = OriginalError.stackTraceLimit;
  const prepareDesc = Object.getOwnPropertyDescriptor(OriginalError, "prepareStackTrace");
  const canSetPrepare =
    (prepareDesc === undefined && Object.isExtensible(OriginalError)) ||
    prepareDesc?.writable === true ||
    typeof prepareDesc?.set === "function";
  const hadPrepare = prepareDesc !== undefined;
  const previousPrepare = hadPrepare ? OriginalError.prepareStackTrace : undefined;
  try {
    OriginalError.stackTraceLimit = 4;
    if (canSetPrepare) {
      OriginalError.prepareStackTrace = (...args) => args[1];
      captureStackTrace(holder, boundaryFn);
      const frames = holder.stack;
      const fileName = frames?.[0]?.getFileName?.() ?? null;
      if (typeof fileName !== "string" || fileName.length === 0) {
        return null;
      }
      if (fileName.startsWith("file://")) {
        return fileName;
      }
      return isAbsolute(fileName) ? pathToFileURL(fileName).href : fileName;
    }
    captureStackTrace(holder, boundaryFn);
    const stackText = String(holder.stack ?? "");
    const firstFrameLine = stackText.split("\n")[1]?.trim() ?? "";
    const match = /^at (file:\/\/\S+):\d+:\d+$| \((file:\/\/\S+):\d+:\d+\)$/.exec(firstFrameLine);
    return match?.[1] ?? match?.[2] ?? null;
  } catch {
    return null;
  } finally {
    if (canSetPrepare) {
      try {
        if (hadPrepare) {
          OriginalError.prepareStackTrace = previousPrepare;
        } else {
          delete OriginalError.prepareStackTrace;
        }
      } catch {
        // best-effort restore
      }
    }
    try {
      OriginalError.stackTraceLimit = previousLimit;
    } catch {
      // best-effort restore
    }
  }
};

let duplicateCheckTestHooks = null;

export const registerDuplicateCheckTestHooks = (hooks) => {
  if (
    hooks === null ||
    hooks === undefined ||
    typeof hooks !== "object" ||
    typeof hooks.checkForTest !== "function" ||
    typeof hooks.inspectHookState !== "function"
  ) {
    throw new TypeError(
      "ironcage: duplicate-check test hooks must provide checkForTest and inspectHookState",
    );
  }
  if (
    !isHardenIntrinsicsUrl(hooks.sourceUrl) ||
    !isHardenIntrinsicsUrl(readImmediateCallerUrl(registerDuplicateCheckTestHooks))
  ) {
    throw new TypeError(
      "ironcage: duplicate-check test hooks may only be registered by scripts/harden-intrinsics.mjs",
    );
  }
  duplicateCheckTestHooks = Object.freeze({
    checkForTest: hooks.checkForTest,
    inspectHookState: hooks.inspectHookState,
  });
};

export const checkEffectDuplicateInstancesForTest = (overrides = {}) => {
  if (duplicateCheckTestHooks === null) {
    throw new Error(
      "ironcage: harden-intrinsics must be imported before calling checkEffectDuplicateInstancesForTest()",
    );
  }
  return duplicateCheckTestHooks.checkForTest(overrides);
};

export const inspectDuplicateEffectHookStateForTest = () => {
  if (duplicateCheckTestHooks === null) {
    throw new Error(
      "ironcage: harden-intrinsics must be imported before calling inspectDuplicateEffectHookStateForTest()",
    );
  }
  return duplicateCheckTestHooks.inspectHookState();
};
