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

export const installEffectDuplicateLoadHook = (mod, hookFn) => {
  if (typeof mod?.registerHooks !== "function") {
    throw new Error(
      `ironcage/harden requires Node.js >=22.15.0 (node:module.registerHooks is unavailable on ${process.version})`,
    );
  }
  return mod.registerHooks({ load: hookFn });
};

let duplicateCheckTestHooks = null;

export const registerDuplicateCheckTestHooks = (hooks) => {
  if (duplicateCheckTestHooks !== null) {
    throw new Error("ironcage: duplicate-check test hooks have already been registered");
  }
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
