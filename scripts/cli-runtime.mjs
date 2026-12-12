import { ConfigProvider, Console, Context, Effect, Logger } from "effect";
import {
  CLI_CONTAINMENT_LAYER,
  runContainedFork,
  runContainedSync,
  silentConsole,
} from "./effect-containment.mjs";
import { registerCliContainmentHook } from "./harden-intrinsics.mjs";

export { CLI_CONTAINMENT_LAYER, runContainedFork, runContainedSync, silentConsole };

const DEFAULT_VALUE_CACHE_KEY = "~effect/Context/defaultValue";
const SELF_CHECK_STDERR_MSG =
  "ironcage: CLI containment self-check failed; refusing to run uncontained\n";

let containmentDepth = 0;
let restoreRootDefaults = null;
let cliHookInstalled = false;
let activeCliOverrides = null;
const cliHookGetterByRef = new WeakMap();
const cliHookDefaultFnByRef = new WeakMap();
const cliHookStateByRef = new WeakMap();

const CLI_CONTAINMENT_REFS = [
  ["loggers", Logger.CurrentLoggers],
  ["console", Console.Console],
  ["config", ConfigProvider.ConfigProvider],
];

const CLI_HOOK_ORDERING_ERROR =
  "ironcage: CLI containment hook must be installed before hardenRuntime()";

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
  if (cliHookInstalled) {
    return;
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
  registerCliContainmentHook({
    authenticateGetter: isRegisteredCliContainmentGetter,
    upgradeCachedDefault: upgradeCliContainmentDefault,
    authenticateDefaultValue: isRegisteredCliContainmentDefaultValue,
    getFallback: getCliContainmentFallback,
  });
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
};

const saveAndOverrideRef = (ref, val, cacheKey = DEFAULT_VALUE_CACHE_KEY) => {
  const hasKey = typeof cacheKey === "string" && cacheKey.length > 0;
  const hadCached = hasKey && Object.hasOwn(ref, cacheKey);
  const cachedValue = hadCached ? ref[cacheKey] : undefined;
  const hadDefaultCached = Object.hasOwn(ref, DEFAULT_VALUE_CACHE_KEY);
  const defaultValue = ref.defaultValue;
  ref.defaultValue = () => val;
  if (hasKey) {
    ref[cacheKey] = val;
  }
  return () => {
    ref.defaultValue = defaultValue;
    if (hasKey) {
      if (hadCached) {
        ref[cacheKey] = cachedValue;
      } else {
        delete ref[cacheKey];
      }
    }
    if (!hadDefaultCached && (!hasKey || cacheKey !== DEFAULT_VALUE_CACHE_KEY)) {
      delete ref[DEFAULT_VALUE_CACHE_KEY];
    }
  };
};

const isPropertyUnwritableForRef = (ref, key) => {
  const desc = Object.getOwnPropertyDescriptor(ref, key);
  if (desc === undefined) {
    return !Object.isExtensible(ref);
  }
  return "value" in desc ? desc.writable === false : desc.set === undefined;
};

const withContainedRootDefaults = (effect, deps = {}) => {
  const useCliHook =
    cliHookInstalled && deps.cacheKey === undefined && deps.cacheKeys === undefined;
  return Effect.gen(function* () {
    const defaultCacheKey =
      deps.cacheKey !== undefined ? deps.cacheKey : DEFAULT_VALUE_CACHE_KEY;
    const cacheKeys = deps.cacheKeys ?? {};
    const loggersCacheKey =
      cacheKeys.loggers !== undefined ? cacheKeys.loggers : defaultCacheKey;
    const consoleCacheKey =
      cacheKeys.console !== undefined ? cacheKeys.console : defaultCacheKey;
    const configCacheKey =
      cacheKeys.config !== undefined ? cacheKeys.config : defaultCacheKey;
    const slotCacheKeys = {
      loggers: loggersCacheKey,
      console: consoleCacheKey,
      config: configCacheKey,
    };
    yield* Effect.sync(() => {
      if (!useCliHook) {
        for (const [slot, ref] of CLI_CONTAINMENT_REFS) {
          const targetCacheKey = slotCacheKeys[slot];
          const hasCacheKey = typeof targetCacheKey === "string" && targetCacheKey.length > 0;
          if (
            Object.isFrozen(ref) ||
            isPropertyUnwritableForRef(ref, "defaultValue") ||
            (hasCacheKey && isPropertyUnwritableForRef(ref, targetCacheKey))
          ) {
            throw new Error(CLI_HOOK_ORDERING_ERROR);
          }
        }
      }
    });
    const loggers = yield* Logger.CurrentLoggers;
    const con = yield* Console.Console;
    const cfg = yield* ConfigProvider.ConfigProvider;
    const proc = deps.proc ?? process;
    return yield* Effect.acquireUseRelease(
      Effect.sync(() => {
        if (containmentDepth === 0) {
          let restoreAll;
          if (useCliHook) {
            activeCliOverrides = { loggers, console: con, config: cfg };
            restoreAll = () => {
              activeCliOverrides = null;
            };
          } else {
            const restoreLoggers = saveAndOverrideRef(
              Logger.CurrentLoggers,
              loggers,
              loggersCacheKey,
            );
            const restoreConsole = saveAndOverrideRef(
              Console.Console,
              con,
              consoleCacheKey,
            );
            const restoreConfig = saveAndOverrideRef(
              ConfigProvider.ConfigProvider,
              cfg,
              configCacheKey,
            );
            restoreAll = () => {
              restoreLoggers();
              restoreConsole();
              restoreConfig();
            };
          }
          const loggersOk =
            Effect.runSync(Logger.CurrentLoggers) === loggers && loggers.size === 0;
          const consoleOk = Effect.runSync(Console.Console) === silentConsole;
          const configOk = Effect.runSync(ConfigProvider.ConfigProvider) === cfg;
          const emptyCtxOk = Context.empty().mapUnsafe.size === 0;
          if (!loggersOk || !consoleOk || !configOk || !emptyCtxOk) {
            restoreAll();
            proc.stderr.write(SELF_CHECK_STDERR_MSG);
            proc.exit(1);
            throw new Error("ironcage: CLI containment self-check failed");
          }
          restoreRootDefaults = restoreAll;
        }
        containmentDepth += 1;
      }),
      () => effect,
      () =>
        Effect.sync(() => {
          containmentDepth -= 1;
          if (containmentDepth === 0 && restoreRootDefaults !== null) {
            restoreRootDefaults();
            restoreRootDefaults = null;
          }
        }),
    );
  }).pipe(Effect.provide(CLI_CONTAINMENT_LAYER));
};

export const runContainedPromise = (effect, deps) =>
  Effect.runPromise(withContainedRootDefaults(effect, deps));

export const runContainedPromiseExit = (effect, deps) =>
  Effect.runPromiseExit(withContainedRootDefaults(effect, deps));
