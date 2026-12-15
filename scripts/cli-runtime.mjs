import { ConfigProvider, Console, Context, Effect, Logger } from "effect";
import {
  CLI_CONTAINMENT_LAYER,
  CLI_CONTAINMENT_REFS,
  CLI_HOOK_ORDERING_ERROR,
  CONTAINED_CONFIG_PROVIDER,
  CONTAINED_LOGGER_LAYER,
  DEFAULT_VALUE_CACHE_KEY,
  getCliContainmentFallback,
  installCliRootContainmentHook as installContainmentHookFromRegistry,
  isCliRootContainmentHookInstalled,
  isRegisteredCliContainmentDefaultValue,
  isRegisteredCliContainmentGetter,
  runContainedFork,
  runContainedSync,
  silentConsole,
  upgradeCliContainmentDefault,
} from "./effect-containment.mjs";

let cliContainmentControl = null;

export const installCliRootContainmentHook = () => {
  if (cliContainmentControl !== null) {
    return;
  }
  cliContainmentControl = installContainmentHookFromRegistry();
};

export {
  CLI_CONTAINMENT_LAYER,
  CONTAINED_CONFIG_PROVIDER,
  CONTAINED_LOGGER_LAYER,
  getCliContainmentFallback,
  isRegisteredCliContainmentDefaultValue,
  isRegisteredCliContainmentGetter,
  runContainedFork,
  runContainedSync,
  silentConsole,
  upgradeCliContainmentDefault,
};

const SELF_CHECK_STDERR_MSG =
  "ironcage: CLI containment self-check failed; refusing to run uncontained\n";

let containmentDepth = 0;
let restoreRootDefaults = null;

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
    cliContainmentControl !== null &&
    isCliRootContainmentHookInstalled() &&
    deps.cacheKey === undefined &&
    deps.cacheKeys === undefined;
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
            cliContainmentControl.setOverrides({ loggers, console: con, config: cfg });
            restoreAll = () => {
              cliContainmentControl.setOverrides(null);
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
