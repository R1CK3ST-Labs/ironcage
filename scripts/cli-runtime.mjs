import { ConfigProvider, Console, Effect, Layer, Logger } from "effect";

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

export const CLI_CONTAINMENT_LAYER = Object.freeze(
  Layer.mergeAll(
    ConfigProvider.layer(ConfigProvider.fromEnvRecord({})),
    Logger.layer([]),
    Layer.succeed(Console.Console, silentConsole),
  ),
);

const DEFAULT_VALUE_CACHE_KEY = "~effect/Context/defaultValue";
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

const withContainedRootDefaults = (effect, deps = {}) =>
  Effect.gen(function* () {
    const loggers = yield* Logger.CurrentLoggers;
    const con = yield* Console.Console;
    const cfg = yield* ConfigProvider.ConfigProvider;
    const defaultCacheKey =
      deps.cacheKey !== undefined ? deps.cacheKey : DEFAULT_VALUE_CACHE_KEY;
    const cacheKeys = deps.cacheKeys ?? {};
    const loggersCacheKey =
      cacheKeys.loggers !== undefined ? cacheKeys.loggers : defaultCacheKey;
    const consoleCacheKey =
      cacheKeys.console !== undefined ? cacheKeys.console : defaultCacheKey;
    const configCacheKey =
      cacheKeys.config !== undefined ? cacheKeys.config : defaultCacheKey;
    const proc = deps.proc ?? process;
    return yield* Effect.acquireUseRelease(
      Effect.sync(() => {
        if (containmentDepth === 0) {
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
          const restoreAll = () => {
            restoreLoggers();
            restoreConsole();
            restoreConfig();
          };
          const loggersOk =
            Effect.runSync(Logger.CurrentLoggers) === loggers && loggers.size === 0;
          const consoleOk = Effect.runSync(Console.Console) === silentConsole;
          const configOk = Effect.runSync(ConfigProvider.ConfigProvider) === cfg;
          if (!loggersOk || !consoleOk || !configOk) {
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

export const runContainedPromise = (effect, deps) =>
  Effect.runPromise(withContainedRootDefaults(effect, deps));

export const runContainedPromiseExit = (effect, deps) =>
  Effect.runPromiseExit(withContainedRootDefaults(effect, deps));

export const runContainedSync = (effect) =>
  Effect.runSync(Effect.provide(effect, CLI_CONTAINMENT_LAYER));

export const runContainedFork = (effect) =>
  Effect.runFork(Effect.provide(effect, CLI_CONTAINMENT_LAYER));
