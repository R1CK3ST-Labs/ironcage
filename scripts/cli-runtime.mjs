import { ConfigProvider, Console, Effect, Layer, Logger } from "effect";

const noop = () => {};

const silentConsole = {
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
};

export const CLI_CONTAINMENT_LAYER = Layer.mergeAll(
  ConfigProvider.layer(ConfigProvider.fromEnvRecord({})),
  Logger.layer([]),
  Layer.succeed(Console.Console, silentConsole),
);

const DEFAULT_VALUE_CACHE_KEY = "~effect/Context/defaultValue";

let containmentDepth = 0;
let restoreRootDefaults = null;

const saveAndOverrideRef = (ref, val) => {
  const hadCached = Object.hasOwn(ref, DEFAULT_VALUE_CACHE_KEY);
  const cachedValue = hadCached ? ref[DEFAULT_VALUE_CACHE_KEY] : undefined;
  const defaultValue = ref.defaultValue;
  ref.defaultValue = () => val;
  ref[DEFAULT_VALUE_CACHE_KEY] = val;
  return () => {
    ref.defaultValue = defaultValue;
    if (hadCached) {
      ref[DEFAULT_VALUE_CACHE_KEY] = cachedValue;
    } else {
      delete ref[DEFAULT_VALUE_CACHE_KEY];
    }
  };
};

const withContainedRootDefaults = (effect) =>
  Effect.gen(function* () {
    const loggers = yield* Logger.CurrentLoggers;
    const con = yield* Console.Console;
    const cfg = yield* ConfigProvider.ConfigProvider;
    return yield* Effect.acquireUseRelease(
      Effect.sync(() => {
        if (containmentDepth === 0) {
          const restoreLoggers = saveAndOverrideRef(Logger.CurrentLoggers, loggers);
          const restoreConsole = saveAndOverrideRef(Console.Console, con);
          const restoreConfig = saveAndOverrideRef(ConfigProvider.ConfigProvider, cfg);
          restoreRootDefaults = () => {
            restoreLoggers();
            restoreConsole();
            restoreConfig();
          };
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

export const runContainedPromise = (effect) =>
  Effect.runPromise(withContainedRootDefaults(effect));

export const runContainedPromiseExit = (effect) =>
  Effect.runPromiseExit(withContainedRootDefaults(effect));
