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

let containmentDepth = 0;
let savedRootDefaults = null;

const withContainedRootDefaults = (effect) =>
  Effect.gen(function* () {
    const loggers = yield* Logger.CurrentLoggers;
    const con = yield* Console.Console;
    const cfg = yield* ConfigProvider.ConfigProvider;
    return yield* Effect.acquireUseRelease(
      Effect.sync(() => {
        if (containmentDepth === 0) {
          savedRootDefaults = {
            loggers: Logger.CurrentLoggers.defaultValue,
            console: Console.Console.defaultValue,
            config: ConfigProvider.ConfigProvider.defaultValue,
          };
          Logger.CurrentLoggers.defaultValue = () => loggers;
          Console.Console.defaultValue = () => con;
          ConfigProvider.ConfigProvider.defaultValue = () => cfg;
        }
        containmentDepth += 1;
      }),
      () => effect,
      () =>
        Effect.sync(() => {
          containmentDepth -= 1;
          if (containmentDepth === 0 && savedRootDefaults !== null) {
            Logger.CurrentLoggers.defaultValue = savedRootDefaults.loggers;
            Console.Console.defaultValue = savedRootDefaults.console;
            ConfigProvider.ConfigProvider.defaultValue = savedRootDefaults.config;
            savedRootDefaults = null;
          }
        }),
    );
  }).pipe(Effect.provide(CLI_CONTAINMENT_LAYER));

export const runContainedPromise = (effect) =>
  Effect.runPromise(withContainedRootDefaults(effect));

export const runContainedPromiseExit = (effect) =>
  Effect.runPromiseExit(withContainedRootDefaults(effect));
