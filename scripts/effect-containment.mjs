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

export const runContainedSync = (effect) =>
  Effect.runSync(Effect.provide(effect, CLI_CONTAINMENT_LAYER));

export const runContainedFork = (effect) =>
  Effect.runFork(Effect.provide(effect, CLI_CONTAINMENT_LAYER));
