import type { ConfigProvider, Console, Effect, Exit, Fiber, Layer } from "effect";

export interface ContainedRuntimeCacheKeys {
  readonly loggers?: string | null;
  readonly console?: string | null;
  readonly config?: string | null;
}

export interface ContainedRuntimeDeps {
  readonly cacheKey?: string | null;
  readonly cacheKeys?: ContainedRuntimeCacheKeys;
  readonly proc?: {
    readonly stderr: { readonly write: (chunk: string) => unknown };
    readonly exit: (code?: number) => unknown;
  };
}

export const silentConsole: Console.Console;
export const CONTAINED_CONFIG_PROVIDER: ConfigProvider.ConfigProvider;
export const CONTAINED_LOGGER_LAYER: Layer.Layer<never>;
export const CLI_CONTAINMENT_LAYER: Layer.Layer<never>;

/**
 * Install the CLI root-default containment hook on `Logger.CurrentLoggers`, `Console.Console`,
 * and `ConfigProvider.ConfigProvider`. Must be called before `hardenRuntime()`; throws an
 * `Error` if hardening has already started or any of those references is already frozen,
 * non-extensible, or has a non-configurable `defaultValue` / `"~effect/Context/defaultValue"`
 * descriptor. Idempotent once installed.
 */
export function installCliRootContainmentHook(): void;

/** @internal */
export function isRegisteredCliContainmentGetter(
  ref: unknown,
  key: string,
  getter: unknown,
): boolean;

/** @internal */
export function isRegisteredCliContainmentDefaultValue(ref: unknown, fn: unknown): boolean;

/** @internal */
export function upgradeCliContainmentDefault(
  ref: unknown,
  upgrader: (
    cachedValue: unknown,
    defaultValueFn: () => unknown,
  ) => { readonly cachedValue: unknown; readonly defaultValueFn: () => unknown },
): unknown;

/** @internal */
export function getCliContainmentFallback(ref: unknown): {
  readonly cachedValue: unknown;
  readonly defaultValueFn: () => unknown;
  readonly sealed: boolean;
} | null;

/**
 * Run `effect` with CLI root defaults contained. Never throws synchronously on hook-ordering
 * errors: if `hardenRuntime()` ran without a prior `installCliRootContainmentHook()` call (or
 * custom `cacheKey`/`cacheKeys` target a frozen or non-writable ref property), the returned
 * `Promise` rejects asynchronously with `"ironcage: CLI containment hook must be installed before hardenRuntime()"`.
 */
export function runContainedPromise<A, E>(
  effect: Effect.Effect<A, E, never>,
  deps?: ContainedRuntimeDeps,
): Promise<A>;

/**
 * Run `effect` with CLI root defaults contained and return its `Exit`. Never throws synchronously
 * on hook-ordering errors: if `hardenRuntime()` ran without a prior `installCliRootContainmentHook()`
 * call (or custom `cacheKey`/`cacheKeys` target a frozen or non-writable ref property), resolves
 * asynchronously to `Exit.Failure` carrying `Cause.die(Error("ironcage: CLI containment hook must be installed before hardenRuntime()"))`.
 */
export function runContainedPromiseExit<A, E>(
  effect: Effect.Effect<A, E, never>,
  deps?: ContainedRuntimeDeps,
): Promise<Exit.Exit<A, E>>;

export function runContainedSync<A, E>(effect: Effect.Effect<A, E, never>): A;

export function runContainedFork<A, E>(effect: Effect.Effect<A, E, never>): Fiber.Fiber<A, E>;
