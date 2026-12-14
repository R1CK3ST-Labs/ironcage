/**
 * Internal-only runtime containment & duplicate-check test-hook registry (unexported from
 * `package.json` `"exports"`). Split from `scripts/harden-intrinsics.mjs` so the public
 * `ironcage/harden` entry keeps a minimal, audited export surface while `scripts/cli-runtime.mjs`,
 * `scripts/bootstrap-harden.mjs`, and fence tests share private WeakMap/test-hook seams.
 */
import type { ConfigProvider, Console, Effect, Fiber, Layer } from "effect";

export const silentConsole: Console.Console;
export const CONTAINED_CONFIG_PROVIDER: ConfigProvider.ConfigProvider;
export const CONTAINED_LOGGER_LAYER: Layer.Layer<never>;
export const CLI_CONTAINMENT_LAYER: Layer.Layer<never>;

/** @internal */
export const DEFAULT_VALUE_CACHE_KEY: string;
/** @internal */
export const CLI_HOOK_ORDERING_ERROR: string;
/** @internal */
export const CLI_CONTAINMENT_REFS: ReadonlyArray<readonly [string, object]>;

/** @internal */
export interface CliContainmentFallback {
  readonly cachedValue: unknown;
  readonly defaultValueFn: () => unknown;
  readonly sealed: boolean;
}

/** @internal */
export interface CliContainmentOverrides {
  readonly loggers: unknown;
  readonly console: unknown;
  readonly config: unknown;
}

/** @internal */
export interface CliContainmentCapability {
  readonly setOverrides: (overrides: CliContainmentOverrides | null) => void;
}

/** @internal */
export function notifyHardeningStarted(): void;
/** @internal */
export function notifyHardeningCompleted(): void;
/** @internal */
export function isCliRootContainmentHookInstalled(): boolean;

export function installCliRootContainmentHook(): CliContainmentCapability;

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
export function getCliContainmentFallback(ref: unknown): CliContainmentFallback | null;

export function runContainedSync<A, E>(effect: Effect.Effect<A, E, never>): A;

export function runContainedFork<A, E>(effect: Effect.Effect<A, E, never>): Fiber.Fiber<A, E>;

/** @internal */
export interface DuplicateCheckTestOverrides {
  readonly collectInspectorUrls?: () =>
    | { readonly ok: true; readonly urls: readonly string[] }
    | {
        readonly ok: false;
        readonly failure: { readonly label: string; readonly error: string };
      };
  readonly requireCacheKeys?: Iterable<string>;
  readonly loadedUrls?: Iterable<string>;
}

/** @internal */
export interface DuplicateCheckTestHooks {
  readonly sourceUrl: string;
  readonly checkForTest: (
    overrides?: DuplicateCheckTestOverrides,
  ) => readonly { readonly label: string; readonly error: string }[];
  readonly inspectHookState: () => {
    readonly loadedModuleFileUrlsSize: number;
    readonly loadedModuleFileUrlsOverflowed: boolean;
    readonly dirToEffectPkgMetaCacheSize: number;
  };
}

/** @internal */
export function assertRegisterHooksSupported(mod: { readonly registerHooks?: unknown }): void;

/** @internal */
export function registerDuplicateCheckTestHooks(hooks: DuplicateCheckTestHooks): void;

/** @internal */
export function checkEffectDuplicateInstancesForTest(
  overrides?: DuplicateCheckTestOverrides,
): readonly { readonly label: string; readonly error: string }[];

/** @internal */
export function inspectDuplicateEffectHookStateForTest(): {
  readonly loadedModuleFileUrlsSize: number;
  readonly loadedModuleFileUrlsOverflowed: boolean;
  readonly dirToEffectPkgMetaCacheSize: number;
};
