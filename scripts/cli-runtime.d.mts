import type { Effect, Exit, Layer } from "effect";

export interface ContainedRuntimeDeps {
  readonly cacheKey?: string | null;
  readonly proc?: {
    readonly stderr: { readonly write: (chunk: string) => unknown };
    readonly exit: (code?: number) => unknown;
  };
}

export const CLI_CONTAINMENT_LAYER: Layer.Layer<never>;

export function runContainedPromise<A, E>(
  effect: Effect.Effect<A, E, never>,
  deps?: ContainedRuntimeDeps,
): Promise<A>;

export function runContainedPromiseExit<A, E>(
  effect: Effect.Effect<A, E, never>,
  deps?: ContainedRuntimeDeps,
): Promise<Exit.Exit<A, E>>;
