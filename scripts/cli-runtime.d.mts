import type { Effect, Exit, Layer } from "effect";

export const CLI_CONTAINMENT_LAYER: Layer.Layer<never>;

export function runContainedPromise<A, E>(effect: Effect.Effect<A, E, never>): Promise<A>;

export function runContainedPromiseExit<A, E>(
  effect: Effect.Effect<A, E, never>,
): Promise<Exit.Exit<A, E>>;
