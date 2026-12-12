import type { Console, Effect, Fiber, Layer } from "effect";

export const silentConsole: Console.Console;
export const CLI_CONTAINMENT_LAYER: Layer.Layer<never>;

export function runContainedSync<A, E>(effect: Effect.Effect<A, E, never>): A;

export function runContainedFork<A, E>(effect: Effect.Effect<A, E, never>): Fiber.Fiber<A, E>;
