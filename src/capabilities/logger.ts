import { Context, Effect, Layer } from "effect";

export interface LoggerService {
  readonly log: (message: string) => Effect.Effect<void>;
  readonly info: (message: string) => Effect.Effect<void>;
  readonly error: (message: string) => Effect.Effect<void>;
}

export class Logger extends Context.Tag("ironcage/Logger")<
  Logger,
  LoggerService
>() {}

export const LoggerLive = Layer.succeed(
  Logger,
  Logger.of({
    log: (message: string) =>
      Effect.sync(() => {
        console.log(`[IRONCAGE:LOG] ${message}`);
      }),
    info: (message: string) =>
      Effect.sync(() => {
        console.info(`[IRONCAGE:INFO] ${message}`);
      }),
    error: (message: string) =>
      Effect.sync(() => {
        console.error(`[IRONCAGE:ERROR] ${message}`);
      }),
  })
);
