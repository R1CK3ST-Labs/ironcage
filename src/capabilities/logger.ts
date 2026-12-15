import { Context, Effect, Layer } from "effect";
import { freezeServiceTag } from "../shared/type-guards.js";

/**
 * Host logging capability.
 *
 * Agent code cannot call `console`; this adapter is the only file allowed to.
 * Every method accepts a `string`, so a ClassifiedBox cannot be written here
 * without an audited `declassify` first.
 */
export interface LoggerService {
  readonly log: (message: string) => Effect.Effect<void>;
  readonly info: (message: string) => Effect.Effect<void>;
  readonly warn: (message: string) => Effect.Effect<void>;
  readonly error: (message: string) => Effect.Effect<void>;
}

export class Logger extends Context.Service<Logger, LoggerService>()(
  "ironcage/Logger",
) {}
freezeServiceTag(Logger);

type ConsoleLevel = "log" | "info" | "warn" | "error";

const emit = (level: ConsoleLevel, label: string, message: string): void => {
  const line = `${label} ${message}`;
  if (level === "log") {
    console.log(line);
    return;
  }
  if (level === "info") {
    console.info(line);
    return;
  }
  if (level === "warn") {
    console.warn(line);
    return;
  }
  console.error(line);
};

const write =
  (level: ConsoleLevel, label: string) =>
  (message: string): Effect.Effect<void> =>
    Effect.sync(() => {
      emit(level, label, message);
    });

export const LoggerLive = Object.freeze(
  Layer.succeed(
    Logger,
    Object.freeze({
      log: write("log", "[IRONCAGE:LOG]"),
      info: write("info", "[IRONCAGE:INFO]"),
      warn: write("warn", "[IRONCAGE:WARN]"),
      error: write("error", "[IRONCAGE:ERROR]"),
    }),
  ),
);
