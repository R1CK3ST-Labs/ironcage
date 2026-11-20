import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  executeSecretCommand,
  SecretExecError,
} from "../../src/capabilities/secret-exec.js";

/**
 * Larger than a typical OS pipe buffer, so the write is still in flight when
 * an immediate-exit child closes its end of the pipe.
 */
const UNREAD_STDIN = "u".repeat(256 * 1024);

const exitImmediately = (status: number, marker: string): readonly string[] => [
  "-e",
  `process.stdout.write(${JSON.stringify(marker)});process.exit(${String(status)})`,
];

describe("secret-exec stdin", () => {
  it("returns the child result when the command exits without reading stdin", async () => {
    const marker = "secret-exec-stdout-marker";
    const result = await Effect.runPromise(
      executeSecretCommand({
        command: "node",
        args: exitImmediately(0, marker),
        stdin: UNREAD_STDIN,
        timeoutMs: 5_000,
      }),
    );
    expect(result.exitCode).toBe(0);
    expect(result.stdout === marker).toBe(true);
  });

  it("returns stdout when stdin is empty and the command does not read it", async () => {
    const marker = "secret-exec-empty-stdin";
    const result = await Effect.runPromise(
      executeSecretCommand({
        command: "node",
        args: exitImmediately(0, marker),
        stdin: "",
        timeoutMs: 5_000,
      }),
    );
    expect(result.exitCode).toBe(0);
    expect(result.stdout === marker).toBe(true);
  });

  it("keeps a non-zero exit when the command exits without reading stdin", async () => {
    const result = await Effect.runPromise(
      executeSecretCommand({
        command: "node",
        args: exitImmediately(2, ""),
        stdin: UNREAD_STDIN,
        timeoutMs: 5_000,
      }),
    );
    expect(result.exitCode).toBe(2);
    expect(result.stdout).toBe("");
  });

  it("reports spawn-failed when the command cannot start", async () => {
    const exit = await Effect.runPromiseExit(
      executeSecretCommand({
        command: "ironcage-missing-command",
        args: [],
        stdin: "",
        timeoutMs: 5_000,
      }),
    );
    expect(Exit.isFailure(exit)).toBe(true);
    if (Exit.isFailure(exit)) {
      const error = Cause.findErrorOption(exit.cause);
      expect(Option.isSome(error)).toBe(true);
      if (Option.isSome(error)) {
        expect(error.value).toBeInstanceOf(SecretExecError);
        if (error.value instanceof SecretExecError) {
          expect(error.value.code).toBe("spawn-failed");
        }
      }
    }
  });
});
