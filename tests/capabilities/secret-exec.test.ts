import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  executeSecretCommand,
  runSecretProcess,
  SecretExecError,
  type SecretProcessHandles,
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

/**
 * Emits a non-EPIPE stdin error when `end` is called, then reports close 0
 * after `kill`, the same order a signaled process uses.
 */
const nonEpipeChild = (
  code: string,
  onEnded: (length: number) => void,
): { readonly handles: SecretProcessHandles; readonly killCount: () => number } => {
  let kills = 0;
  let stdinListener: ((error: unknown) => void) | null = null;
  let closeListener: ((exitCode: number | null) => void) | null = null;
  const handles: SecretProcessHandles = {
    kill: () => {
      kills += 1;
      const close = closeListener;
      if (close !== null) {
        queueMicrotask(() => {
          close(0);
        });
      }
      return true;
    },
    stdin: {
      on: (_event, listener) => {
        stdinListener = listener;
      },
      end: (chunk) => {
        onEnded(chunk.length);
        const listener = stdinListener;
        if (listener !== null) {
          listener({ code });
        }
      },
    },
    stdout: {
      on: (_event, _listener) => {
        return;
      },
    },
    stderr: {
      resume: () => {
        return;
      },
    },
    onError: (_listener) => {
      return;
    },
    onClose: (listener) => {
      closeListener = listener;
    },
  };
  return {
    handles,
    killCount: () => kills,
  };
};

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

  it("kills the child and fails closed when stdin fails with a non-EPIPE error", async () => {
    const stdin = "stdin-body-must-stay-out-of-the-error";
    let endedLength = 0;
    const child = nonEpipeChild("ERR_STREAM_DESTROYED", (length) => {
      endedLength = length;
    });
    const exit = await Effect.runPromiseExit(
      runSecretProcess(
        {
          command: "helper",
          args: [],
          stdin,
          timeoutMs: 5_000,
        },
        child.handles,
      ),
    );
    expect(child.killCount()).toBe(1);
    expect(endedLength).toBe(stdin.length);
    expect(Exit.isFailure(exit)).toBe(true);
    if (Exit.isFailure(exit)) {
      const error = Cause.findErrorOption(exit.cause);
      expect(Option.isSome(error)).toBe(true);
      if (Option.isSome(error)) {
        expect(error.value).toBeInstanceOf(SecretExecError);
        if (error.value instanceof SecretExecError) {
          expect(error.value.code).toBe("spawn-failed");
          expect(String(error.value).includes(stdin)).toBe(false);
        }
      }
    }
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
