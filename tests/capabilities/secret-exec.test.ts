import { EventEmitter } from "node:events";
import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  executeSecretCommand,
  runSecretProcess,
  SecretExecError,
  type SecretExecRequest,
  type SecretExecResult,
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

const errnoCode = (error: unknown): string => {
  if (typeof error !== "object" || error === null || !("code" in error)) {
    return "";
  }
  const code = error.code;
  return typeof code === "string" ? code : "";
};

const settleStream = (): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, 100);
  });

const prototypeMethod = (proto: object, key: "emit"): unknown => {
  if (!(key in proto)) {
    return null;
  }
  return proto[key];
};

const isEmit = (value: unknown): value is EventEmitter["emit"] =>
  typeof value === "function";

const callEmit = (
  emit: unknown,
  target: EventEmitter,
  event: string | symbol,
  args: readonly unknown[],
): boolean => {
  if (typeof emit !== "function") {
    return false;
  }
  return emit.apply(target, [event, ...args]) === true;
};

/**
 * Counts `error` events emitted with no listeners. An unhandled EPIPE is
 * swallowed so the assertion below can fail the test; the bytes are not read.
 */
const runWatchingUnhandledErrors = (
  request: SecretExecRequest,
): Promise<{ readonly result: SecretExecResult; readonly unhandledErrors: number }> => {
  let unhandledErrors = 0;
  const originalEmit = prototypeMethod(EventEmitter.prototype, "emit");
  if (!isEmit(originalEmit)) {
    return Promise.reject(new SecretExecError({ code: "spawn-failed" }));
  }
  const wrapped = function (
    this: EventEmitter,
    event: string | symbol,
    ...args: readonly unknown[]
  ): boolean {
    if (event === "error" && this.listenerCount("error") === 0) {
      unhandledErrors += 1;
      if (errnoCode(args[0]) === "EPIPE") {
        return true;
      }
    }
    return callEmit(originalEmit, this, event, args);
  };
  EventEmitter.prototype.emit = wrapped;
  return Effect.runPromise(
    Effect.ensuring(
      Effect.gen(function* () {
        const result = yield* executeSecretCommand(request);
        yield* Effect.promise(() => settleStream());
        return { result, unhandledErrors };
      }),
      Effect.sync(() => {
        EventEmitter.prototype.emit = originalEmit;
      }),
    ),
  );
};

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
    const watched = await runWatchingUnhandledErrors({
      command: "node",
      args: exitImmediately(0, marker),
      stdin: UNREAD_STDIN,
      timeoutMs: 5_000,
    });
    expect(watched.unhandledErrors).toBe(0);
    expect(watched.result.exitCode).toBe(0);
    expect(watched.result.stdout === marker).toBe(true);
  });

  it("keeps a non-zero exit when the command exits without reading stdin", async () => {
    const watched = await runWatchingUnhandledErrors({
      command: "node",
      args: exitImmediately(2, ""),
      stdin: UNREAD_STDIN,
      timeoutMs: 5_000,
    });
    expect(watched.unhandledErrors).toBe(0);
    expect(watched.result.exitCode).toBe(2);
    expect(watched.result.stdout).toBe("");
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
