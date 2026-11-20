import { EventEmitter } from "node:events";
import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  executeSecretCommand,
  runSecretProcess,
  SECRET_KILL_GRACE_MS,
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
      const code = errnoCode(args[0]);
      if (
        code === "EPIPE" ||
        code === "EOF" ||
        code === "ECONNRESET" ||
        code === "ERR_STREAM_DESTROYED"
      ) {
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

type StopSignal = "SIGTERM" | "SIGKILL";

interface ScriptedChild {
  readonly handles: SecretProcessHandles;
  readonly signals: readonly StopSignal[];
  readonly endedLength: () => number;
  readonly streamErrorsDelivered: () => number;
  readonly stderrResumed: () => boolean;
}

/**
 * `closeOn` is the signal or the stdin `end` that makes the double exit.
 * Stream errors are delivered only when a listener was installed.
 */
const scriptedChild = (options: {
  readonly stdinCode: string | null;
  readonly closeOn: StopSignal | "end";
  readonly stdoutChunk: string | null;
  readonly emitStreamErrors: boolean;
  readonly onEnded: (length: number) => void;
}): ScriptedChild => {
  const signals: StopSignal[] = [];
  let endedLength = 0;
  let streamErrorsDelivered = 0;
  let stderrResumed = false;
  let stdinListener: ((error: unknown) => void) | null = null;
  let closeListener: ((exitCode: number | null) => void) | null = null;
  let stdoutData: ((chunk: Buffer | string) => void) | null = null;
  let stdoutError: ((error: unknown) => void) | null = null;
  let stderrError: ((error: unknown) => void) | null = null;
  const close = (code: number): void => {
    const listener = closeListener;
    if (listener !== null) {
      listener(code);
    }
  };
  const handles: SecretProcessHandles = {
    kill: (signal) => {
      signals.push(signal);
      if (options.closeOn === signal) {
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
        endedLength = chunk.length;
        options.onEnded(chunk.length);
        const outError = stdoutError;
        const errError = stderrError;
        if (options.emitStreamErrors && outError !== null && errError !== null) {
          outError({ code: "EIO" });
          errError({ code: "EIO" });
          streamErrorsDelivered += 2;
        }
        const data = stdoutData;
        if (data !== null && options.stdoutChunk !== null) {
          data(options.stdoutChunk);
        }
        const listener = stdinListener;
        if (listener !== null && options.stdinCode !== null) {
          listener({ code: options.stdinCode });
        }
        if (options.closeOn === "end") {
          queueMicrotask(() => {
            close(0);
          });
        }
      },
    },
    stdout: {
      onData: (listener) => {
        stdoutData = listener;
      },
      onError: (listener) => {
        stdoutError = listener;
      },
    },
    stderr: {
      onError: (listener) => {
        stderrError = listener;
      },
      resume: () => {
        stderrResumed = true;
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
    signals,
    endedLength: () => endedLength,
    streamErrorsDelivered: () => streamErrorsDelivered,
    stderrResumed: () => stderrResumed,
  };
};

const delay = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

const expectFailureCode = (
  exit: Exit.Exit<SecretExecResult, SecretExecError>,
  code: SecretExecError["code"],
  hidden: string,
): void => {
  expect(Exit.isFailure(exit)).toBe(true);
  if (Exit.isFailure(exit)) {
    const error = Cause.findErrorOption(exit.cause);
    expect(Option.isSome(error)).toBe(true);
    if (Option.isSome(error)) {
      expect(error.value).toBeInstanceOf(SecretExecError);
      if (error.value instanceof SecretExecError) {
        expect(error.value.code).toBe(code);
        const leaked = hidden.length > 0 && String(error.value).includes(hidden);
        expect(leaked).toBe(false);
      }
    }
  }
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

  it("keeps the exit status for an early stdin close", async () => {
    const stdin = "benign-stdin-body";
    const runCode = (code: string): Promise<readonly StopSignal[]> => {
      const child = scriptedChild({
        stdinCode: code,
        closeOn: "end",
        stdoutChunk: null,
        emitStreamErrors: false,
        onEnded: () => {
          return;
        },
      });
      return Effect.runPromise(
        runSecretProcess(
          { command: "helper", args: [], stdin, timeoutMs: 5_000 },
          child.handles,
        ),
      ).then((result) => {
        expect(result.exitCode).toBe(0);
        expect(result.stdout).toBe("");
        return child.signals;
      });
    };
    const eof = runCode("EOF");
    const reset = runCode("ECONNRESET");
    const destroyed = runCode("ERR_STREAM_DESTROYED");
    const [eofSignals, resetSignals, destroyedSignals] = await Promise.all([
      eof,
      reset,
      destroyed,
    ]);
    expect(eofSignals.length).toBe(0);
    expect(resetSignals.length).toBe(0);
    expect(destroyedSignals.length).toBe(0);
    expect(String(eofSignals).includes(stdin)).toBe(false);
  });

  it("consumes stdout and stderr errors", async () => {
    const child = scriptedChild({
      stdinCode: null,
      closeOn: "end",
      stdoutChunk: null,
      emitStreamErrors: true,
      onEnded: () => {
        return;
      },
    });
    const result = await Effect.runPromise(
      runSecretProcess(
        { command: "helper", args: [], stdin: "", timeoutMs: 5_000 },
        child.handles,
      ),
    );
    expect(child.stderrResumed()).toBe(true);
    expect(child.streamErrorsDelivered()).toBe(2);
    expect(child.signals.length).toBe(0);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("");
  });

  it("stops a real stdin error with SIGTERM and skips SIGKILL after exit", async () => {
    const stdin = "real-stdin-error-body";
    let endedLength = 0;
    const child = scriptedChild({
      stdinCode: "EIO",
      closeOn: "SIGTERM",
      stdoutChunk: null,
      emitStreamErrors: false,
      onEnded: (length) => {
        endedLength = length;
      },
    });
    const exit = await Effect.runPromiseExit(
      runSecretProcess(
        { command: "helper", args: [], stdin, timeoutMs: 5_000 },
        child.handles,
      ),
    );
    await delay(SECRET_KILL_GRACE_MS + 50);
    expect(endedLength).toBe(stdin.length);
    expect(child.signals).toEqual(["SIGTERM"]);
    expectFailureCode(exit, "spawn-failed", stdin);
  });

  it("escalates to SIGKILL when a stopped command ignores SIGTERM", async () => {
    const child = scriptedChild({
      stdinCode: "EIO",
      closeOn: "SIGKILL",
      stdoutChunk: null,
      emitStreamErrors: false,
      onEnded: () => {
        return;
      },
    });
    const exit = await Effect.runPromiseExit(
      runSecretProcess(
        { command: "helper", args: [], stdin: "ignored-sigterm-body", timeoutMs: 5_000 },
        child.handles,
      ),
    );
    await delay(SECRET_KILL_GRACE_MS + 50);
    expect(child.signals).toEqual(["SIGTERM", "SIGKILL"]);
    expectFailureCode(exit, "spawn-failed", "ignored-sigterm-body");
  });

  it("escalates a timeout to SIGKILL and clears that timer on exit", async () => {
    const child = scriptedChild({
      stdinCode: null,
      closeOn: "SIGKILL",
      stdoutChunk: null,
      emitStreamErrors: false,
      onEnded: () => {
        return;
      },
    });
    const exit = await Effect.runPromiseExit(
      runSecretProcess(
        { command: "helper", args: [], stdin: "", timeoutMs: 30 },
        child.handles,
      ),
    );
    await delay(SECRET_KILL_GRACE_MS + 50);
    expect(child.signals).toEqual(["SIGTERM", "SIGKILL"]);
    expectFailureCode(exit, "timeout", "");
  });

  it("stops an oversize stdout with SIGTERM and does not escalate after exit", async () => {
    const child = scriptedChild({
      stdinCode: null,
      closeOn: "SIGTERM",
      stdoutChunk: "y".repeat(32),
      emitStreamErrors: false,
      onEnded: () => {
        return;
      },
    });
    const exit = await Effect.runPromiseExit(
      runSecretProcess(
        { command: "helper", args: [], stdin: "", timeoutMs: 5_000, maxBytes: 4 },
        child.handles,
      ),
    );
    await delay(SECRET_KILL_GRACE_MS + 50);
    expect(child.signals).toEqual(["SIGTERM"]);
    expectFailureCode(exit, "too-large", "y");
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
