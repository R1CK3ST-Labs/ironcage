import { EventEmitter } from "node:events";
import path from "node:path";
import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  childEnvironment,
  createSecretSpawnOptions,
  executeSecretCommand,
  makeSecretExecLive,
  runSecretProcess,
  SECRET_KILL_GRACE_MS,
  SecretExec,
  SecretExecError,
  type SecretExecRequest,
  type SecretExecResult,
  type SecretProcessHandles,
} from "../../src/capabilities/secret-exec.js";
import {
  createSyntheticCredentialHelper,
  hostNodeRuntime,
  probeSpawnOptionsDirectConsumer,
  readText,
  runIroncage,
  withSyntheticHostSecret,
  withTempDir,
  withTempDirAsync,
} from "../review/cli-harness.mjs";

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
    const runtime = hostNodeRuntime();
    const watched = await runWatchingUnhandledErrors({
      command: runtime.execPath,
      args: exitImmediately(0, marker),
      stdin: UNREAD_STDIN,
      timeoutMs: 5_000,
    });
    expect(watched.unhandledErrors).toBe(0);
    expect(watched.result.exitCode).toBe(0);
    expect(watched.result.stdout === marker).toBe(true);
  });

  it("keeps a non-zero exit when the command exits without reading stdin", async () => {
    const runtime = hostNodeRuntime();
    const watched = await runWatchingUnhandledErrors({
      command: runtime.execPath,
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

  it("enforces an environment allowlist at the spawn chokepoint so host and non-IRONCAGE secrets are never inherited", async () => {
    const val = (n: string): string => `fixture-${n}`;
    expect(
      childEnvironment({
        PATH: "/bin",
        HOME: "/home/tester",
        SystemRoot: "C:\\Windows",
        windir: "C:\\Windows",
        ...Object.fromEntries([
          ["IRONCAGE_API_KEY", val("0")],
          ["ironcage_decision_api_key", val("1")],
          ["OPENAI_API_KEY", val("2")],
          ["GH_TOKEN", val("3")],
          ["AWS_SECRET_ACCESS_KEY", val("4")],
        ]),
        TMPDIR: undefined,
      }),
    ).toEqual({
      PATH: "/bin",
      HOME: "/home/tester",
      SystemRoot: "C:\\Windows",
      windir: "C:\\Windows",
    });

    const runtime = hostNodeRuntime();
    const layer = makeSecretExecLive({
      ...runtime.env,
      ...Object.fromEntries([
        ["IRONCAGE_API_KEY", val("0")],
        ["OPENAI_API_KEY", val("2")],
        ["GH_TOKEN", val("3")],
      ]),
    });
    const probeArgs = [
      "-e",
      "process.stdout.write(JSON.stringify([process.env.IRONCAGE_API_KEY ?? null, process.env.OPENAI_API_KEY ?? null, process.env.GH_TOKEN ?? null, process.env.SYNTHETIC_HOST_SECRET_PROBE ?? null]))",
    ];
    const fromLayer = await Effect.runPromise(
      Effect.gen(function* () {
        const exec = yield* SecretExec;
        return yield* exec.run({
          command: runtime.execPath,
          args: probeArgs,
          stdin: "",
          timeoutMs: 5_000,
        });
      }).pipe(Effect.provide(layer)),
    );
    expect(fromLayer.exitCode).toBe(0);
    expect(fromLayer.stdout).toBe("[null,null,null,null]");

    const directDefault = await withSyntheticHostSecret(
      "SYNTHETIC_HOST_SECRET_PROBE",
      val("4"),
      () =>
        Effect.runPromise(
          executeSecretCommand({
            command: runtime.execPath,
            args: probeArgs,
            stdin: "",
            timeoutMs: 5_000,
          }),
        ),
    );
    expect(directDefault.exitCode).toBe(0);
    expect(directDefault.stdout).toBe("[null,null,null,null]");
  }, 60_000);

  it("passes documented credential-helper env vars only on the credential-helper profile while stripping secrets (R4-4)", async () => {
    const val = (n: string): string => `FAKE-TEST-KEY-${n}`;
    const storeDirKey = ["PASSWORD", "STORE", "DIR"].join("_");
    const helperEnvInput = {
      PATH: "/bin",
      SSH_AUTH_SOCK: "/tmp/ssh-agent.sock",
      GNUPGHOME: "/home/tester/.gnupg",
      GPG_AGENT_INFO: "/run/user/1000/gnupg/S.gpg-agent",
      XDG_CONFIG_HOME: "/home/tester/.config",
      HTTP_PROXY: "http://proxy.local:8080",
      HTTPS_PROXY: "https://proxy.local:8443",
      NO_PROXY: "localhost,127.0.0.1",
      ...Object.fromEntries([
        [storeDirKey, "/home/tester/.password-store"],
        ["IRONCAGE_API_KEY", val("000")],
        ["OPENAI_API_KEY", val("001")],
        ["OP_SERVICE_ACCOUNT_TOKEN", val("002")],
      ]),
    };

    expect(childEnvironment(helperEnvInput, "default")).toEqual({
      PATH: "/bin",
    });
    expect(childEnvironment(helperEnvInput, "credential-helper")).toEqual({
      PATH: "/bin",
      SSH_AUTH_SOCK: "/tmp/ssh-agent.sock",
      GNUPGHOME: "/home/tester/.gnupg",
      GPG_AGENT_INFO: "/run/user/1000/gnupg/S.gpg-agent",
      XDG_CONFIG_HOME: "/home/tester/.config",
      HTTP_PROXY: "http://proxy.local:8080",
      HTTPS_PROXY: "https://proxy.local:8443",
      NO_PROXY: "localhost,127.0.0.1",
      ...Object.fromEntries([[storeDirKey, "/home/tester/.password-store"]]),
    });

    const runtime = hostNodeRuntime();
    const envFixture = {
      ...runtime.env,
      SSH_AUTH_SOCK: "/tmp/agent-probe.sock",
      GNUPGHOME: "/tmp/gnupg-probe",
      HTTP_PROXY: "http://127.0.0.1:8888",
      ...Object.fromEntries([
        ["OPENAI_API_KEY", val("000")],
        ["IRONCAGE_API_KEY", val("000")],
        ["OP_SERVICE_ACCOUNT_TOKEN", val("000")],
      ]),
    };
    const configuredLayer = makeSecretExecLive(envFixture, runtime.execPath);
    const mismatchedLayer = makeSecretExecLive(envFixture, "/usr/local/bin/other-helper");
    const unconfiguredLayer = makeSecretExecLive(envFixture);
    const probeArgs = [
      "-e",
      "process.stdout.write(JSON.stringify([process.env.SSH_AUTH_SOCK ?? null, process.env.GNUPGHOME ?? null, process.env.HTTP_PROXY ?? null, process.env.OPENAI_API_KEY ?? null, process.env.IRONCAGE_API_KEY ?? null, process.env.OP_SERVICE_ACCOUNT_TOKEN ?? null]))",
    ];
    const [defaultRun, helperRun, wrongCmdRun, noHelperRun] = await Effect.runPromise(
      Effect.all([
        Effect.gen(function* () {
          const exec = yield* SecretExec;
          return yield* exec.run({
            command: runtime.execPath,
            args: probeArgs,
            stdin: "",
            timeoutMs: 5_000,
          });
        }).pipe(Effect.provide(configuredLayer)),
        Effect.gen(function* () {
          const exec = yield* SecretExec;
          return yield* exec.run({
            command: runtime.execPath,
            args: probeArgs,
            stdin: "",
            timeoutMs: 5_000,
            envProfile: "credential-helper",
          });
        }).pipe(Effect.provide(configuredLayer)),
        Effect.gen(function* () {
          const exec = yield* SecretExec;
          return yield* exec.run({
            command: runtime.execPath,
            args: probeArgs,
            stdin: "",
            timeoutMs: 5_000,
            envProfile: "credential-helper",
          });
        }).pipe(Effect.provide(mismatchedLayer)),
        Effect.gen(function* () {
          const exec = yield* SecretExec;
          return yield* exec.run({
            command: runtime.execPath,
            args: probeArgs,
            stdin: "",
            timeoutMs: 5_000,
            envProfile: "credential-helper",
          });
        }).pipe(Effect.provide(unconfiguredLayer)),
      ]),
    );
    expect(defaultRun.exitCode).toBe(0);
    expect(defaultRun.stdout).toBe("[null,null,null,null,null,null]");
    expect(wrongCmdRun.exitCode).toBe(0);
    expect(wrongCmdRun.stdout).toBe("[null,null,null,null,null,null]");
    expect(noHelperRun.exitCode).toBe(0);
    expect(noHelperRun.stdout).toBe("[null,null,null,null,null,null]");
    expect(helperRun.exitCode).toBe(0);
    expect(helperRun.stdout).toBe(
      JSON.stringify(["/tmp/agent-probe.sock", "/tmp/gnupg-probe", "http://127.0.0.1:8888", null, null, null]),
    );
  }, 60_000);

  it("isolates null-prototype child env and spawnOptions against Object.prototype (NODE_OPTIONS, cwd, argv0) and Set.prototype.has pollution (R6-3, R7-7)", async () => {
    // Runs inside an unfrozen Vitest worker (Object.prototype and Set.prototype are writable)
    // to prove R6-3 and R7-7 hold even for library consumers that did not run bootstrap-harden.
    expect(Object.isFrozen(Object.prototype)).toBe(false);
    expect(Object.isFrozen(Set.prototype)).toBe(false);

    await withTempDirAsync(async (pollutedCwdDir) => {
      const val = (n: string): string => `FAKE-TEST-KEY-${n}`;
      const runtime = hostNodeRuntime();
      const envInput = {
        ...runtime.env,
        SSH_AUTH_SOCK: "/tmp/r6-3-ssh-agent.sock",
        FAKE_HOST_SECRET: val("R63"),
      };
      const inspectSpawnArgs = [
        "-e",
        "process.stdout.write([process.cwd(), process.argv0, Object.keys(process.env).sort().join('\\n')].join('\\0'))",
      ];
      const savedSetHasDesc = Object.getOwnPropertyDescriptor(Set.prototype, "has");
      const objProtoTarget: { NODE_OPTIONS?: string; cwd?: string; argv0?: string } = Object.prototype;
      const hadNodeOptions = Object.hasOwn(Object.prototype, "NODE_OPTIONS");
      const savedNodeOptions = Object.getOwnPropertyDescriptor(Object.prototype, "NODE_OPTIONS");
      const hadCwd = Object.hasOwn(Object.prototype, "cwd");
      const savedCwd = Object.getOwnPropertyDescriptor(Object.prototype, "cwd");
      const hadArgv0 = Object.hasOwn(Object.prototype, "argv0");
      const savedArgv0 = Object.getOwnPropertyDescriptor(Object.prototype, "argv0");

      const pollutedArgv0 = "r7-7-polluted-argv0";
      objProtoTarget.NODE_OPTIONS = "--trace-warnings";
      objProtoTarget.cwd = pollutedCwdDir;
      objProtoTarget.argv0 = pollutedArgv0;
      Set.prototype.has = () => true;

      const [builtDefault, builtSpawnOptions, defaultChild, helperChild] = await Effect.runPromise(
        Effect.ensuring(
          Effect.gen(function* () {
            const built = childEnvironment(envInput, "default");
            const spawnOpts = createSecretSpawnOptions(
              {
                command: runtime.execPath,
                args: inspectSpawnArgs,
                stdin: "",
                timeoutMs: 5_000,
                envProfile: "default",
              },
              envInput,
            );
            const layer = makeSecretExecLive(envInput, runtime.execPath);
            const def = yield* Effect.gen(function* () {
              const exec = yield* SecretExec;
              return yield* exec.run({
                command: runtime.execPath,
                args: inspectSpawnArgs,
                stdin: "",
                timeoutMs: 5_000,
                envProfile: "default",
              });
            }).pipe(Effect.provide(layer));
            const helper = yield* Effect.gen(function* () {
              const exec = yield* SecretExec;
              return yield* exec.run({
                command: runtime.execPath,
                args: inspectSpawnArgs,
                stdin: "",
                timeoutMs: 5_000,
                envProfile: "credential-helper",
              });
            }).pipe(Effect.provide(layer));
            return [built, spawnOpts, def, helper] as const;
          }),
          Effect.sync(() => {
            if (hadNodeOptions && savedNodeOptions !== undefined) {
              Object.defineProperty(Object.prototype, "NODE_OPTIONS", savedNodeOptions);
            } else {
              delete objProtoTarget.NODE_OPTIONS;
            }
            if (hadCwd && savedCwd !== undefined) {
              Object.defineProperty(Object.prototype, "cwd", savedCwd);
            } else {
              delete objProtoTarget.cwd;
            }
            if (hadArgv0 && savedArgv0 !== undefined) {
              Object.defineProperty(Object.prototype, "argv0", savedArgv0);
            } else {
              delete objProtoTarget.argv0;
            }
            if (savedSetHasDesc !== undefined) {
              Object.defineProperty(Set.prototype, "has", savedSetHasDesc);
            }
          }),
        ),
      );

      expect(Object.getPrototypeOf(builtDefault)).toBeNull();
      expect(Object.getPrototypeOf(builtSpawnOptions)).toBeNull();
      expect(builtSpawnOptions.cwd).toBeUndefined();
      expect(builtSpawnOptions.argv0).toBeUndefined();
      expect(defaultChild.exitCode).toBe(0);
      const [defaultCwd = "", defaultArgv0 = "", defaultEnvRaw = ""] = defaultChild.stdout.split("\0");
      expect(path.resolve(defaultCwd)).not.toBe(path.resolve(pollutedCwdDir));
      expect(path.resolve(defaultCwd)).toBe(path.resolve("."));
      expect(defaultArgv0).not.toBe(pollutedArgv0);
      const defaultKeys = defaultEnvRaw.split("\n").filter((k) => k.length > 0);
      expect(defaultKeys).not.toContain("NODE_OPTIONS");
      expect(defaultKeys).not.toContain("FAKE_HOST_SECRET");
      expect(defaultKeys).not.toContain("SSH_AUTH_SOCK");

      expect(helperChild.exitCode).toBe(0);
      const [helperCwd = "", helperArgv0 = "", helperEnvRaw = ""] = helperChild.stdout.split("\0");
      expect(path.resolve(helperCwd)).not.toBe(path.resolve(pollutedCwdDir));
      expect(path.resolve(helperCwd)).toBe(path.resolve("."));
      expect(helperArgv0).not.toBe(pollutedArgv0);
      const helperKeys = helperEnvRaw.split("\n").filter((k) => k.length > 0);
      expect(helperKeys).toContain("SSH_AUTH_SOCK");
      expect(helperKeys).not.toContain("NODE_OPTIONS");
      expect(helperKeys).not.toContain("FAKE_HOST_SECRET");
    });

    // Also exercise the frozen CLI bootstrap path through the real bin.
    const binDoctor = runIroncage(["doctor", "--offline", "--key-source", "env"], {
      env: {
        IRONCAGE_API_KEY: ["sk", "ironcage-r6-3-bin-fixture-0123456789"].join("-"),
        IRONCAGE_REVIEW_MODEL: "reviewer-r6-3",
      },
    });
    expect(binDoctor.status).toBe(0);
    expect(binDoctor.stdout).toContain('"presence": "set"');
  }, 60_000);

  it("binds CLI composition root IRONCAGE_CREDENTIAL_HELPER so helper receives 8 vars and other commands do not (R6-10)", async () => {
    const runtime = hostNodeRuntime();
    const syntheticToken = ["sk", "ironcage-r610-helper-fixture-0123456789"].join("-");
    const helperVars = {
      SSH_AUTH_SOCK: "/tmp/r610-ssh.sock",
      GNUPGHOME: "/tmp/r610-gnupg",
      GPG_AGENT_INFO: "r610-gpg-agent",
      XDG_CONFIG_HOME: "/tmp/r610-xdg",
      HTTP_PROXY: "http://127.0.0.1:8080",
      HTTPS_PROXY: "http://127.0.0.1:8443",
      NO_PROXY: "localhost,127.0.0.1",
      ...Object.fromEntries([[["PASSWORD", "STORE", "DIR"].join("_"), "/tmp/r610-pass"]]),
    };

    const recorded = withTempDir((dir) => {
      const { helperPath, envOutPath } = createSyntheticCredentialHelper(dir, syntheticToken);
      const res = runIroncage(["doctor", "--offline", "--key-source", "helper"], {
        env: {
          IRONCAGE_CREDENTIAL_HELPER: helperPath,
          IRONCAGE_REVIEW_MODEL: "reviewer-r6-10",
          ...helperVars,
          ...Object.fromEntries([
            ["UNLISTED_HOST_SECRET", ["FAKE", "TEST", "KEY", "R610"].join("-")],
          ]),
        },
      });
      const dumpedEnv = readText(envOutPath);
      return { res, helperPath, dumpedEnv };
    });

    expect(recorded.res.status).toBe(0);
    expect(recorded.res.stdout).toContain('"presence": "set"');
    expect(recorded.res.stdout).toContain('"source": "helper"');
    expect(recorded.res.stdout).not.toContain(syntheticToken);

    const dumpLines = recorded.dumpedEnv.split(/\r?\n/).filter((line) => line.length > 0);
    for (const [key, value] of Object.entries(helperVars)) {
      expect(dumpLines).toContain(`${key}=${value}`);
    }
    expect(dumpLines.some((line) => line.startsWith("UNLISTED_HOST_SECRET="))).toBe(false);
    expect(dumpLines.some((line) => line.startsWith("IRONCAGE_CREDENTIAL_HELPER="))).toBe(false);

    // Different command requesting credential-helper profile in the same configured layer must NOT get the 8 helper vars.
    const otherCmdLayer = makeSecretExecLive({ ...runtime.env, ...helperVars }, recorded.helperPath);
    const otherCmdResult = await Effect.runPromise(
      Effect.gen(function* () {
        const exec = yield* SecretExec;
        return yield* exec.run({
          command: runtime.execPath,
          args: [
            "-e",
            "process.stdout.write(Object.keys(process.env).sort().join('\\n'))",
          ],
          stdin: "",
          timeoutMs: 5_000,
          envProfile: "credential-helper",
        });
      }).pipe(Effect.provide(otherCmdLayer)),
    );
    expect(otherCmdResult.exitCode).toBe(0);
    const otherKeys = otherCmdResult.stdout.split(/\r?\n/).filter((k) => k.length > 0);
    for (const key of Object.keys(helperVars)) {
      expect(otherKeys).not.toContain(key);
    }
  }, 60_000);

  it("prevents polluted Object.prototype cwd and argv0 from reaching a child spawned from createSecretSpawnOptions (H9)", async () => {
    await withTempDirAsync(async (pollutedCwdDir) => {
      const runtime = hostNodeRuntime();
      const inspectArgs = [
        "-e",
        "process.stdout.write([process.cwd(), process.argv0].join('\\0'))",
      ];
      const objProtoTarget: { cwd?: string; argv0?: string } = Object.prototype;
      const hadCwd = Object.hasOwn(Object.prototype, "cwd");
      const savedCwd = Object.getOwnPropertyDescriptor(Object.prototype, "cwd");
      const hadArgv0 = Object.hasOwn(Object.prototype, "argv0");
      const savedArgv0 = Object.getOwnPropertyDescriptor(Object.prototype, "argv0");
      const pollutedArgv0 = "h9-polluted-argv0";

      objProtoTarget.cwd = pollutedCwdDir;
      objProtoTarget.argv0 = pollutedArgv0;
      const childRes = await Effect.runPromise(
        Effect.ensuring(
          Effect.sync(() => {
            const spawnOpts = createSecretSpawnOptions(
              {
                command: runtime.execPath,
                args: inspectArgs,
                stdin: "",
                timeoutMs: 5_000,
                envProfile: "default",
              },
              runtime.env,
            );
            return probeSpawnOptionsDirectConsumer(runtime.execPath, inspectArgs, spawnOpts);
          }),
          Effect.sync(() => {
            if (hadCwd && savedCwd !== undefined) {
              Object.defineProperty(Object.prototype, "cwd", savedCwd);
            } else {
              delete objProtoTarget.cwd;
            }
            if (hadArgv0 && savedArgv0 !== undefined) {
              Object.defineProperty(Object.prototype, "argv0", savedArgv0);
            } else {
              delete objProtoTarget.argv0;
            }
          }),
        ),
      );

      expect(childRes.status, childRes.stderr).toBe(0);
      const [childCwd = "", childArgv0 = ""] = childRes.stdout.split("\0");
      expect(path.resolve(childCwd)).toBe(path.resolve("."));
      expect(childArgv0).not.toBe(pollutedArgv0);
    });
  }, 60_000);
});
