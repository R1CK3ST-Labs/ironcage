import { spawn } from "node:child_process";
import { Context, Data, Effect, Layer } from "effect";
import { freezeErrorClass, freezeServiceTag } from "../shared/type-guards.js";

export const DEFAULT_MAX_SECRET_BYTES = 4_096;

/** How long a stopped command may take to exit before SIGKILL. */
export const SECRET_KILL_GRACE_MS = 200;

/**
 * Run a credential command without a shell.
 *
 * stdout is returned only when the process exits 0. stderr is discarded so a
 * helper that echoes the secret cannot leave it in an error string. The error
 * channel carries a code and never the command output. Stdin errors from an
 * early close (EPIPE, EOF, ECONNRESET, ERR_STREAM_DESTROYED) are ignored and
 * the exit status is still the result. Any other stdin error stops the
 * command and fails closed. A stop sends SIGTERM, then SIGKILL if the
 * command has not exited. The escalation timer does not keep the process
 * alive, and it is cleared on exit. Stdout and stderr errors are discarded.
 * Stdin and stdout are not logged.
 */
export class SecretExecError extends Data.TaggedError("SecretExecError")<{
  readonly code: "spawn-failed" | "timeout" | "too-large";
}> {}
freezeErrorClass(SecretExecError);

export type SecretExecEnvProfile = "default" | "credential-helper";

export interface SecretExecRequest {
  readonly command: string;
  readonly args: readonly string[];
  readonly stdin: string;
  readonly timeoutMs: number;
  readonly maxBytes?: number;
  readonly envProfile?: SecretExecEnvProfile;
}

export interface SecretExecResult {
  readonly exitCode: number;
  readonly stdout: string;
}

export interface SecretExecService {
  readonly run: (
    request: SecretExecRequest,
  ) => Effect.Effect<SecretExecResult, SecretExecError>;
}

export class SecretExec extends Context.Service<SecretExec, SecretExecService>()(
  "ironcage/SecretExec",
) {}
freezeServiceTag(SecretExec);

const bytesOf = (chunk: Buffer | string): Buffer =>
  typeof chunk === "string" ? Buffer.from(chunk) : chunk;

type StopSignal = "SIGTERM" | "SIGKILL";

const errnoCode = (error: unknown): string => {
  if (typeof error !== "object" || error === null || !("code" in error)) {
    return "";
  }
  const code = error.code;
  return typeof code === "string" ? code : "";
};

/** The child closed stdin. The code is enough; the message is not read. */
const isBenignStdinClose = (error: unknown): boolean => {
  const code = errnoCode(error);
  return (
    code === "EPIPE" ||
    code === "EOF" ||
    code === "ECONNRESET" ||
    code === "ERR_STREAM_DESTROYED"
  );
};

const ignoreStreamError = (_error: unknown): void => {
  return;
};

/** The child-process surface the capture loop reads and stops. */
export interface SecretProcessHandles {
  readonly kill: (signal: StopSignal) => boolean;
  readonly stdin: {
    readonly on: (event: "error", listener: (error: unknown) => void) => void;
    readonly end: (chunk: string) => void;
  };
  readonly stdout: {
    readonly onData: (listener: (chunk: Buffer | string) => void) => void;
    readonly onError: (listener: (error: unknown) => void) => void;
  };
  readonly stderr: {
    readonly onError: (listener: (error: unknown) => void) => void;
    readonly resume: () => void;
  };
  readonly onError: (listener: (error: unknown) => void) => void;
  readonly onClose: (listener: (code: number | null) => void) => void;
}

const defineOwn = (target: object, key: string, value: string): void => {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
};

const makeNullProtoStringRecord = (): Record<string, string> => {
  const record: Record<string, string> = {};
  Object.setPrototypeOf(record, null);
  return record;
};

const makeAllowLookup = (keys: readonly string[]): Readonly<Record<string, true>> => {
  const table: Record<string, true> = {};
  Object.setPrototypeOf(table, null);
  for (const key of keys) {
    Object.defineProperty(table, key, {
      value: true,
      writable: false,
      enumerable: true,
      configurable: false,
    });
  }
  return Object.freeze(table);
};

const ALLOWED_CHILD_ENV_TABLE = makeAllowLookup([
  "path",
  "home",
  "user",
  "logname",
  "lang",
  "lc_all",
  "lc_ctype",
  "tmpdir",
  "tmp",
  "temp",
  "systemroot",
  "systemdrive",
  "windir",
  "userprofile",
  "appdata",
  "localappdata",
  "pathext",
  "comspec",
  "dbus_session_bus_address",
  "xdg_runtime_dir",
  "__cf_user_text_encoding",
  "securitysessionid",
]);

const HELPER_EXTRA_ENV_TABLE = makeAllowLookup([
  "ssh_auth_sock",
  "gnupghome",
  "gpg_agent_info",
  "password_store_dir",
  "xdg_config_home",
  "http_proxy",
  "https_proxy",
  "no_proxy",
]);

export interface SecretSpawnOptions {
  readonly shell: false;
  readonly windowsHide: true;
  readonly stdio: ["pipe", "pipe", "pipe"];
  readonly env: Record<string, string>;
  readonly cwd?: string;
  readonly argv0?: string;
}

export const createSecretSpawnOptions = (
  request: SecretExecRequest,
  env?: Readonly<Record<string, string | undefined>>,
): SecretSpawnOptions => {
  const stdioPipes: ["pipe", "pipe", "pipe"] = ["pipe", "pipe", "pipe"];
  const spawnOptions: SecretSpawnOptions = {
    shell: false,
    windowsHide: true,
    stdio: stdioPipes,
    env: childEnvironment(
      env ?? makeNullProtoStringRecord(),
      request.envProfile ?? "default",
    ),
  };
  Object.setPrototypeOf(spawnOptions, null);
  return spawnOptions;
};

const startLiveProcess = (
  request: SecretExecRequest,
  env?: Readonly<Record<string, string | undefined>>,
): SecretProcessHandles => {
  const spawnOptions = createSecretSpawnOptions(request, env);
  const child = spawn(request.command, request.args, spawnOptions);
  return {
    kill: (signal) => child.kill(signal),
    stdin: {
      on: (event, listener) => {
        child.stdin.on(event, listener);
      },
      end: (chunk) => {
        child.stdin.end(chunk);
      },
    },
    stdout: {
      onData: (listener) => {
        child.stdout.on("data", listener);
      },
      onError: (listener) => {
        child.stdout.on("error", listener);
      },
    },
    stderr: {
      onError: (listener) => {
        child.stderr.on("error", listener);
      },
      resume: () => {
        child.stderr.resume();
      },
    },
    onError: (listener) => {
      child.on("error", listener);
    },
    onClose: (listener) => {
      child.on("close", (code) => {
        listener(code);
      });
    },
  };
};

const captureSecretProcess = (
  request: SecretExecRequest,
  maxBytes: number,
  child: SecretProcessHandles,
): Promise<SecretExecResult> =>
  new Promise<SecretExecResult>((resolve, reject) => {
    let settled = false;
    let exited = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let killTimer: ReturnType<typeof setTimeout> | null = null;
    let chunks: Buffer[] = [];
    let size = 0;
    const clear = (): void => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };
    const clearKillTimer = (): void => {
      if (killTimer !== null) {
        clearTimeout(killTimer);
        killTimer = null;
      }
    };
    const stopChild = (): void => {
      if (exited) {
        return;
      }
      child.kill("SIGTERM");
      if (killTimer !== null) {
        return;
      }
      killTimer = setTimeout(() => {
        killTimer = null;
        if (!exited) {
          child.kill("SIGKILL");
        }
      }, SECRET_KILL_GRACE_MS);
      killTimer.unref();
    };
    const fail = (error: SecretExecError): void => {
      if (settled) {
        return;
      }
      settled = true;
      clear();
      chunks = [];
      reject(error);
    };
    const succeed = (value: SecretExecResult): void => {
      if (settled) {
        return;
      }
      settled = true;
      clear();
      resolve(value);
    };
    timer = setTimeout(() => {
      stopChild();
      fail(new SecretExecError({ code: "timeout" }));
    }, request.timeoutMs);
    child.stdout.onError(ignoreStreamError);
    child.stderr.onError(ignoreStreamError);
    child.stderr.resume();
    child.stdout.onData((chunk: Buffer | string) => {
      const bytes = bytesOf(chunk);
      size += bytes.byteLength;
      if (size > maxBytes) {
        chunks = [];
        stopChild();
        fail(new SecretExecError({ code: "too-large" }));
        return;
      }
      chunks.push(bytes);
    });
    child.onError(() => {
      fail(new SecretExecError({ code: "spawn-failed" }));
    });
    child.onClose((code: number | null) => {
      exited = true;
      clearKillTimer();
      if (code !== 0) {
        chunks = [];
        succeed({ exitCode: code ?? 1, stdout: "" });
        return;
      }
      succeed({
        exitCode: 0,
        stdout: Buffer.concat(chunks).toString("utf8"),
      });
    });
    child.stdin.on("error", (error: unknown) => {
      if (isBenignStdinClose(error)) {
        return;
      }
      stopChild();
      fail(new SecretExecError({ code: "spawn-failed" }));
    });
    child.stdin.end(request.stdin);
  });

const commandLimits = (request: SecretExecRequest): number | null => {
  const maxBytes = request.maxBytes ?? DEFAULT_MAX_SECRET_BYTES;
  if (
    request.command.length === 0 ||
    !Number.isFinite(request.timeoutMs) ||
    request.timeoutMs <= 0 ||
    !Number.isFinite(maxBytes) ||
    maxBytes <= 0
  ) {
    return null;
  }
  return maxBytes;
};

const runCaptured = (
  request: SecretExecRequest,
  open: () => SecretProcessHandles,
): Effect.Effect<SecretExecResult, SecretExecError> => {
  const maxBytes = commandLimits(request);
  if (maxBytes === null) {
    return Effect.fail(new SecretExecError({ code: "spawn-failed" }));
  }
  return Effect.tryPromise({
    try: () => captureSecretProcess(request, maxBytes, open()),
    catch: (error: unknown) =>
      error instanceof SecretExecError
        ? error
        : new SecretExecError({ code: "spawn-failed" }),
  });
};

export const childEnvironment = (
  hostEnv: Readonly<Record<string, string | undefined>>,
  profile: SecretExecEnvProfile = "default",
): Record<string, string> => {
  const allowHelperExtras = profile === "credential-helper";
  const out = makeNullProtoStringRecord();
  for (const [key, value] of Object.entries(hostEnv)) {
    if (!Object.hasOwn(hostEnv, key) || typeof value !== "string") {
      continue;
    }
    const lower = key.toLowerCase();
    if (
      Object.hasOwn(ALLOWED_CHILD_ENV_TABLE, lower) ||
      (allowHelperExtras && Object.hasOwn(HELPER_EXTRA_ENV_TABLE, lower))
    ) {
      defineOwn(out, key, value);
    }
  }
  return out;
};

export const executeSecretCommand = (
  request: SecretExecRequest,
  env?: Readonly<Record<string, string | undefined>>,
): Effect.Effect<SecretExecResult, SecretExecError> =>
  runCaptured(request, () => startLiveProcess(request, env));

/** Capture loop for a process the caller already started. */
export const runSecretProcess = (
  request: SecretExecRequest,
  child: SecretProcessHandles,
): Effect.Effect<SecretExecResult, SecretExecError> =>
  runCaptured(request, () => child);

export const makeSecretExecLive = (
  hostEnv: Readonly<Record<string, string | undefined>>,
  configuredHelperPath?: string,
): Layer.Layer<SecretExec> => {
  const defaultEnv = childEnvironment(hostEnv, "default");
  const helperEnv = childEnvironment(hostEnv, "credential-helper");
  const allowedHelper =
    typeof configuredHelperPath === "string" && configuredHelperPath.length > 0
      ? configuredHelperPath
      : null;
  return Object.freeze(
    Layer.succeed(
      SecretExec,
      Object.freeze({
        run: (request: SecretExecRequest) => {
          const useHelperEnv =
            allowedHelper !== null &&
            request.envProfile === "credential-helper" &&
            request.command === allowedHelper;
          return executeSecretCommand(
            useHelperEnv ? request : { ...request, envProfile: "default" },
            useHelperEnv ? helperEnv : defaultEnv,
          );
        },
      }),
    ),
  );
};
