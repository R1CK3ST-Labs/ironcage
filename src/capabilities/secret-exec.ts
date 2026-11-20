import { spawn } from "node:child_process";
import { Context, Data, Effect, Layer } from "effect";

export const DEFAULT_MAX_SECRET_BYTES = 4_096;

/**
 * Run a credential command without a shell.
 *
 * stdout is returned only when the process exits 0. stderr is discarded so a
 * helper that echoes the secret cannot leave it in an error string. The error
 * channel carries a code and never the command output. EPIPE on stdin means
 * the command exited without reading; it is ignored so it cannot crash the
 * process. Any other stdin error kills the command and fails closed.
 * Stdin and stdout are not logged.
 */
export class SecretExecError extends Data.TaggedError("SecretExecError")<{
  readonly code: "spawn-failed" | "timeout" | "too-large";
}> {}

export interface SecretExecRequest {
  readonly command: string;
  readonly args: readonly string[];
  readonly stdin: string;
  readonly timeoutMs: number;
  readonly maxBytes?: number;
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

const bytesOf = (chunk: Buffer | string): Buffer =>
  typeof chunk === "string" ? Buffer.from(chunk) : chunk;

/** Broken pipe from a write after the command closed stdin. The code is enough. */
const isEpipe = (error: unknown): boolean => {
  if (typeof error !== "object" || error === null || !("code" in error)) {
    return false;
  }
  return error.code === "EPIPE";
};

/** The child-process surface the capture loop reads and stops. */
export interface SecretProcessHandles {
  readonly kill: () => boolean;
  readonly stdin: {
    readonly on: (event: "error", listener: (error: unknown) => void) => void;
    readonly end: (chunk: string) => void;
  };
  readonly stdout: {
    readonly on: (
      event: "data",
      listener: (chunk: Buffer | string) => void,
    ) => void;
  };
  readonly stderr: {
    readonly resume: () => void;
  };
  readonly onError: (listener: (error: unknown) => void) => void;
  readonly onClose: (listener: (code: number | null) => void) => void;
}

const startLiveProcess = (request: SecretExecRequest): SecretProcessHandles => {
  const child = spawn(request.command, request.args, {
    shell: false,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
  return {
    kill: () => child.kill(),
    stdin: {
      on: (event, listener) => {
        child.stdin.on(event, listener);
      },
      end: (chunk) => {
        child.stdin.end(chunk);
      },
    },
    stdout: {
      on: (event, listener) => {
        child.stdout.on(event, listener);
      },
    },
    stderr: {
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
    let timer: ReturnType<typeof setTimeout> | null = null;
    const chunks: Buffer[] = [];
    let size = 0;
    const clear = (): void => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };
    const fail = (error: SecretExecError): void => {
      if (settled) {
        return;
      }
      settled = true;
      clear();
      chunks.length = 0;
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
      child.kill();
      fail(new SecretExecError({ code: "timeout" }));
    }, request.timeoutMs);
    child.stderr.resume();
    child.stdout.on("data", (chunk: Buffer | string) => {
      const bytes = bytesOf(chunk);
      size += bytes.byteLength;
      if (size > maxBytes) {
        chunks.length = 0;
        child.kill();
        fail(new SecretExecError({ code: "too-large" }));
        return;
      }
      chunks.push(bytes);
    });
    child.onError(() => {
      fail(new SecretExecError({ code: "spawn-failed" }));
    });
    child.onClose((code: number | null) => {
      if (code !== 0) {
        chunks.length = 0;
        succeed({ exitCode: code ?? 1, stdout: "" });
        return;
      }
      succeed({
        exitCode: 0,
        stdout: Buffer.concat(chunks).toString("utf8"),
      });
    });
    child.stdin.on("error", (error: unknown) => {
      if (isEpipe(error)) {
        return;
      }
      child.kill();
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

export const executeSecretCommand = (
  request: SecretExecRequest,
): Effect.Effect<SecretExecResult, SecretExecError> =>
  runCaptured(request, () => startLiveProcess(request));

/** Capture loop for a process the caller already started. */
export const runSecretProcess = (
  request: SecretExecRequest,
  child: SecretProcessHandles,
): Effect.Effect<SecretExecResult, SecretExecError> =>
  runCaptured(request, () => child);

export const SecretExecLive = Layer.succeed(SecretExec, {
  run: (request) => executeSecretCommand(request),
});
