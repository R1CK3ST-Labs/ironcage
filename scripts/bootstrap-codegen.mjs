import { spawn } from "node:child_process";
import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CODEGEN_FLAG = "--disallow-code-generation-from-strings";
export const REEXEC_GUARD_ENV = "IRONCAGE_CODEGEN_REEXEC";

export let isReexecChildRunning = false;

const normalizeEntryPath = (filePath) => {
  try {
    return realpathSync(filePath);
  } catch {
    return path.resolve(filePath);
  }
};

const ALLOWED_CLI_ENTRY_PATHS = Object.freeze([
  normalizeEntryPath(fileURLToPath(new URL("./ironcage.mjs", import.meta.url))),
  normalizeEntryPath(fileURLToPath(new URL("./ironcage-cli-main.mjs", import.meta.url))),
]);

export const isAllowedCliEntryArgv1 = (argv1) => {
  if (typeof argv1 !== "string" || argv1.length === 0) {
    return false;
  }
  return ALLOWED_CLI_ENTRY_PATHS.includes(normalizeEntryPath(argv1));
};

const FORWARDED_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"];
const CANONICAL_CODEGEN_NAME = "disallow-code-generation-from-strings";

const parseCodegenOption = (rawFlag) => {
  if (typeof rawFlag !== "string") {
    return null;
  }
  const trimmed = rawFlag.trim().replace(/^["']|["']$/g, "");
  if (!trimmed.startsWith("--")) {
    return null;
  }
  const eqIdx = trimmed.indexOf("=");
  const rawName = eqIdx === -1 ? trimmed.slice(2) : trimmed.slice(2, eqIdx);
  const rawVal = eqIdx === -1 ? null : trimmed.slice(eqIdx + 1).trim().toLowerCase();
  const normalizedName = rawName.toLowerCase().replaceAll("_", "-");
  if (normalizedName === CANONICAL_CODEGEN_NAME) {
    const isNegated = rawVal === "false" || rawVal === "0";
    return { isCodegenOption: true, isNegated };
  }
  if (
    normalizedName === `no-${CANONICAL_CODEGEN_NAME}` ||
    normalizedName === `no${CANONICAL_CODEGEN_NAME}`
  ) {
    const isNegated = rawVal !== "false" && rawVal !== "0";
    return { isCodegenOption: true, isNegated };
  }
  return null;
};

export const isNegatedCodegenFlag = (flag) => parseCodegenOption(flag)?.isNegated === true;

export const stripCodegenFlags = (execArgv) =>
  (Array.isArray(execArgv) ? execArgv : []).filter((arg) => parseCodegenOption(arg) === null);

export const hasNegatedCodegenInNodeOptions = (nodeOptions) => {
  if (typeof nodeOptions !== "string" || nodeOptions.trim().length === 0) {
    return false;
  }
  return nodeOptions
    .trim()
    .split(/\s+/)
    .some((token) => isNegatedCodegenFlag(token));
};

export const isEvalBlockedByBehavior = () => {
  try {
    const fnCtor = (() => {}).constructor;
    fnCtor("return 1");
    return false;
  } catch (error) {
    return error instanceof EvalError;
  }
};

const mapSignalForPlatform = (signal, platform) =>
  platform === "win32" && (signal === "SIGHUP" || signal === "SIGBREAK") ? "SIGTERM" : signal;

const forwardSignalToChild = (child, rawSignal, platform) => {
  if (typeof child?.kill !== "function") {
    return;
  }
  const mapped = mapSignalForPlatform(rawSignal, platform);
  const candidates =
    mapped === "SIGTERM" ? ["SIGTERM", "SIGKILL"] : [mapped, "SIGTERM", "SIGKILL"];
  for (const candidate of candidates) {
    try {
      child.kill(candidate);
      return;
    } catch {
      // Ignore unsupported signal errors (e.g. UV_ENOSYS on win32) and fall back
    }
  }
};

export const runCodegenBootstrap = (deps = {}) => {
  const proc = deps.proc ?? process;
  const argv1 = Array.isArray(proc.argv) ? proc.argv[1] : undefined;
  if (deps.allowNonEntry !== true && !isAllowedCliEntryArgv1(argv1)) {
    return { reexeced: false, child: null };
  }
  const spawnFn = deps.spawnFn ?? spawn;
  const verifyEvalBlocked = deps.verifyEvalBlocked ?? isEvalBlockedByBehavior;
  const execArgv = Array.isArray(proc.execArgv) ? proc.execArgv : [];
  const env = proc.env ?? {};

  if (hasNegatedCodegenInNodeOptions(env.NODE_OPTIONS)) {
    proc.stderr.write(
      `ironcage: NODE_OPTIONS contains negated codegen flag; refusing to run without ${CODEGEN_FLAG}\n`,
    );
    proc.exit(1);
    return { reexeced: false, child: null };
  }

  const hasNegatedInArgv = execArgv.some(isNegatedCodegenFlag);
  const evalBlocked = verifyEvalBlocked();
  if (execArgv.includes(CODEGEN_FLAG) && !hasNegatedInArgv && evalBlocked) {
    delete env[REEXEC_GUARD_ENV];
    return { reexeced: false, child: null };
  }

  if (env[REEXEC_GUARD_ENV] === "1") {
    const reason =
      execArgv.includes(CODEGEN_FLAG) && !hasNegatedInArgv
        ? "codegen guard check failed in child"
        : "re-exec loop detected";
    proc.stderr.write(
      `ironcage: ${reason}; refusing to run without ${CODEGEN_FLAG}\n`,
    );
    proc.exit(1);
    return { reexeced: false, child: null };
  }

  if (proc === process) {
    isReexecChildRunning = true;
  }

  const signals =
    proc.platform === "win32"
      ? [...FORWARDED_SIGNALS, "SIGBREAK"]
      : [...FORWARDED_SIGNALS, "SIGQUIT"];
  const nextEnv = { ...env, [REEXEC_GUARD_ENV]: "1" };
  const cleanedExecArgv = stripCodegenFlags(execArgv);
  const child = spawnFn(
    deps.execPath ?? proc.execPath,
    [...cleanedExecArgv, CODEGEN_FLAG, ...(Array.isArray(proc.argv) ? proc.argv.slice(1) : [])],
    {
      stdio: deps.stdio ?? "inherit",
      shell: false,
      env: nextEnv,
    },
  );

  const listeners = new Map();
  const cleanup = () => {
    for (const [sig, handler] of listeners) {
      proc.removeListener(sig, handler);
    }
    listeners.clear();
  };

  for (const sig of signals) {
    const handler = () => {
      forwardSignalToChild(child, sig, proc.platform);
    };
    listeners.set(sig, handler);
    proc.on(sig, handler);
  }

  child.once("error", () => {
    cleanup();
    proc.stderr.write(`ironcage: failed to re-exec with ${CODEGEN_FLAG}\n`);
    proc.exit(1);
  });

  child.once("exit", (code, signal) => {
    cleanup();
    if (signal !== null && signal !== undefined) {
      if (typeof proc.kill === "function") {
        const mapped = mapSignalForPlatform(signal, proc.platform);
        try {
          proc.kill(proc.pid, mapped);
        } catch {
          try {
            proc.kill(proc.pid, "SIGTERM");
          } catch {
            // Ignore if self-signaling fails (e.g. UV_ENOSYS on win32)
          }
        }
      }
      proc.exit(1);
      return;
    }
    proc.exit(code ?? 1);
  });

  return { reexeced: true, child };
};

if (isAllowedCliEntryArgv1(process.argv[1])) {
  runCodegenBootstrap();
}
