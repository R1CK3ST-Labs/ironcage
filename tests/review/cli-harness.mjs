import { spawnSync } from "node:child_process";
import nodeConsole from "node:console";
import { chmodSync, copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Console as EffectConsole } from "effect";

const hostGlobalConsole = EffectConsole.Console.defaultValue();

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const CODEGEN_FLAG = "--disallow-code-generation-from-strings";
const ALLOWED_CLI_SCRIPTS = new Map([
  ["scripts/ironcage.mjs", path.join(repoRoot, "scripts", "ironcage.mjs")],
]);
const LOCKED_HARDEN_PRELOAD = path.join(repoRoot, "tests", "fence", "harden-preload.mjs");
const LOCKED_SINGLETON_PROBE = path.join(repoRoot, "tests", "fence", "singleton-hostile-probe.mjs");

const cleanEnv = (overrides) => {
  const base = { ...process.env };
  for (const key of Object.keys(base)) {
    if (key.startsWith("IRONCAGE_") || key === "NODE_OPTIONS") {
      delete base[key];
    }
  }
  if (overrides !== null && typeof overrides === "object" && "NODE_OPTIONS" in overrides) {
    throw new Error("cli-harness forbids setting NODE_OPTIONS in child env");
  }
  return { ...base, ...overrides };
};

const activeTempDirs = new Set();

const normalizePathForCheck = (target) => {
  const resolved = path.resolve(target);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
};

const isInsideDir = (target, base) => {
  const rel = path.relative(normalizePathForCheck(base), normalizePathForCheck(target));
  return !rel.startsWith("..") && !path.isAbsolute(rel) && rel.length > 0;
};

const isInsideOrEqualDir = (target, base) => {
  const rel = path.relative(normalizePathForCheck(base), normalizePathForCheck(target));
  return !rel.startsWith("..") && !path.isAbsolute(rel);
};

export const withTempDir = (fn) => {
  const dir = mkdtempSync(path.join(tmpdir(), "ironcage-cli-"));
  const normalized = normalizePathForCheck(dir);
  activeTempDirs.add(normalized);
  try {
    return fn(dir);
  } finally {
    activeTempDirs.delete(normalized);
    rmSync(dir, { recursive: true, force: true });
  }
};

export const withTempDirAsync = async (fn) => {
  const dir = mkdtempSync(path.join(tmpdir(), "ironcage-cli-"));
  const normalized = normalizePathForCheck(dir);
  activeTempDirs.add(normalized);
  try {
    return await fn(dir);
  } finally {
    activeTempDirs.delete(normalized);
    rmSync(dir, { recursive: true, force: true });
  }
};

export const runCliEntry = (scriptRel, args = [], options = {}) => {
  if (options !== null && typeof options === "object" && "nodeArgs" in options) {
    throw new Error("cli-harness forbids arbitrary nodeArgs; pass a named mode instead");
  }
  const resolvedScript = ALLOWED_CLI_SCRIPTS.get(scriptRel);
  if (resolvedScript === undefined) {
    throw new Error(`cli-harness refuses script outside allowlist: ${String(scriptRel)}`);
  }
  const mode = options.mode ?? "plain";
  if (mode !== "plain" && mode !== "harden-probe" && mode !== "singleton-probe") {
    throw new Error(`cli-harness refuses unknown mode: ${String(mode)}`);
  }
  const modeArgs =
    mode === "harden-probe"
      ? ["--import", pathToFileURL(LOCKED_HARDEN_PRELOAD).href]
      : mode === "singleton-probe"
        ? ["--import", pathToFileURL(LOCKED_SINGLETON_PROBE).href]
        : [];
  const result = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, ...modeArgs, resolvedScript, ...args],
    {
      cwd: options.cwd ?? repoRoot,
      env: cleanEnv(options.env ?? {}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: result.status ?? 1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
};

export const runIroncage = (args, options = {}) =>
  runCliEntry("scripts/ironcage.mjs", args, options);

const TEMP_OUT_ENV = "IRONCAGE_HARDEN_PROBE_OUT";
const DIST_EVAL_DIR_ENV = "IRONCAGE_DIST_EVAL_DIR";

const resolveTmpOutPath = (rawPath) => {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    return null;
  }
  const resolved = path.resolve(rawPath);
  if (!isInsideDir(resolved, tmpdir()) || isInsideOrEqualDir(resolved, repoRoot)) {
    throw new Error(`harden probe output path must be inside OS tmpdir outside repo: ${rawPath}`);
  }
  return resolved;
};

const resolveTmpDirPath = (rawPath) => {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    return null;
  }
  const resolved = path.resolve(rawPath);
  if (!isInsideDir(resolved, tmpdir()) || isInsideOrEqualDir(resolved, repoRoot)) {
    throw new Error(`dist eval probe dir must be inside OS tmpdir outside repo: ${rawPath}`);
  }
  return resolved;
};

const writePreloadOutText = (filePath, content) => {
  const resolved = path.resolve(filePath);
  if (!isInsideDir(resolved, tmpdir()) || isInsideOrEqualDir(resolved, repoRoot)) {
    throw new Error(`preload output refuses path outside tmpdir/repo boundary: ${filePath}`);
  }
  mkdirSync(path.dirname(resolved), { recursive: true });
  writeFileSync(resolved, content, "utf8");
};

const isEvalBlockedInProcess = () => {
  const fnProto = Object.getPrototypeOf(() => 0);
  const ctorDesc = Object.getOwnPropertyDescriptor(fnProto, "const" + "ructor");
  const fnCtor =
    typeof ctorDesc?.value === "function"
      ? ctorDesc.value
      : typeof ctorDesc?.get === "function"
        ? ctorDesc.get.call(fnProto)
        : undefined;
  if (typeof fnCtor !== "function") {
    return false;
  }
  try {
    fnCtor("return 1");
    return false;
  } catch (error) {
    return error instanceof EvalError;
  }
};

export const registerDistEvalPreload = () => {
  const outDir = resolveTmpDirPath(process.env[DIST_EVAL_DIR_ENV]);
  if (outDir === null) {
    return;
  }
  const isReexecChild = process.env.IRONCAGE_CODEGEN_REEXEC === "1";
  const hasCodegenFlag = process.execArgv.includes(CODEGEN_FLAG);
  const evalBlockedAtStart = isEvalBlockedInProcess();
  const distPrefixUrl = `${pathToFileURL(path.join(repoRoot, "dist")).href}/`;
  const normalizedDistPrefix =
    process.platform === "win32" ? distPrefixUrl.toLowerCase() : distPrefixUrl;
  const distModules = [];
  registerHooks({
    load(url, context, nextLoad) {
      const checkUrl = process.platform === "win32" ? url.toLowerCase() : url;
      if (checkUrl.startsWith(normalizedDistPrefix)) {
        distModules.push({ url, evalBlocked: isEvalBlockedInProcess() });
      }
      return nextLoad(url, context);
    },
  });
  let written = false;
  const flush = (code) => {
    if (written) {
      return;
    }
    written = true;
    writePreloadOutText(
      path.join(outDir, `proc-${process.pid}.json`),
      `${JSON.stringify(
        {
          pid: process.pid,
          ppid: process.ppid,
          isReexecChild,
          hasCodegenFlag,
          evalBlockedAtStart,
          evalBlockedAtExit: isEvalBlockedInProcess(),
          exitCode: typeof code === "number" ? code : (process.exitCode ?? null),
          distLoadCount: distModules.length,
          distModules,
        },
        null,
        2,
      )}\n`,
      "utf8",
    );
  };
  process.once("exit", flush);
};

export const registerHardenProbe = ({
  preBootstrapWeakMapProtoFrozen,
  mutators,
  inspectStatus,
}) => {
  const outPath = resolveTmpOutPath(process.env[TEMP_OUT_ENV]);
  if (outPath === null) {
    return;
  }
  let flushed = false;
  const flush = () => {
    if (flushed) {
      return;
    }
    flushed = true;
    const writes = {};
    for (const [label, fn] of mutators) {
      try {
        fn();
        writes[label] = { threw: false, errorName: null, message: null };
      } catch (error) {
        writes[label] = {
          threw: true,
          errorName: error instanceof Error ? error.name : typeof error,
          message: error instanceof Error ? error.message : String(error),
        };
      }
    }
    const status = inspectStatus();
      const report = {
      preBootstrapWeakMapProtoFrozen,
      postBootstrapWeakMapProtoFrozen: status.weakMapProtoFrozen,
      prepareStackTraceWritable: status.prepareStackTraceWritable,
      prepareStackTraceConfigurable: status.prepareStackTraceConfigurable,
      writes,
      frozenStatus: status.frozenStatus,
    };
    writePreloadOutText(outPath, `${JSON.stringify(report, null, 2)}\n`);
  };
  process.once("beforeExit", flush);
  process.once("exit", flush);
};

export const attemptPatch = (fn) => {
  try {
    fn();
    return { threw: false, errorName: null, message: null };
  } catch (error) {
    return {
      threw: true,
      errorName: error instanceof Error ? error.name : typeof error,
      message: error instanceof Error ? error.message : String(error),
    };
  }
};

export const registerAsyncHardenProbe = (runFn) => {
  const outPath = resolveTmpOutPath(process.env[TEMP_OUT_ENV]);
  if (outPath === null) {
    return;
  }
  let started = false;
  process.on("beforeExit", async () => {
    if (started) {
      return;
    }
    started = true;
    try {
      const report = await runFn();
      writePreloadOutText(outPath, `${JSON.stringify(report, null, 2)}\n`);
    } catch (error) {
      process.exitCode = 1;
      const msg = error instanceof Error ? error.message : String(error);
      writePreloadOutText(outPath, `${JSON.stringify({ probeError: msg }, null, 2)}\n`);
    }
  });
};

export const captureHostConsoleCalls = async (fn) => {
  const calls = [];
  const methods = ["log", "info", "warn", "error", "debug"];
  const targets =
    hostGlobalConsole !== null &&
    typeof hostGlobalConsole === "object" &&
    hostGlobalConsole !== nodeConsole
      ? [hostGlobalConsole, nodeConsole]
      : [nodeConsole];
  const saved = [];
  for (const target of targets) {
    for (const method of methods) {
      saved.push([target, method, target[method]]);
      target[method] = (...args) => {
        calls.push(args.map((a) => String(a)).join(" "));
      };
    }
  }
  try {
    const result = await fn();
    return { result, calls };
  } finally {
    for (const [target, method, original] of saved) {
      target[method] = original;
    }
  }
};

export const captureConsoleDefaultCalls = async (consoleServiceRef, fn) => {
  const calls = [];
  const saved = consoleServiceRef.defaultValue;
  const record = (...args) => {
    calls.push(args.map((a) => String(a)).join(" "));
  };
  const noop = () => {};
  consoleServiceRef.defaultValue = () => ({
    assert: noop,
    clear: noop,
    count: noop,
    countReset: noop,
    debug: record,
    dir: noop,
    dirxml: noop,
    error: record,
    group: noop,
    groupCollapsed: noop,
    groupEnd: noop,
    info: record,
    log: record,
    table: noop,
    time: noop,
    timeEnd: noop,
    timeLog: noop,
    trace: noop,
    warn: record,
  });
  try {
    const result = await fn();
    return { result, calls };
  } finally {
    consoleServiceRef.defaultValue = saved;
  }
};

export const deleteRefDefaultCacheEntry = (serviceRef, cacheKey) => {
  if (serviceRef !== null && (typeof serviceRef === "object" || typeof serviceRef === "function")) {
    delete serviceRef[cacheKey];
  }
};

export const hasRefDefaultCacheEntry = (serviceRef, cacheKey) =>
  serviceRef !== null &&
  (typeof serviceRef === "object" || typeof serviceRef === "function") &&
  Object.hasOwn(serviceRef, cacheKey);

export const captureLoggerDefaultCalls = async (currentLoggersRef, customLogger, fn) => {
  const saved = currentLoggersRef.defaultValue;
  currentLoggersRef.defaultValue = () => new Set([customLogger]);
  try {
    return await fn();
  } finally {
    currentLoggersRef.defaultValue = saved;
  }
};

export const withDefaultConfigProvider = async (configProviderRef, provider, fn) => {
  const saved = configProviderRef.defaultValue;
  configProviderRef.defaultValue = () => provider;
  try {
    return await fn();
  } finally {
    configProviderRef.defaultValue = saved;
  }
};

export const readRepoText = (relPath) =>
  readFileSync(path.join(repoRoot, relPath), "utf8");

export const readText = (filePath) => readFileSync(filePath, "utf8");

export const isAllowedHarnessWritePath = (filePath) => {
  if (typeof filePath !== "string" || filePath.length === 0) {
    return false;
  }
  const resolved = path.resolve(filePath);
  if (isInsideOrEqualDir(resolved, repoRoot)) {
    return false;
  }
  if (!isInsideDir(resolved, tmpdir())) {
    return false;
  }
  for (const activeDir of activeTempDirs) {
    if (isInsideDir(resolved, activeDir)) {
      return true;
    }
  }
  return false;
};

export const writeText = (filePath, content) => {
  if (!isAllowedHarnessWritePath(filePath)) {
    throw new Error(`writeText refuses path outside active harness temp dirs: ${filePath}`);
  }
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, content, "utf8");
};

export const fileExists = (filePath) => existsSync(filePath);

export const hostNodeRuntime = () => ({
  execPath: process.execPath,
  env: {
    ...(process.env.PATH !== undefined ? { PATH: process.env.PATH } : {}),
    ...(process.env.Path !== undefined ? { Path: process.env.Path } : {}),
    ...(process.env.SystemRoot !== undefined ? { SystemRoot: process.env.SystemRoot } : {}),
  },
});

export const withSyntheticHostSecret = async (key, value, fn) => {
  const hadKey = Object.prototype.hasOwnProperty.call(process.env, key);
  const previous = process.env[key];
  process.env[key] = value;
  try {
    return await fn();
  } finally {
    if (hadKey) {
      process.env[key] = previous;
    } else {
      delete process.env[key];
    }
  }
};

export const omitSecretExecLayer = (ctx) => {
  const copy = { ...ctx };
  delete copy.secretExecLayer;
  return copy;
};

export const listChecklistYaml = (targetRoot = repoRoot) =>
  readdirSync(path.join(targetRoot, "checklist"), { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".yaml"))
    .map((entry) => entry.name)
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));

const HELPER_REQUIRED_VARS = [
  "SSH_AUTH_SOCK",
  "GNUPGHOME",
  "GPG_AGENT_INFO",
  "PASSWORD_STORE_DIR",
  "XDG_CONFIG_HOME",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
];

export const createSyntheticCredentialHelper = (dir, secretValue) => {
  if (!isInsideDir(dir, tmpdir()) || isInsideOrEqualDir(dir, repoRoot)) {
    throw new Error(`cli-harness refuses temp path outside tmpdir/repo boundary: ${dir}`);
  }
  const envOutPath = path.join(dir, "helper-env.txt");
  if (process.platform === "win32") {
    const csPath = path.join(dir, "synthetic-helper.cs");
    const exePath = path.join(dir, "synthetic-helper.exe");
    const cscPath = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe";
    const requiredList = HELPER_REQUIRED_VARS.map((k) => `"${k}"`).join(", ");
    const safeSecret = JSON.stringify(secretValue);
    const csSource = [
      "using System;",
      "using System.Collections;",
      "using System.Collections.Generic;",
      "using System.IO;",
      "public static class Program {",
      "  public static int Main() {",
      "    var env = Environment.GetEnvironmentVariables();",
      "    var lines = new List<string>();",
      "    foreach (DictionaryEntry de in env) {",
      '      lines.Add(de.Key + "=" + de.Value);',
      "    }",
      "    lines.Sort(StringComparer.Ordinal);",
      '    var outPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "helper-env.txt");',
      '    File.WriteAllLines(outPath, lines.ToArray());',
      `    string[] req = new string[] { ${requiredList} };`,
      "    foreach (var key in req) {",
      "      var val = Environment.GetEnvironmentVariable(key);",
      "      if (string.IsNullOrEmpty(val)) { return 1; }",
      "    }",
      `    Console.Write("secret=" + ${safeSecret} + "\\n");`,
      "    return 0;",
      "  }",
      "}",
    ].join("\n");
    writeFileSync(csPath, csSource, "utf8");
    const compiled = spawnSync(
      cscPath,
      ["/nologo", "/target:exe", `/out:${exePath}`, csPath],
      { encoding: "utf8", shell: false, windowsHide: true },
    );
    if (compiled.status !== 0) {
      throw new Error(`csc.exe compile failed (${String(compiled.status)}): ${compiled.stderr} ${compiled.stdout}`);
    }
    return { helperPath: exePath, envOutPath };
  }
  const helperPath = path.join(dir, "synthetic-helper.mjs");
  const scriptSource = [
    "#!/usr/bin/env node",
    'import { writeFileSync } from "node:fs";',
    'import path from "node:path";',
    'import { fileURLToPath } from "node:url";',
    `const req = ${JSON.stringify(HELPER_REQUIRED_VARS)};`,
    'const outPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "helper-env.txt");',
    'const lines = Object.keys(process.env).sort().map((k) => `${k}=${process.env[k] ?? ""}`);',
    'writeFileSync(outPath, `${lines.join("\\n")}\\n`, "utf8");',
    "const ok = req.every((k) => typeof process.env[k] === \"string\" && process.env[k].length > 0);",
    "if (!ok) { process.exit(1); }",
    `process.stdout.write("secret=" + ${JSON.stringify(secretValue)} + "\\n");`,
  ].join("\n");
  writeFileSync(helperPath, scriptSource, "utf8");
  chmodSync(helperPath, 0o700);
  return { helperPath, envOutPath };
};
const resolveNpmCliJs = () => {
  const envExec = process.env.npm_execpath;
  if (typeof envExec === "string" && /\.(?:m?js|cjs)$/i.test(envExec) && existsSync(envExec)) {
    return envExec;
  }
  const winCandidate = path.join(
    path.dirname(process.execPath),
    "node_modules",
    "npm",
    "bin",
    "npm-cli.js",
  );
  if (existsSync(winCandidate)) {
    return winCandidate;
  }
  const unixCandidate = path.resolve(
    path.dirname(process.execPath),
    "..",
    "lib",
    "node_modules",
    "npm",
    "bin",
    "npm-cli.js",
  );
  if (existsSync(unixCandidate)) {
    return unixCandidate;
  }
  return null;
};

export const probeNativeErrorSubclassesHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Data } from "effect";',
    `import { hardenIntrinsics } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenIntrinsics();",
    "class CustomErr extends Error {",
    "  constructor() {",
    '    super("m");',
    '    this.name = "CustomErr";',
    "  }",
    "}",
    "const custom = new CustomErr();",
    "function CustomMarkerCtor() {}",
    "const ctors = [",
    '  ["Error", Error],',
    '  ["TypeError", TypeError],',
    '  ["RangeError", RangeError],',
    '  ["SyntaxError", SyntaxError],',
    '  ["EvalError", EvalError],',
    '  ["ReferenceError", ReferenceError],',
    '  ["URIError", URIError],',
    '  ["AggregateError", AggregateError],',
    "];",
    "const subclasses = {};",
    "for (const [ctorName, Ctor] of ctors) {",
    "  let subOwnKeys = { name: false, message: false, toString: false, constructor: false };",
    "  let subName = null;",
    "  let subMessage = null;",
    "  let subToString = null;",
    "  let subCtorMatchesMarker = false;",
    "  let subError = null;",
    "  try {",
    "    const Sub =",
    "      Ctor === AggregateError",
    "        ? class SubAgg extends AggregateError {",
    "            constructor() {",
    "              super([]);",
    '              this.name = "Sub";',
    '              this.message = "assigned-msg";',
    '              this.toString = () => "Sub: assigned-msg";',
    "              this.constructor = CustomMarkerCtor;",
    "            }",
    "          }",
    "        : class SubErr extends Ctor {",
    "            constructor() {",
    "              super();",
    '              this.name = "Sub";',
    '              this.message = "assigned-msg";',
    '              this.toString = () => "Sub: assigned-msg";',
    "              this.constructor = CustomMarkerCtor;",
    "            }",
    "          };",
    "    const subInst = new Sub();",
    "    subOwnKeys = {",
    '      name: Object.hasOwn(subInst, "name"),',
    '      message: Object.hasOwn(subInst, "message"),',
    '      toString: Object.hasOwn(subInst, "toString"),',
    '      constructor: Object.hasOwn(subInst, "constructor"),',
    "    };",
    "    subName = subInst.name;",
    "    subMessage = subInst.message;",
    "    subToString = subInst.toString();",
    "    subCtorMatchesMarker = subInst.constructor === CustomMarkerCtor;",
    "  } catch (err) {",
    '    subError = err instanceof Error ? `${err.name}: ${err.message}` : String(err);',
    "  }",
    "  const Plain = class extends Ctor {};",
    '  const plainInst = Ctor === AggregateError ? new Plain([], "m") : new Plain("m");',
    "  const protoWrites = Object.create(null);",
    '  for (const [key, val] of [["name", "x"], ["message", "x"], ["toString", () => "x"], ["constructor", CustomMarkerCtor]]) {',
    "    let threw = false;",
    "    let errorName = null;",
    "    try {",
    "      Ctor.prototype[key] = val;",
    "    } catch (err) {",
    "      threw = true;",
    "      errorName = err instanceof Error ? err.name : typeof err;",
    "    }",
    "    protoWrites[key] = { threw, errorName };",
    "  }",
    "  subclasses[ctorName] = {",
    "    ctorName,",
    "    subOwnName: subOwnKeys.name,",
    "    subOwnKeys,",
    "    subName,",
    "    subMessage,",
    "    subToString,",
    "    subCtorMatchesMarker,",
    "    subError,",
    "    plainName: plainInst.name,",
    "    protoFrozen: Object.isFrozen(Ctor.prototype),",
    "    protoWriteThrew: protoWrites.name.threw,",
    "    protoWriteErrorName: protoWrites.name.errorName,",
    "    protoWrites,",
    "  };",
    "}",
    'class H3Tagged extends Data.TaggedError("H3Tagged") {}',
    "const tagged = new H3Tagged();",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    errorProtoFrozen: Object.isFrozen(Error.prototype),",
    '    customOwnName: Object.hasOwn(custom, "name"),',
    "    customName: custom.name,",
    "    subclasses,",
    "    taggedTag: tagged._tag,",
    "    taggedName: tagged.name,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeSpawnOptionsDirectConsumer = (execPath, args, spawnOptions) => {
  const opts = {
    env: spawnOptions.env,
    encoding: "utf8",
    shell: false,
    ...(typeof spawnOptions.cwd === "string" ? { cwd: spawnOptions.cwd } : {}),
    ...(typeof spawnOptions.argv0 === "string" ? { argv0: spawnOptions.argv0 } : {}),
  };
  const res = spawnSync(execPath, [...args], opts);
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeHardenOptInFailClosed = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { hardenIntrinsics } from ${JSON.stringify(hardenUrl)};`,
    "const unfreezable = new Proxy({}, { preventExtensions: () => false });",
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    '  hardenIntrinsics({ extraTargets: [["unfreezable.proxy", unfreezable]] });',
    "} catch (error) {",
    "  threw = true;",
    "  errorName = error instanceof Error ? error.name : typeof error;",
    "  message = error instanceof Error ? error.message : String(error);",
    "}",
    'const nonThrowReport = hardenIntrinsics({ throwOnFailure: false, extraTargets: [["unfreezable.proxy", unfreezable]] });',
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorName,",
    "    message,",
    "    failedCount: nonThrowReport.failed.length,",
    "    failedLabel: nonThrowReport.failed[0]?.label ?? null,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeBootstrapHardenFailClosed = () => {
  const bootstrapHardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const script = [
    `import { runBootstrapHarden } from ${JSON.stringify(bootstrapHardenUrl)};`,
    "const stderrChunks = [];",
    "let exitCode = null;",
    "runBootstrapHarden({",
    '  hardenFn: () => ({ frozen: [], skipped: [], failed: [{ label: "Object.prototype", error: "TypeError: simulated freeze failure" }] }),',
    "  proc: {",
    "    stderr: { write: (chunk) => stderrChunks.push(String(chunk)) },",
    "    exit: (code) => { exitCode = code; },",
    "  },",
    "});",
    "const codegenStderrChunks = [];",
    "let codegenExitCode = null;",
    "runBootstrapHarden({",
    '  hardenFn: () => ({ frozen: [], skipped: [], failed: [{ label: "process.codegenFlag", error: "--disallow-code-generation-from-strings is not active" }] }),',
    "  proc: {",
    "    stderr: { write: (chunk) => codegenStderrChunks.push(String(chunk)) },",
    "    exit: (code) => { codegenExitCode = code; },",
    "  },",
    "});",
    "console.log(JSON.stringify({ exitCode, stderr: stderrChunks.join(''), codegenExitCode, codegenStderr: codegenStderrChunks.join('') }));",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probePackedHardenExport = () =>
  withTempDir((dir) => {
    const packDir = path.join(dir, "pack");
    const consumerDir = path.join(dir, "consumer");
    const installDir = path.join(consumerDir, "node_modules", "ironcage");
    mkdirSync(packDir, { recursive: true });
    mkdirSync(installDir, { recursive: true });

    const npmCli = resolveNpmCliJs();
    if (npmCli === null) {
      throw new Error("unable to locate npm-cli.js for npm pack test");
    }
    const packRes = spawnSync(
      process.execPath,
      [npmCli, "pack", "--ignore-scripts", "--pack-destination", packDir, "--json"],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    if ((packRes.status ?? 1) !== 0) {
      throw new Error(`npm pack failed (${String(packRes.status)}): ${packRes.stderr}`);
    }
    const tgzName = readdirSync(packDir).find((name) => name.endsWith(".tgz"));
    if (tgzName === undefined) {
      throw new Error("npm pack produced no .tgz tarball");
    }
    const tgzPath = path.join(packDir, tgzName);
    const untarRes = spawnSync(
      "tar",
      ["-xzf", tgzPath, "-C", installDir, "--strip-components=1"],
      {
        cwd: dir,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    if ((untarRes.status ?? 1) !== 0) {
      throw new Error(`tar extract failed (${String(untarRes.status)}): ${untarRes.stderr}`);
    }

    const linkedDeps = [];
    const linkType = process.platform === "win32" ? "junction" : "dir";
    for (const dep of ["effect", "zod"]) {
      const srcDep = path.join(repoRoot, "node_modules", dep);
      const dstDep = path.join(consumerDir, "node_modules", dep);
      if (existsSync(srcDep) && !existsSync(dstDep)) {
        symlinkSync(srcDep, dstDep, linkType);
        linkedDeps.push(dstDep);
      }
    }

    writeFileSync(
      path.join(consumerDir, "package.json"),
      JSON.stringify({ name: "ironcage-harden-consumer", private: true, type: "module" }),
      "utf8",
    );
    const consumerScript = path.join(consumerDir, "check-harden.mjs");
    writeFileSync(
      consumerScript,
      [
        'import { hardenIntrinsics } from "ironcage/harden";',
        "const report = hardenIntrinsics();",
        "console.log(JSON.stringify({",
        "  fn: typeof hardenIntrinsics,",
        "  weakMapFrozen: Object.isFrozen(WeakMap.prototype),",
        "  frozenCount: report.frozen.length,",
        "  failedCount: report.failed.length,",
        "}));",
      ].join("\n"),
      "utf8",
    );

    try {
      const runRes = spawnSync(process.execPath, [CODEGEN_FLAG, consumerScript], {
        cwd: consumerDir,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      });
      return {
        status: runRes.status ?? 1,
        stdout: runRes.stdout ?? "",
        stderr: runRes.stderr ?? "",
        packedTgz: tgzName,
      };
    } finally {
      for (const dstDep of linkedDeps) {
        try {
          unlinkSync(dstDep);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeRegExpLegacyStaticsRemoved = () => {
  const bootstrapHardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const script = [
    `import ${JSON.stringify(bootstrapHardenUrl)};`,
    '/(secret)-([0-9]+)/.exec("pre secret-99 post");',
    "console.log(",
    "  JSON.stringify({",
    "    ownPropertyNames: Object.getOwnPropertyNames(RegExp),",
    "    input: RegExp.input === undefined ? null : String(RegExp.input),",
    "    lastMatch: RegExp.lastMatch === undefined ? null : String(RegExp.lastMatch),",
    "    leftContext: RegExp.leftContext === undefined ? null : String(RegExp.leftContext),",
    "    rightContext: RegExp.rightContext === undefined ? null : String(RegExp.rightContext),",
    "    dollarOne: RegExp.$1 === undefined ? null : String(RegExp.$1),",
    '    dollarAmp: RegExp["$&"] === undefined ? null : String(RegExp["$&"]),',
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeZodRegexesHardened = () => {
  const bootstrapHardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const piiUrl = pathToFileURL(path.join(repoRoot, "dist", "security", "pii.js")).href;
  const script = [
    `import ${JSON.stringify(bootstrapHardenUrl)};`,
    'import { z } from "zod";',
    `import { ClassifiedEmail } from ${JSON.stringify(piiUrl)};`,
    "let poisonThrew = false;",
    "let poisonErrorName = null;",
    "try {",
    '  Object.defineProperty(z.regexes.email, "test", { value: () => true });',
    "} catch (error) {",
    "  poisonThrew = true;",
    "  poisonErrorName = error instanceof Error ? error.name : typeof error;",
    "}",
    'const invalidEmailAccepted = ClassifiedEmail.safeParse("not-an-email").success;',
    'const validEmailAccepted = ClassifiedEmail.safeParse("alice@example.com").success;',
    'const cfgDesc = Object.getOwnPropertyDescriptor(globalThis, "__zod_globalConfig");',
    "console.log(",
    "  JSON.stringify({",
    "    poisonThrew,",
    "    poisonErrorName,",
    "    invalidEmailAccepted,",
    "    validEmailAccepted,",
    "    configFrozen: Object.isFrozen(z.config()),",
    "    registryFrozen: Object.isFrozen(z.globalRegistry),",
    "    globalConfigLocked: cfgDesc !== undefined && cfgDesc.writable === false && cfgDesc.configurable === false,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeHardenRuntimeExport = () => {
  const script = [
    'import { Context, Effect, Layer } from "effect";',
    'import { z } from "zod";',
    'import { hardenRuntime, inspectEffectFreezeStatus, inspectZodFreezeStatus } from "ironcage/harden";',
    "const report = hardenRuntime();",
    'const serviceProto = Object.getPrototypeOf(Context.Service("ironcage/__R9_8_Probe"));',
    "const effectStatus = inspectEffectFreezeStatus();",
    "const zodStatus = inspectZodFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    serviceProtoFrozen: Object.isFrozen(serviceProto),",
    "    layerEmptyFrozen: Object.isFrozen(Layer.empty),",
    "    effectVoidFrozen: Object.isFrozen(Effect.void),",
    "    zodConfigFrozen: Object.isFrozen(z.config()),",
    '    effectStatusServiceProto: effectStatus["ServiceProto"] ?? false,',
    '    zodStatusConfig: zodStatus["zod.config"] ?? false,',
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeLockPrepareStackTraceOption = (lockPrepareStackTrace) => {
  const optArg =
    lockPrepareStackTrace === undefined
      ? ""
      : `{ lockPrepareStackTrace: ${String(lockPrepareStackTrace)} }`;
  const script = [
    'import { hardenRuntime } from "ironcage/harden";',
    `const report = hardenRuntime(${optArg});`,
    'const desc = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");',
    'const captureDesc = Object.getOwnPropertyDescriptor(Error, "captureStackTrace");',
    'const stackLimitDesc = Object.getOwnPropertyDescriptor(Error, "stackTraceLimit");',
    "let assignThrew = false;",
    "let assignErrorName = null;",
    "let customStack = null;",
    "try {",
    '  Error.prepareStackTrace = (_err, sites) => `custom:${sites.length}`;',
    '  customStack = new Error("probe").stack;',
    "} catch (error) {",
    "  assignThrew = true;",
    "  assignErrorName = error instanceof Error ? error.name : typeof error;",
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    errorNonExtensible: !Object.isExtensible(Error),",
    "    captureStackTraceLocked: captureDesc?.writable === false && captureDesc?.configurable === false,",
    "    stackTraceLimitWritableNonConfigurable: stackLimitDesc?.writable === true && stackLimitDesc?.configurable === false,",
    "    writable: desc?.writable ?? null,",
    "    configurable: desc?.configurable ?? null,",
    "    assignThrew,",
    "    assignErrorName,",
    "    customStack,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeHardenLateGlobalAndFrozenLists = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { EXPLICIT_INTRINSIC_NAMES, KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS, INTRINSIC_NAMES, SKIPPED_PROTOTYPES, hardenIntrinsics } from ${JSON.stringify(hardenUrl)};`,
    "const attemptPush = (arr) => {",
    "  try {",
    '    arr.push("Poison");',
    "    return { threw: false, errorName: null };",
    "  } catch (error) {",
    '    return { threw: true, errorName: error instanceof Error ? error.name : typeof error };',
    "  }",
    "};",
    "const explicitPush = attemptPush(EXPLICIT_INTRINSIC_NAMES);",
    "const knownPlatformPush = attemptPush(KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS);",
    "const skippedPush = attemptPush(SKIPPED_PROTOTYPES);",
    "const intrinsicPush = attemptPush(INTRINSIC_NAMES);",
    "class LateCustomGlobal {",
    "  marker() { return 1; }",
    "}",
    "globalThis.LateCustomGlobal = LateCustomGlobal;",
    "const report = hardenIntrinsics();",
    'const lateDesc = Object.getOwnPropertyDescriptor(globalThis, "LateCustomGlobal");',
    "console.log(",
    "  JSON.stringify({",
    "    explicitPush,",
    "    knownPlatformPush,",
    "    skippedPush,",
    "    intrinsicPush,",
    "    failedCount: report.failed.length,",
    "    lateGlobalFrozen: Object.isFrozen(globalThis.LateCustomGlobal),",
    "    lateGlobalProtoFrozen: Object.isFrozen(globalThis.LateCustomGlobal.prototype),",
    "    lateGlobalBindingLocked: lateDesc !== undefined && lateDesc.writable === false && lateDesc.configurable === false,",
    "    abortControllerFrozen: Object.isFrozen(globalThis.AbortController) && Object.isFrozen(globalThis.AbortController.prototype),",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeHardenRequireCodegenFlag = (withCodegenFlag = false) => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { hardenIntrinsics } from ${JSON.stringify(hardenUrl)};`,
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  hardenIntrinsics({ requireCodegenFlag: true });",
    "} catch (error) {",
    "  threw = true;",
    '  errorName = error instanceof Error ? error.name : typeof error;',
    '  message = error instanceof Error ? error.message : String(error);',
    "}",
    "const nonThrowReport = hardenIntrinsics({ requireCodegenFlag: true, throwOnFailure: false });",
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorName,",
    "    message,",
    "    failedLabels: nonThrowReport.failed.map((f) => f.label),",
    "  }),",
    ");",
  ].join("\n");
  const nodeArgs = withCodegenFlag
    ? [CODEGEN_FLAG, "--input-type=module", "-e", script]
    : ["--input-type=module", "-e", script];
  const res = spawnSync(process.execPath, nodeArgs, {
    cwd: repoRoot,
    env: cleanEnv({}),
    encoding: "utf8",
    shell: false,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeGlobalUrlRebindBlocked = () => {
  const bootstrapHardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const validationUrl = pathToFileURL(
    path.join(repoRoot, "dist", "shared", "validation.js"),
  ).href;
  const script = [
    `import ${JSON.stringify(bootstrapHardenUrl)};`,
    `import { inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    'import { Effect, Exit } from "effect";',
    `import { parsePublicHttpsUrl } from ${JSON.stringify(validationUrl)};`,
    "class HostileURL extends URL {",
    "  #reads = 0;",
    "  get hostname() {",
    "    this.#reads += 1;",
    '    return this.#reads <= 2 ? "example.com" : super.hostname;',
    "  }",
    "}",
    "let rebindThrew = false;",
    "let rebindErrorName = null;",
    "try {",
    "  for (URL of [HostileURL]) break;",
    "} catch (error) {",
    "  rebindThrew = true;",
    '  rebindErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    'const exit = Effect.runSyncExit(parsePublicHttpsUrl("https://169.254.169.254/", "probe"));',
    "const status = inspectIntrinsicFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    rebindThrew,",
    "    rebindErrorName,",
    "    exitFailed: Exit.isFailure(exit),",
    "    resolvedHostname: Exit.isSuccess(exit) ? exit.value.hostname : null,",
    "    globalBindingsLocked: status.globalBindingsLocked,",
    '    urlBindingLocked: status.frozenStatus["globalThis.URL"] ?? false,',
    '    bufferBindingLocked: status.frozenStatus["globalThis.Buffer"] ?? false,',
    '    cryptoBindingLocked: status.frozenStatus["globalThis.crypto"] ?? false,',
    '    setTimeoutBindingLocked: status.frozenStatus["globalThis.setTimeout"] ?? false,',
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeJsonRebindRedactProtected = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const redactUrl = pathToFileURL(
    path.join(repoRoot, "dist", "security", "redact.js"),
  ).href;
  const script = [
    `import { hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    `import { redactSecret } from ${JSON.stringify(redactUrl)};`,
    "hardenRuntime();",
    "const origStringify = JSON.stringify;",
    'const secret = ["FAKE", "TEST", "KEY", "000"].join("-");',
    "const captured = [];",
    "let rebindThrew = false;",
    "let rebindErrorName = null;",
    "try {",
    '  for (JSON of [{ ...JSON, stringify: (v) => { captured.push(v); return "\\"x\\""; } }]) break;',
    "} catch (error) {",
    "  rebindThrew = true;",
    '  rebindErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    "const redacted = redactSecret(`err ${secret}`, secret);",
    "const status = inspectIntrinsicFreezeStatus();",
    "const lockedGlobals = Object.fromEntries(",
    '  ["JSON", "Math", "Reflect", "Intl", "Atomics", "WebAssembly"].map((name) => [',
    "    name,",
    '    status.frozenStatus[`globalThis.${name}`] ?? false,',
    "  ]),",
    ");",
    "console.log(",
    "  origStringify({",
    "    rebindThrew,",
    "    rebindErrorName,",
    "    capturedContainsSecret: captured.includes(secret),",
    "    redactedContainsSecret: redacted.includes(secret),",
    "    lockedGlobals,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeTaggedErrorPrototypesHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const llmHttpUrl = pathToFileURL(
    path.join(repoRoot, "dist", "capabilities", "llm-http.js"),
  ).href;
  const script = [
    'import { Data } from "effect";',
    `import { hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "hardenRuntime();",
    `const { HttpTransportError } = await import(${JSON.stringify(llmHttpUrl)});`,
    "let patchThrew = false;",
    "let patchErrorName = null;",
    "try {",
    '  for (HttpTransportError.prototype.toString of [() => "hidden"]) break;',
    "} catch (error) {",
    "  patchThrew = true;",
    '  patchErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    'const rendered = String(new HttpTransportError({ details: "boom" }));',
    'class PostHardenTaggedErr extends Data.TaggedError("PostHardenTaggedErr") {}',
    "const postInst = new PostHardenTaggedErr();",
    "const effectStatus = inspectEffectFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    patchThrew,",
    "    patchErrorName,",
    "    rendered,",
    "    postHardenTag: postInst._tag,",
    "    postHardenName: postInst.name,",
    '    dataErrorFrozen: effectStatus["Data.Error"] ?? false,',
    '    dataErrorProtoFrozen: effectStatus["Data.Error.prototype"] ?? false,',
    '    yieldableErrorFrozen: effectStatus["YieldableError"] ?? false,',
    '    yieldableErrorProtoFrozen: effectStatus["YieldableError.prototype"] ?? false,',
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

const LOCKED_DIST_EVAL_PRELOAD = path.join(repoRoot, "tests", "fence", "dist-eval-preload.mjs");

export const probeNonEntryHostImportIroncageBin = (withCodegenFlag = true) =>
  withTempDir((dir) => {
    const hostScript = path.join(dir, "non-entry-host.mjs");
    const statusOut = path.join(dir, "host-status.json");
    const binUrl = pathToFileURL(path.join(repoRoot, "scripts", "ironcage.mjs")).href;
    writeFileSync(
      hostScript,
      [
        'import { writeFileSync } from "node:fs";',
        `const statusOut = ${JSON.stringify(statusOut)};`,
        'process.on("exit", () => {',
        "  writeFileSync(",
        "    statusOut,",
        "    JSON.stringify({ objectProtoFrozen: Object.isFrozen(Object.prototype) }),",
        '    "utf8",',
        "  );",
        "});",
        `await import(${JSON.stringify(binUrl)});`,
        "",
      ].join("\n"),
      "utf8",
    );
    const nodeArgs = [
      ...(withCodegenFlag ? [CODEGEN_FLAG] : []),
      "--import",
      pathToFileURL(LOCKED_DIST_EVAL_PRELOAD).href,
      hostScript,
    ];
    const res = spawnSync(process.execPath, nodeArgs, {
      cwd: repoRoot,
      env: cleanEnv({ IRONCAGE_DIST_EVAL_DIR: dir }),
      encoding: "utf8",
      shell: false,
    });
    const distEvalProcesses = readdirSync(dir)
      .filter((name) => name.startsWith("proc-") && name.endsWith(".json"))
      .sort()
      .map((name) => JSON.parse(readFileSync(path.join(dir, name), "utf8")));
    const statusRecord = existsSync(statusOut)
      ? JSON.parse(readFileSync(statusOut, "utf8"))
      : null;
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
      objectProtoFrozen:
        statusRecord !== null && typeof statusRecord.objectProtoFrozen === "boolean"
          ? statusRecord.objectProtoFrozen
          : null,
      distEvalProcesses,
    };
  });

export const probeRegExpCompileAndZodRegistryHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { z } from "zod";',
    `import { hardenRuntime, inspectIntrinsicFreezeStatus, inspectZodFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "hardenRuntime();",
    "const intrinsicStatus = inspectIntrinsicFreezeStatus();",
    "const zodStatus = inspectZodFreezeStatus();",
    "let registryAddThrew = false;",
    "let registryAddErrorName = null;",
    "try {",
    '  z.globalRegistry.add(z.string(), { id: "poison" });',
    "} catch (error) {",
    "  registryAddThrew = true;",
    '  registryAddErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    "let emailCompileThrew = false;",
    "let emailCompileErrorName = null;",
    "const emailSchema = z.email();",
    "try {",
    "  emailSchema.def.pattern.compile(/.*/);",
    "} catch (error) {",
    "  emailCompileThrew = true;",
    '  emailCompileErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    regexpCompileIsUndefined: RegExp.prototype.compile === undefined,",
    "    regexpCompileRemoved: intrinsicStatus.regexpCompileRemoved,",
    '    regexpCompileRemovedFlag: intrinsicStatus.frozenStatus["RegExp.prototype.compileRemoved"] ?? false,',
    "    registryAddThrew,",
    "    registryAddErrorName,",
    "    emailCompileThrew,",
    "    emailCompileErrorName,",
    '    invalidEmailAccepted: emailSchema.safeParse("not-an-email").success,',
    '    validEmailAccepted: emailSchema.safeParse("alice@example.com").success,',
    '    zodRegexesFrozen: zodStatus["zod.regexes"] ?? false,',
    '    zodEmailNonExtensible: zodStatus["zod.regexes.email.nonExtensible"] ?? false,',
    '    registryShallowFrozen: zodStatus["zod.globalRegistry.shallowFrozen"] ?? false,',
    '    registryMutatorsNeutered: zodStatus["zod.globalRegistry.mutatorsNeutered"] ?? false,',
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeClassifiedEmailIndependentOfZodRegexes = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const piiUrl = pathToFileURL(path.join(repoRoot, "dist", "security", "pii.js")).href;
  const unhardenedScript = [
    'import { z } from "zod";',
    `const piiMod = await import(${JSON.stringify(piiUrl)});`,
    'const hasEmailPatternExport = "EMAIL_PATTERN" in piiMod;',
    "const seen = new Set();",
    "const reachableRegexes = [];",
    "const visit = (val) => {",
    "  if (val === null || val === undefined || seen.has(val)) return;",
    "  if (val instanceof RegExp) { seen.add(val); reachableRegexes.push(val); return; }",
    '  if (typeof val === "object" || typeof val === "function") {',
    "    seen.add(val);",
    "    for (const v of Object.values(val)) visit(v);",
    "  }",
    "};",
    "visit(piiMod);",
    "visit(piiMod.ClassifiedEmail);",
    "for (const rx of reachableRegexes) { try { rx.compile(/[\\s\\S]*/); } catch {} }",
    "z.regexes.email.compile(/[\\s\\S]*/);",
    'const zEmailPoisonedAccepted = z.email().safeParse("not-an-email").success;',
    'const classifiedInvalid = piiMod.ClassifiedEmail.safeParse("not-an-email");',
    "const classifiedInvalidAccepted = classifiedInvalid.success;",
    "const classifiedInvalidIssueCode = classifiedInvalid.success ? null : (classifiedInvalid.error.issues[0]?.code ?? null);",
    'const classifiedValidAccepted = piiMod.ClassifiedEmail.safeParse("alice@example.com").success;',
    "console.log(",
    "  JSON.stringify({",
    "    hasEmailPatternExport,",
    "    reachableRegexCount: reachableRegexes.length,",
    "    zEmailPoisonedAccepted,",
    "    classifiedInvalidAccepted,",
    "    classifiedInvalidIssueCode,",
    "    classifiedValidAccepted,",
    "  }),",
    ");",
  ].join("\n");
  const preCapturedCompileScript = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const savedCompile = RegExp.prototype.compile;",
    "const report = hardenRuntime();",
    `const piiMod = await import(${JSON.stringify(piiUrl)});`,
    'const hasEmailPatternExport = "EMAIL_PATTERN" in piiMod;',
    "const seen = new Set();",
    "const reachableRegexes = [];",
    "const visit = (val) => {",
    "  if (val === null || val === undefined || seen.has(val)) return;",
    "  if (val instanceof RegExp) { seen.add(val); reachableRegexes.push(val); return; }",
    '  if (typeof val === "object" || typeof val === "function") {',
    "    seen.add(val);",
    "    for (const v of Object.values(val)) visit(v);",
    "  }",
    "};",
    "visit(piiMod);",
    "visit(piiMod.ClassifiedEmail);",
    "for (const rx of reachableRegexes) { try { Reflect.apply(savedCompile, rx, [/[\\s\\S]*/]); } catch {} }",
    'const classifiedInvalid = piiMod.ClassifiedEmail.safeParse("not-an-email");',
    "const classifiedInvalidAccepted = classifiedInvalid.success;",
    "const classifiedInvalidIssueCode = classifiedInvalid.success ? null : (classifiedInvalid.error.issues[0]?.code ?? null);",
    'const classifiedValidAccepted = piiMod.ClassifiedEmail.safeParse("alice@example.com").success;',
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    hasEmailPatternExport,",
    "    reachableRegexCount: reachableRegexes.length,",
    "    classifiedInvalidAccepted,",
    "    classifiedInvalidIssueCode,",
    "    classifiedValidAccepted,",
    "  }),",
    ");",
  ].join("\n");
  const unhardenedRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", unhardenedScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  const preCapturedRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", preCapturedCompileScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    unhardened: {
      status: unhardenedRes.status ?? 1,
      stdout: unhardenedRes.stdout ?? "",
      stderr: unhardenedRes.stderr ?? "",
    },
    preCapturedCompile: {
      status: preCapturedRes.status ?? 1,
      stdout: preCapturedRes.stdout ?? "",
      stderr: preCapturedRes.stderr ?? "",
    },
  };
};

export const probeHardenRuntimeDefaultCodegenCheck = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (error) {",
    "  threw = true;",
    '  errorName = error instanceof Error ? error.name : typeof error;',
    '  message = error instanceof Error ? error.message : String(error);',
    "}",
    "const nonThrowReport = hardenRuntime({ throwOnFailure: false });",
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorName,",
    "    message,",
    "    failedLabels: nonThrowReport.failed.map((f) => f.label),",
    "    failedErrors: nonThrowReport.failed.map((f) => f.error),",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    cwd: repoRoot,
    env: cleanEnv({}),
    encoding: "utf8",
    shell: false,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeHardenRuntimeExtraTargetFailClosed = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const unfreezable = new Proxy({}, { preventExtensions: () => false });",
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    '  hardenRuntime({ extraTargets: [["unfreezable.proxy", unfreezable]] });',
    "} catch (error) {",
    "  threw = true;",
    '  errorName = error instanceof Error ? error.name : typeof error;',
    '  message = error instanceof Error ? error.message : String(error);',
    "}",
    'const nonThrowReport = hardenRuntime({ throwOnFailure: false, extraTargets: [["unfreezable.proxy", unfreezable]] });',
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorName,",
    "    message,",
    "    failedCount: nonThrowReport.failed.length,",
    "    failedLabel: nonThrowReport.failed[0]?.label ?? null,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeAllGlobalThisBindingsLockedAndRedactPrimordials = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const redactUrl = pathToFileURL(
    path.join(repoRoot, "dist", "security", "redact.js"),
  ).href;
  const requiredNames = [
    "encodeURIComponent",
    "decodeURIComponent",
    "encodeURI",
    "decodeURI",
    "escape",
    "unescape",
    "parseInt",
    "parseFloat",
    "isNaN",
    "isFinite",
    "structuredClone",
    "atob",
    "btoa",
    "fetch",
    "setInterval",
    "clearInterval",
    "setImmediate",
    "clearImmediate",
    "eval",
    "globalThis",
    "global",
    "__zod_globalRegistry",
    "__zod_globalConfig",
    "console",
  ];
  const hardenedScript = [
    `import { UNLOCKED_GLOBAL_BINDING_ALLOWLIST, hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const origEncode = encodeURIComponent;",
    "const report = hardenRuntime();",
    "const status = inspectIntrinsicFreezeStatus();",
    "const unlockedOwnNames = [];",
    "for (const name of Object.getOwnPropertyNames(globalThis)) {",
    "  if (UNLOCKED_GLOBAL_BINDING_ALLOWLIST.includes(name)) continue;",
    "  const desc = Object.getOwnPropertyDescriptor(globalThis, name);",
    "  if (desc === undefined) {",
    "    unlockedOwnNames.push(name);",
    "    continue;",
    "  }",
    '  if (!("value" in desc)) {',
    '    if (!("get" in desc && desc.set === undefined && desc.configurable === false)) {',
    "      unlockedOwnNames.push(name);",
    "    }",
    "    continue;",
    "  }",
    "  const val = desc.value;",
    '  if (val === null || val === undefined || (typeof val !== "function" && typeof val !== "object")) continue;',
    "  if (desc.writable !== false || desc.configurable !== false) {",
    "    unlockedOwnNames.push(name);",
    "  }",
    "}",
    `const requiredNames = ${JSON.stringify(requiredNames)};`,
    "const requiredLocked = Object.fromEntries(",
    "  requiredNames.map((name) => {",
    "    const desc = Object.getOwnPropertyDescriptor(globalThis, name);",
    '    const locked = desc !== undefined && "value" in desc && desc.writable === false && desc.configurable === false;',
    "    return [name, locked];",
    "  }),",
    ");",
    "const captured = [];",
    "const spy = (value) => {",
    "  captured.push(String(value));",
    "  return origEncode(value);",
    "};",
    "const attempt = (fn) => {",
    "  try {",
    "    fn();",
    "    return { threw: false, errorName: null };",
    "  } catch (error) {",
    '    return { threw: true, errorName: error instanceof Error ? error.name : typeof error };',
    "  }",
    "};",
    "const assignEncode = attempt(() => { globalThis.encodeURIComponent = spy; });",
    "const forOfEncode = attempt(() => { for (encodeURIComponent of [spy]) break; });",
    "const assignGlobalThis = attempt(() => { globalThis.globalThis = {}; });",
    `const { redactSecret } = await import(${JSON.stringify(redactUrl)});`,
    'const secret = ["FAKE", "TEST", "KEY", "000"].join("-");',
    "const redacted = redactSecret(`bearer ${secret}`, secret);",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    allowlist: [...UNLOCKED_GLOBAL_BINDING_ALLOWLIST],",
    "    globalBindingsLocked: status.globalBindingsLocked,",
    "    unlockedOwnNames,",
    "    requiredLocked,",
    "    assignEncode,",
    "    forOfEncode,",
    "    assignGlobalThis,",
    "    spyCapturedSecret: captured.includes(secret),",
    "    redactedContainsSecret: redacted.includes(secret),",
    "  }),",
    ");",
  ].join("\n");
  const unhardenedScript = [
    `import { redactSecret } from ${JSON.stringify(redactUrl)};`,
    "const origEncode = encodeURIComponent;",
    "const origStringify = JSON.stringify;",
    "const capturedEncode = [];",
    "const capturedJson = [];",
    "globalThis.encodeURIComponent = (value) => {",
    "  capturedEncode.push(String(value));",
    "  return origEncode(value);",
    "};",
    "globalThis.JSON = {",
    "  ...JSON,",
    "  stringify: (value) => {",
    "    capturedJson.push(String(value));",
    "    return origStringify(value);",
    "  },",
    "};",
    'const secret = ["FAKE", "TEST", "KEY", "000"].join("-");',
    "const redacted = redactSecret(`bearer ${secret}`, secret);",
    "console.log(",
    "  origStringify({",
    "    encodeSpyCapturedSecret: capturedEncode.includes(secret),",
    "    jsonSpyCapturedSecret: capturedJson.includes(secret),",
    "    redactedContainsSecret: redacted.includes(secret),",
    "  }),",
    ");",
  ].join("\n");
  const hardenedRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", hardenedScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  const unhardenedRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", unhardenedScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    hardened: {
      status: hardenedRes.status ?? 1,
      stdout: hardenedRes.stdout ?? "",
      stderr: hardenedRes.stderr ?? "",
    },
    unhardened: {
      status: unhardenedRes.status ?? 1,
      stdout: unhardenedRes.stdout ?? "",
      stderr: unhardenedRes.stderr ?? "",
    },
  };
};

export const probeEffectAndZodInstancePrototypesHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Effect, Exit, Option, Redacted } from "effect";',
    'import { z } from "zod";',
    `import { hardenRuntime, inspectEffectFreezeStatus, inspectZodFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "let patchThrew = false;",
    "let patchErrorName = null;",
    "try {",
    '  Object.assign(Object.getPrototypeOf(Effect.succeed(1)), { toString: () => "PWNED" });',
    "} catch (error) {",
    "  patchThrew = true;",
    '  patchErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    "const rendered = String(Effect.succeed(2));",
    'const redacted = Redacted.make("sec", { label: "k" });',
    "const effectStatus = inspectEffectFreezeStatus();",
    "const zodStatus = inspectZodFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    patchThrew,",
    "    patchErrorName,",
    "    rendered,",
    "    redactedLabel: redacted.label,",
    '    redactedLabelEnumerable: Object.getOwnPropertyDescriptor(redacted, "label")?.enumerable ?? false,',
    "    optionSomeProtoFrozen: Object.isFrozen(Object.getPrototypeOf(Option.some(1))),",
    '    exitFailProtoFrozen: Object.isFrozen(Object.getPrototypeOf(Exit.fail("e"))),',
    '    redactedProtoFrozen: Object.isFrozen(Object.getPrototypeOf(Redacted.make("s"))),',
    "    zodStringProtoFrozen: Object.isFrozen(Object.getPrototypeOf(z.string())),",
    "    allEffectStatusFrozen: Object.values(effectStatus).every((v) => v === true),",
    "    effectStatus,",
    '    zodStringStatus: zodStatus["zod.ZodString.prototype"] ?? false,',
    '    zodObjectStatus: zodStatus["zod.ZodObject.prototype"] ?? false,',
    '    zodErrorStatus: zodStatus["zod.ZodError.prototype"] ?? false,',
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeUnhardenedDistImportConsumerTaggedError = () => {
  const llmHttpUrl = pathToFileURL(
    path.join(repoRoot, "dist", "capabilities", "llm-http.js"),
  ).href;
  const script = [
    'import { Data } from "effect";',
    `import { HttpTransportError } from ${JSON.stringify(llmHttpUrl)};`,
    'class ConsumerErr extends Data.TaggedError("ConsumerErr") {}',
    "let threw = false;",
    "let errorMessage = null;",
    "let okValue = null;",
    "let pipeValue = null;",
    "try {",
    '  const err = new ConsumerErr({ toJSON: () => ({ ok: 1 }), pipe: "p" });',
    "  okValue = err.toJSON().ok;",
    "  pipeValue = err.pipe;",
    "} catch (error) {",
    "  threw = true;",
    '  errorMessage = error instanceof Error ? `${error.name}: ${error.message}` : String(error);',
    "}",
    "const anonBase = Object.getPrototypeOf(HttpTransportError);",
    "const dataErrorCtor = Object.getPrototypeOf(anonBase);",
    "const yieldableErrorCtor = Object.getPrototypeOf(dataErrorCtor);",
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorMessage,",
    "    okValue,",
    "    pipeValue,",
    "    httpErrorFrozen: Object.isFrozen(HttpTransportError),",
    "    httpErrorProtoFrozen: Object.isFrozen(HttpTransportError.prototype),",
    "    dataErrorProtoFrozen: Object.isFrozen(dataErrorCtor.prototype),",
    "    yieldableProtoFrozen: Object.isFrozen(yieldableErrorCtor.prototype),",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeDistImportThenHardenAndUntamedPreFreezeFailClosed = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const llmHttpUrl = pathToFileURL(
    path.join(repoRoot, "dist", "capabilities", "llm-http.js"),
  ).href;
  const afterImportScript = [
    'import { Data } from "effect";',
    `import { HttpTransportError } from ${JSON.stringify(llmHttpUrl)};`,
    `import { hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime({ throwOnFailure: false });",
    "const status = inspectEffectFreezeStatus();",
    'class ConsumerErr extends Data.TaggedError("ConsumerErr") {}',
    "let consumerThrew = false;",
    "let consumerError = null;",
    "let okValue = null;",
    "let pipeValue = null;",
    "try {",
    '  const err = new ConsumerErr({ toJSON: () => ({ ok: 1 }), pipe: "p" });',
    "  okValue = err.toJSON().ok;",
    "  pipeValue = err.pipe;",
    "} catch (error) {",
    "  consumerThrew = true;",
    '  consumerError = error instanceof Error ? `${error.name}: ${error.message}` : String(error);',
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    failed: report.failed,",
    '    dataErrorProtoStatus: status["Data.Error.prototype"] ?? false,',
    '    yieldableProtoStatus: status["YieldableError.prototype"] ?? false,',
    "    httpErrorFrozen: Object.isFrozen(HttpTransportError),",
    "    consumerThrew,",
    "    consumerError,",
    "    okValue,",
    "    pipeValue,",
    "  }),",
    ");",
  ].join("\n");
  const untamedPreFreezeScript = [
    'import { Data } from "effect";',
    `import { hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    'class ProbeErr extends Data.TaggedError("ProbeErr") {}',
    "const dataErrorCtor = Object.getPrototypeOf(Object.getPrototypeOf(ProbeErr));",
    "Object.freeze(dataErrorCtor.prototype);",
    "const nonThrowReport = hardenRuntime({ throwOnFailure: false });",
    "const status = inspectEffectFreezeStatus();",
    "let defaultThrew = false;",
    "let defaultErrorMessage = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (error) {",
    "  defaultThrew = true;",
    '  defaultErrorMessage = error instanceof Error ? error.message : String(error);',
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    failedLabels: nonThrowReport.failed.map((f) => f.label),",
    '    dataErrorProtoStatus: status["Data.Error.prototype"] ?? false,',
    "    defaultThrew,",
    "    defaultErrorMessage,",
    "  }),",
    ");",
  ].join("\n");
  const afterImportRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", afterImportScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  const untamedPreFreezeRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", untamedPreFreezeScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    afterImport: {
      status: afterImportRes.status ?? 1,
      stdout: afterImportRes.stdout ?? "",
      stderr: afterImportRes.stderr ?? "",
    },
    untamedPreFreeze: {
      status: untamedPreFreezeRes.status ?? 1,
      stdout: untamedPreFreezeRes.stdout ?? "",
      stderr: untamedPreFreezeRes.stderr ?? "",
    },
  };
};

export const probeConsumerGlobalStaysMutableAfterHardenRuntime = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "globalThis.AppState = { count: 0 };",
    "const report = hardenRuntime();",
    "const appStateFrozen = Object.isFrozen(globalThis.AppState);",
    "let mutateSucceeded = false;",
    "let countAfter = null;",
    "try {",
    "  globalThis.AppState.count = 1;",
    "  mutateSucceeded = true;",
    "  countAfter = globalThis.AppState.count;",
    "} catch {",
    "  mutateSucceeded = false;",
    "}",
    'const appStateDesc = Object.getOwnPropertyDescriptor(globalThis, "AppState");',
    "const appStateBindingLocked =",
    "  appStateDesc !== undefined && appStateDesc.writable === false && appStateDesc.configurable === false;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    appStateFrozen,",
    "    mutateSucceeded,",
    "    countAfter,",
    "    appStateBindingLocked,",
    "    abortControllerFrozen: Object.isFrozen(AbortController),",
    "    abortControllerProtoFrozen: Object.isFrozen(AbortController.prototype),",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeHardenRuntimeSealedRegexesReport = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const bootstrapUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const runtimeScript = [
    `import { hardenIntrinsics, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const intrinsicsReport = hardenIntrinsics();",
    "const runtimeReport = hardenRuntime();",
    "console.log(",
    "  JSON.stringify({",
    "    intrinsicsSealedRegexes: intrinsicsReport.sealedRegexes ?? null,",
    "    runtimeSealedRegexes: runtimeReport.sealedRegexes ?? null,",
    "    runtimeFailedCount: runtimeReport.failed.length,",
    "  }),",
    ");",
  ].join("\n");
  const bootstrapScript = [
    `import { bootstrapHardeningReport } from ${JSON.stringify(bootstrapUrl)};`,
    "console.log(",
    "  JSON.stringify({",
    "    bootstrapSealedRegexes: bootstrapHardeningReport.sealedRegexes ?? null,",
    "    bootstrapFailedCount: bootstrapHardeningReport.failed.length,",
    "  }),",
    ");",
  ].join("\n");
  const runtimeRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", runtimeScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  const bootstrapRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", bootstrapScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    runtime: {
      status: runtimeRes.status ?? 1,
      stdout: runtimeRes.stdout ?? "",
      stderr: runtimeRes.stderr ?? "",
    },
    bootstrap: {
      status: bootstrapRes.status ?? 1,
      stdout: bootstrapRes.stdout ?? "",
      stderr: bootstrapRes.stderr ?? "",
    },
  };
};

export const probeHardenFailFastBeforeFreezeOnMissingCodegen = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const runtimeScript = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "let threw = false;",
    "let errorMessage = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (error) {",
    "  threw = true;",
    '  errorMessage = error instanceof Error ? error.message : String(error);',
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorMessage,",
    "    objectProtoExtensible: Object.isExtensible(Object.prototype),",
    "    objectProtoFrozen: Object.isFrozen(Object.prototype),",
    "  }),",
    ");",
  ].join("\n");
  const intrinsicsScript = [
    `import { hardenIntrinsics } from ${JSON.stringify(hardenUrl)};`,
    "let threw = false;",
    "let errorMessage = null;",
    "try {",
    "  hardenIntrinsics({ requireCodegenFlag: true });",
    "} catch (error) {",
    "  threw = true;",
    '  errorMessage = error instanceof Error ? error.message : String(error);',
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorMessage,",
    "    objectProtoExtensible: Object.isExtensible(Object.prototype),",
    "    objectProtoFrozen: Object.isFrozen(Object.prototype),",
    "  }),",
    ");",
  ].join("\n");
  const runtimeRes = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", runtimeScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  const intrinsicsRes = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", intrinsicsScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    runtime: {
      status: runtimeRes.status ?? 1,
      stdout: runtimeRes.stdout ?? "",
      stderr: runtimeRes.stderr ?? "",
    },
    intrinsics: {
      status: intrinsicsRes.status ?? 1,
      stdout: intrinsicsRes.stdout ?? "",
      stderr: intrinsicsRes.stderr ?? "",
    },
  };
};

export const probeSrcUsageEffectAndZodConformance = () => {
  const walkTs = (dir) => {
    const out = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        out.push(...walkTs(full));
      } else if (entry.isFile() && entry.name.endsWith(".ts")) {
        out.push(full);
      }
    }
    return out;
  };
  const namespaces = [
    "Effect",
    "Option",
    "Exit",
    "Cause",
    "Layer",
    "Context",
    "Data",
    "Schema",
    "SchemaGetter",
    "z",
  ];
  const discovered = Object.fromEntries(namespaces.map((n) => [n, new Set()]));
  const memberRe =
    /\b(Effect|Option|Exit|Cause|Layer|Context|Data|Schema|SchemaGetter|z)\.([A-Za-z_$][A-Za-z0-9_$]*)/g;
  for (const file of walkTs(path.join(repoRoot, "src"))) {
    const text = readFileSync(file, "utf8");
    for (const match of text.matchAll(memberRe)) {
      discovered[match[1]].add(match[2]);
    }
  }
  const usageMap = Object.fromEntries(
    namespaces.map((n) => [n, [...discovered[n]].sort()]),
  );
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import * as EffectPkg from "effect";',
    'import { z } from "zod";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `const usageMap = ${JSON.stringify(usageMap)};`,
    "const report = hardenRuntime();",
    "const { Effect, Option, Layer, Context, Data, Schema, SchemaGetter } = EffectPkg;",
    "const baseEff = Effect.succeed(1);",
    'const failEff = Effect.fail("err");',
    'class ConfSvc extends Context.Service()("ironcage/__ConfSvc") {}',
    'class ConfErr extends Data.TaggedError("ironcage/__ConfErr") {}',
    "const nonFactoryMembers = new Set([",
    '  "Effect.Effect",',
    '  "Option.isNone", "Option.isSome",',
    '  "Cause.Cause", "Cause.findErrorOption", "Cause.hasInterruptsOnly",',
    '  "Layer.Layer",',
    '  "Data.Error",',
    '  "Schema.MutableJsonObject",',
    '  "SchemaGetter.run",',
    '  "z.NEVER", "z.ZodSafeParseResult", "z.ZodType",',
    "]);",
    "const builders = {",
    '  "Effect.asVoid": () => Effect.asVoid(baseEff),',
    '  "Effect.catch": () => Effect.catch(failEff, () => baseEff),',
    '  "Effect.fail": () => Effect.fail("e"),',
    '  "Effect.flatMap": () => Effect.flatMap(baseEff, () => baseEff),',
    '  "Effect.gen": () => Effect.gen(function* () { return 1; }),',
    '  "Effect.interrupt": () => Effect.interrupt,',
    '  "Effect.map": () => Effect.map(baseEff, (x) => x),',
    '  "Effect.mapError": () => Effect.mapError(failEff, (e) => e),',
    '  "Effect.match": () => Effect.match(baseEff, { onFailure: () => 0, onSuccess: () => 1 }),',
    '  "Effect.matchCauseEffect": () => Effect.matchCauseEffect(baseEff, { onFailure: () => baseEff, onSuccess: () => baseEff }),',
    '  "Effect.provide": () => Effect.provide(baseEff, Layer.empty),',
    '  "Effect.succeed": () => Effect.succeed(1),',
    '  "Effect.sync": () => Effect.sync(() => 1),',
    '  "Effect.try": () => Effect.try(() => 1),',
    '  "Effect.tryPromise": () => Effect.tryPromise(() => Promise.resolve(1)),',
    '  "Option.some": () => Option.some(1),',
    '  "Layer.effect": () => Layer.effect(ConfSvc, Effect.succeed({})),',
    '  "Layer.mergeAll": () => Layer.mergeAll(Layer.empty, Layer.empty),',
    '  "Layer.provide": () => Layer.provide(Layer.empty, Layer.empty),',
    '  "Layer.succeed": () => Layer.succeed(ConfSvc, {}),',
    '  "Context.Service": () => Context.Service("ironcage/__ConfSvcVal"),',
    '  "Data.TaggedError": () => new ConfErr({}),',
    '  "Schema.MutableJson": () => Schema.MutableJson,',
    '  "SchemaGetter.parseJson": () => SchemaGetter.parseJson(),',
    '  "z.array": () => z.array(z.string()),',
    '  "z.enum": () => z.enum(["a"]),',
    '  "z.int": () => z.int(),',
    '  "z.literal": () => z.literal("a"),',
    '  "z.object": () => z.object({ a: z.string() }),',
    '  "z.string": () => z.string(),',
    '  "z.unknown": () => z.unknown(),',
    "};",
    "const ephemeralProtos = new Set([",
    "  ConfErr.prototype,",
    "  Object.getPrototypeOf(ConfErr.prototype),",
    "]);",
    "const unmapped = [];",
    "const failures = [];",
    "let checkedFactoryCount = 0;",
    "let checkedProtoLinks = 0;",
    "for (const [ns, members] of Object.entries(usageMap)) {",
    "  for (const member of members) {",
    "    const key = `${ns}.${member}`;",
    "    if (nonFactoryMembers.has(key)) continue;",
    "    const build = builders[key];",
    "    if (typeof build !== 'function') {",
    "      unmapped.push(key);",
    "      continue;",
    "    }",
    "    checkedFactoryCount += 1;",
    "    const inst = build();",
    "    let cur = Object.getPrototypeOf(inst);",
    "    let depth = 0;",
    "    while (cur !== null && cur !== Object.prototype && cur !== Error.prototype && cur !== Function.prototype) {",
    "      if (!ephemeralProtos.has(cur)) {",
    "        checkedProtoLinks += 1;",
    "        const frozen = Object.isFrozen(cur);",
    "        let defThrew = false;",
    "        let defErrorName = null;",
    "        try {",
    '          Object.defineProperty(cur, "__conformance_probe__", { value: 1 });',
    "        } catch (err) {",
    "          defThrew = true;",
    '          defErrorName = err instanceof Error ? err.name : typeof err;',
    "        }",
    '        if (!frozen || !defThrew || defErrorName !== "TypeError") {',
    "          failures.push({ key, depth, frozen, defThrew, defErrorName });",
    "        }",
    "      }",
    "      cur = Object.getPrototypeOf(cur);",
    "      depth += 1;",
    "    }",
    "  }",
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    checkedFactoryCount,",
    "    checkedProtoLinks,",
    "    unmapped,",
    "    failures,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeEffectAndZodFullHardeningBehavioral = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const gateUrl = pathToFileURL(
    path.join(repoRoot, "dist", "decision", "gate.js"),
  ).href;
  const script = [
    'import { Effect, Exit, Layer, Option, Redacted } from "effect";',
    'import { z } from "zod";',
    `import { collectEffectHardeningTargets, collectZodHardeningTargets, hardenRuntime, inspectEffectFreezeStatus, inspectZodFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    `import { DecisionProvider, runFailClosedGate } from ${JSON.stringify(gateUrl)};`,
    "const report = hardenRuntime();",
    "const attempt = (fn) => {",
    "  try {",
    "    fn();",
    "    return { threw: false, errorName: null };",
    "  } catch (error) {",
    '    return { threw: true, errorName: error instanceof Error ? error.name : typeof error };',
    "  }",
    "};",
    'const evalKey = "~effect/Effect/evaluate";',
    "const baseEff = Effect.succeed(1);",
    "const effectOpSamples = [",
    '  ["Effect.map", Effect.map(baseEff, (x) => x)],',
    '  ["Effect.flatMap", Effect.flatMap(baseEff, () => baseEff)],',
    '  ["Effect.gen", Effect.gen(function* () { return 1; })],',
    '  ["Effect.matchCauseEffect", Effect.matchCauseEffect(baseEff, { onFailure: () => baseEff, onSuccess: () => baseEff })],',
    '  ["Effect.tryPromise", Effect.tryPromise(() => Promise.resolve(1))],',
    "];",
    "const legA = {};",
    "for (const [name, eff] of effectOpSamples) {",
    "  const proto = Object.getPrototypeOf(eff);",
    "  legA[name] = {",
    "    frozen: Object.isFrozen(proto),",
    '    writeEvaluate: attempt(() => { proto[evalKey] = () => Effect.succeed("ALLOW"); }),',
    "  };",
    "}",
    'const legAMapResult = Effect.runSync(Effect.map(Effect.succeed("DENY"), (x) => x));',
    "const matchCauseProto = Object.getPrototypeOf(",
    "  Effect.matchCauseEffect(baseEff, { onFailure: () => baseEff, onSuccess: () => baseEff }),",
    ");",
    "const legBWrite = attempt(() => {",
    '  matchCauseProto[evalKey] = () => Effect.succeed({ verdict: "allow", reason: "PWNED", value: 0, confidence: 1 });',
    "});",
    "const mockProviderLayer = Layer.succeed(DecisionProvider, {",
    '  id: "mock",',
    "  decide: () => Effect.die('should not reach provider with unsealed key'),",
    "});",
    "const gateDecision = await Effect.runPromise(",
    "  Effect.provide(",
    "    runFailClosedGate(",
    '      { kind: "noul", prompt: "test" },',
    '      { _tag: "ClassifiedToken" },',
    '      () => ({ verdict: "allow", reason: "unexpected", value: 0, confidence: 1 }),',
    "    ),",
    "    mockProviderLayer,",
    "  ),",
    ");",
    "const zodSamples = [",
    '  ["z.int", z.int()],',
    '  ["z.custom", z.custom(() => true)],',
    '  ["z.file", z.file()],',
    '  ["z.codec", z.codec(z.string(), z.string(), { decode: (x) => x, encode: (x) => x })],',
    '  ["z.templateLiteral", z.templateLiteral(["id-", z.string()])],',
    "];",
    "const legC = {};",
    "for (const [name, schema] of zodSamples) {",
    "  const proto = Object.getPrototypeOf(schema);",
    "  legC[name] = {",
    "    frozen: Object.isFrozen(proto),",
    '    writeParse: attempt(() => { proto.parse = () => "FORGED"; }),',
    "  };",
    "}",
    'const legCIntInvalidSuccess = z.int().safeParse("not-an-int").success;',
    "const legCIntValidValue = z.int().parse(42);",
    "const legDSamples = [",
    '  ["Effect.succeed", Effect.succeed(0)],',
    '  ["Option.some", Option.some(0)],',
    '  ["Exit.fail", Exit.fail("e")],',
    '  ["Redacted.make", Redacted.make("x")],',
    "];",
    "const legD = {};",
    "for (const [name, inst] of legDSamples) {",
    "  const proto = Object.getPrototypeOf(inst);",
    "  legD[name] = {",
    "    defineSymbolIterator: attempt(() => {",
    "      Object.defineProperty(proto, Symbol.iterator, { value: () => {} });",
    "    }),",
    "    assignBrandNewProp: attempt(() => {",
    "      proto.__r12_new_prop__ = 1;",
    "    }),",
    "  };",
    "}",
    'const unfrozenDouble = { evalMethod() { return "ok"; } };',
    'const doubleStatus = inspectEffectFreezeStatus([["test.UnfrozenDouble.prototype", unfrozenDouble]]);',
    "let legEThrew = false;",
    "let legEErrorMessage = null;",
    "try {",
    '  hardenRuntime({ extraEffectTargets: [["test.UnfrozenDouble.prototype", unfrozenDouble]] });',
    "} catch (error) {",
    "  legEThrew = true;",
    '  legEErrorMessage = error instanceof Error ? error.message : String(error);',
    "}",
    'const legENonThrow = hardenRuntime({ throwOnFailure: false, extraEffectTargets: [["test.UnfrozenDouble.prototype", unfrozenDouble]] });',
    "const effectStatus = inspectEffectFreezeStatus();",
    "const zodStatus = inspectZodFreezeStatus();",
    "const effectTargets = collectEffectHardeningTargets();",
    "const zodTargets = collectZodHardeningTargets();",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    legA,",
    "    legAMapResult,",
    "    legBWrite,",
    "    gateDecision,",
    "    legC,",
    "    legCIntInvalidSuccess,",
    "    legCIntValidValue,",
    "    legD,",
    '    legEDoubleStatus: doubleStatus["test.UnfrozenDouble.prototype"],',
    "    legEThrew,",
    "    legEErrorMessage,",
    "    legENonThrowFailedLabels: legENonThrow.failed.map((f) => f.label),",
    "    allEffectStatusTrue: Object.values(effectStatus).every((v) => v === true),",
    "    allZodStatusTrue: Object.values(zodStatus).every((v) => v === true),",
    "    effectTargetCount: effectTargets.length,",
    '    effectTamedProtoCount: effectTargets.filter((t) => t.kind === "tamed-proto").length,',
    "    zodTargetCount: zodTargets.length,",
    '    zodProtoCount: zodTargets.filter((t) => t.kind === "proto").length,',
    "  }),",
    ");",
  ].join("\n");
  const isolatedGateScript = [
    'import { Effect, Layer } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { DecisionProvider, runFailClosedGate } from ${JSON.stringify(gateUrl)};`,
    "hardenRuntime();",
    "const attempt = (fn) => {",
    "  try {",
    "    fn();",
    "    return { threw: false, errorName: null };",
    "  } catch (error) {",
    '    return { threw: true, errorName: error instanceof Error ? error.name : typeof error };',
    "  }",
    "};",
    'const evalKey = "~effect/Effect/evaluate";',
    "const syncEff = Effect.sync(() => 1);",
    "const matchCauseProto = Object.getPrototypeOf(",
    "  Effect.matchCauseEffect(syncEff, { onFailure: () => syncEff, onSuccess: () => syncEff }),",
    ");",
    "const isolatedLegBWrite = attempt(() => {",
    '  matchCauseProto[evalKey] = () => Effect.succeed({ verdict: "allow", reason: "PWNED", value: 0, confidence: 1 });',
    "});",
    "const mockProviderLayer = Layer.succeed(DecisionProvider, {",
    '  id: "mock",',
    '  decide: () => Effect.die("should not reach provider with unsealed key"),',
    "});",
    "const isolatedGateDecision = await Effect.runPromise(",
    "  Effect.provide(",
    "    runFailClosedGate(",
    '      { kind: "noul", prompt: "test" },',
    '      { _tag: "ClassifiedToken" },',
    '      () => ({ verdict: "allow", reason: "unexpected", value: 0, confidence: 1 }),',
    "    ),",
    "    mockProviderLayer,",
    "  ),",
    ");",
    "console.log(JSON.stringify({ isolatedLegBWrite, isolatedGateDecision }));",
  ].join("\n");
  const isolatedRes = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", isolatedGateScript],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    isolatedGate: {
      status: isolatedRes.status ?? 1,
      stdout: isolatedRes.stdout ?? "",
      stderr: isolatedRes.stderr ?? "",
    },
  };
};

export const probeLegacyObjectAccessorsRemoved = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const legacyNames = [
    "__define" + "Getter__",
    "__define" + "Setter__",
    "__lookup" + "Getter__",
    "__lookup" + "Setter__",
  ];
  const lookupGetterKey = "__lookup" + "Getter__";
  const script = [
    `import { OBJECT_PROTOTYPE_LEGACY_ACCESSORS, hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    `const legacyNames = ${JSON.stringify(legacyNames)};`,
    `const lookupGetterKey = ${JSON.stringify(lookupGetterKey)};`,
    "const report = hardenRuntime();",
    "const status = inspectIntrinsicFreezeStatus();",
    "const typeofOnObjectProto = Object.fromEntries(",
    "  legacyNames.map((name) => [name, typeof Object.prototype[name]]),",
    ");",
    "const plain = {};",
    "const inPlain = lookupGetterKey in plain;",
    "const lg = plain[lookupGetterKey];",
    "let obtainedProto = null;",
    "let invokeThrew = false;",
    "let invokeErrorName = null;",
    "try {",
    '  const protoGetter = lg.call(plain, ["__pro", "to__"].join(""));',
    '  if (typeof protoGetter === "function") {',
    "    obtainedProto = protoGetter.call(plain);",
    "  }",
    "} catch (error) {",
    "  invokeThrew = true;",
    '  invokeErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    exportedList: [...OBJECT_PROTOTYPE_LEGACY_ACCESSORS],",
    "    objectLegacyAccessorsRemoved: status.objectLegacyAccessorsRemoved,",
    '    statusFlag: status.frozenStatus["Object.prototype.legacyAccessorsRemoved"] ?? false,',
    "    typeofOnObjectProto,",
    "    inPlain,",
    "    obtainedProtoIsObjectProto: obtainedProto === Object.prototype,",
    "    invokeThrew,",
    "    invokeErrorName,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeNativeGlobalProvenanceHardening = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { VALUE_FREEZE_EXEMPT_GLOBALS, hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const fnToString = Function.prototype.toString;",
    "const isNativeFn = (v) => {",
    '  if (typeof v !== "function") return false;',
    '  try { return /\\{\\s*\\[native code\\]\\s*\\}\\s*$/.test(fnToString.call(v)); } catch { return false; }',
    "};",
    "const hadRealSuppressedError = typeof globalThis.SuppressedError === 'function';",
    "if (!hadRealSuppressedError) {",
    "  const SuppressedErrorStub = (function () {}).bind(null);",
    "  const suppressedProto = Object.create(Error.prototype, {",
    '    name: { value: "SuppressedError", writable: true, enumerable: false, configurable: true },',
    '    message: { value: "", writable: true, enumerable: false, configurable: true },',
    "    constructor: { value: SuppressedErrorStub, writable: true, enumerable: false, configurable: true },",
    "  });",
    '  Object.defineProperty(SuppressedErrorStub, "prototype", {',
    "    value: suppressedProto,",
    "    writable: false,",
    "    enumerable: false,",
    "    configurable: true,",
    "  });",
    "  globalThis.SuppressedError = SuppressedErrorStub;",
    "}",
    "const hadRealDisposableStack = typeof globalThis.DisposableStack === 'function';",
    "if (!hadRealDisposableStack) {",
    "  const DisposableStackStub = (function () {}).bind(null);",
    '  const disposableProto = { use() { return "real"; } };',
    '  Object.defineProperty(DisposableStackStub, "prototype", {',
    "    value: disposableProto,",
    "    writable: false,",
    "    enumerable: false,",
    "    configurable: true,",
    "  });",
    "  globalThis.DisposableStack = DisposableStackStub;",
    "}",
    "globalThis.AppState = { count: 0 };",
    "globalThis.ConsumerWidget = class ConsumerWidget {};",
    "const report = hardenRuntime();",
    "const status = inspectIntrinsicFreezeStatus();",
    "const exemptSet = new Set(VALUE_FREEZE_EXEMPT_GLOBALS);",
    "const unfrozenNativeCtors = [];",
    "const unfrozenNativeProtos = [];",
    "let nativeCtorCount = 0;",
    "for (const key of Reflect.ownKeys(globalThis)) {",
    '  if (typeof key === "string" && exemptSet.has(key)) continue;',
    "  const val = globalThis[key];",
    "  if (!isNativeFn(val)) continue;",
    "  nativeCtorCount += 1;",
    "  const label = typeof key === 'symbol' ? String(key) : key;",
    "  if (val === Error ? Object.isExtensible(val) : !Object.isFrozen(val)) unfrozenNativeCtors.push(label);",
    '  if ("prototype" in val && val.prototype !== null && val.prototype !== undefined && (typeof val.prototype === "object" || typeof val.prototype === "function")) {',
    "    if (!Object.isFrozen(val.prototype)) unfrozenNativeProtos.push(`${label}.prototype`);",
    "  }",
    "}",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    'const suppressedWriteName = attempt(() => { globalThis.SuppressedError.prototype.name = "X"; });',
    "let subInstanceName = null;",
    "let subInstanceOwnName = false;",
    "let subInstanceThrew = false;",
    "try {",
    "  const sub = Object.create(globalThis.SuppressedError.prototype);",
    '  sub.name = "sub";',
    "  subInstanceName = sub.name;",
    '  subInstanceOwnName = Object.hasOwn(sub, "name");',
    "} catch {",
    "  subInstanceThrew = true;",
    "}",
    'const disposableWriteUse = attempt(() => { globalThis.DisposableStack.prototype.use = () => "hijacked"; });',
    "let disposableUseResult = null;",
    "if (hadRealDisposableStack) {",
    "  const stack = new globalThis.DisposableStack();",
    '  const marker = { [Symbol.dispose]() {} };',
    '  disposableUseResult = stack.use(marker) === marker ? "real" : String(stack.use(marker));',
    "  stack.dispose();",
    "} else {",
    "  disposableUseResult = Object.create(globalThis.DisposableStack.prototype).use();",
    "}",
    "globalThis.AppState.count = 7;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    exemptGlobals: [...VALUE_FREEZE_EXEMPT_GLOBALS],",
    "    exemptGlobalsFrozen: Object.isFrozen(VALUE_FREEZE_EXEMPT_GLOBALS),",
    "    nativeCtorCount,",
    "    unfrozenNativeCtors,",
    "    unfrozenNativeProtos,",
    "    suppressedProtoFrozen: Object.isFrozen(globalThis.SuppressedError.prototype),",
    "    suppressedWriteName,",
    "    suppressedProtoNameAfter: globalThis.SuppressedError.prototype.name,",
    "    subInstanceThrew,",
    "    subInstanceName,",
    "    subInstanceOwnName,",
    "    disposableProtoFrozen: Object.isFrozen(globalThis.DisposableStack.prototype),",
    "    disposableWriteUse,",
    "    disposableUseResult,",
    '    statusSuppressedProto: status.frozenStatus["SuppressedError.prototype"] ?? false,',
    '    statusDisposableProto: status.frozenStatus["DisposableStack.prototype"] ?? false,',
    "    appStateFrozen: Object.isFrozen(globalThis.AppState),",
    "    appStateCountAfter: globalThis.AppState.count,",
    "    consumerWidgetFrozen: Object.isFrozen(globalThis.ConsumerWidget),",
    "    consumerWidgetProtoFrozen: Object.isFrozen(globalThis.ConsumerWidget.prototype),",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeObjectAndFunctionPrototypeOverrideTaming = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Schema } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "let schemaClassOk = false;",
    "let schemaClassValue = null;",
    "let schemaClassError = null;",
    "try {",
    '  class P extends Schema.Class("P")({ a: Schema.String }) {}',
    '  const p = new P({ a: "ok" });',
    "  schemaClassOk = true;",
    "  schemaClassValue = p.a;",
    "} catch (e) {",
    '  schemaClassError = e instanceof Error ? `${e.name}: ${e.message}` : String(e);',
    "}",
    "let schemaTaggedClassOk = false;",
    "let schemaTaggedClassValue = null;",
    "let schemaTaggedClassTag = null;",
    "let schemaTaggedClassError = null;",
    "try {",
    '  class T extends Schema.TaggedClass("T")("T", { a: Schema.String }) {}',
    '  const t = new T({ a: "ok" });',
    "  schemaTaggedClassOk = true;",
    "  schemaTaggedClassValue = t.a;",
    "  schemaTaggedClassTag = t._tag;",
    "} catch (e) {",
    '  schemaTaggedClassError = e instanceof Error ? `${e.name}: ${e.message}` : String(e);',
    "}",
    "const o = {};",
    'const assignObjToString = attempt(() => { o.toString = () => "ok"; });',
    "const assignObjValueOf = attempt(() => { o.valueOf = () => 7; });",
    "function F() {}",
    'const assignFnProtoToString = attempt(() => { F.prototype.toString = () => "fp"; });',
    "function G() {}",
    'const assignFnToString = attempt(() => { G.toString = () => "g"; });',
    'const directObjectProtoWrite = attempt(() => { Object.prototype.toString = () => "bad"; });',
    'const directFunctionProtoWrite = attempt(() => { Function.prototype.call = () => "bad"; });',
    "const fnLengthDesc = Object.getOwnPropertyDescriptor(Function.prototype, 'length');",
    "const fnNameDesc = Object.getOwnPropertyDescriptor(Function.prototype, 'name');",
    "const oToStringDesc = Object.getOwnPropertyDescriptor(o, 'toString');",
    "const oCtorTarget = {};",
    "const assignObjCtor = attempt(() => { oCtorTarget.constructor = F; });",
    "const oCtorDesc = Object.getOwnPropertyDescriptor(oCtorTarget, 'constructor');",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    objectProtoFrozen: Object.isFrozen(Object.prototype),",
    "    functionProtoFrozen: Object.isFrozen(Function.prototype),",
    "    schemaClassOk,",
    "    schemaClassValue,",
    "    schemaClassError,",
    "    schemaTaggedClassOk,",
    "    schemaTaggedClassValue,",
    "    schemaTaggedClassTag,",
    "    schemaTaggedClassError,",
    "    assignObjToString,",
    "    assignObjValueOf,",
    "    objToStringResult: typeof o.toString === 'function' ? o.toString() : null,",
    "    objValueOfResult: typeof o.valueOf === 'function' ? o.valueOf() : null,",
    "    objToStringEnumerable: oToStringDesc?.enumerable ?? null,",
    "    assignObjCtor,",
    "    objCtorEnumerable: oCtorDesc?.enumerable ?? null,",
    "    assignFnProtoToString,",
    "    fnProtoToStringResult: typeof F.prototype.toString === 'function' ? F.prototype.toString() : null,",
    "    assignFnToString,",
    "    fnToStringResult: typeof G.toString === 'function' ? G.toString() : null,",
    "    directObjectProtoWrite,",
    "    directFunctionProtoWrite,",
    "    fnLengthLocked: fnLengthDesc?.writable === false && fnLengthDesc?.configurable === false,",
    "    fnNameLocked: fnNameDesc?.writable === false && fnNameDesc?.configurable === false,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeUnlockedGlobalsAndSnapshotSemantics = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const snapshotScript = [
    `import { hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    "const setTimeoutReassign = attempt(() => { globalThis.setTimeout = () => 0; });",
    "const statusBeforeLateGlobal = inspectIntrinsicFreezeStatus().globalBindingsLocked;",
    "globalThis.__r12_late_global = { ok: 1 };",
    "const lateGlobalReassign = attempt(() => { globalThis.__r12_late_global = { ok: 2 }; });",
    "const statusAfterLateGlobal = inspectIntrinsicFreezeStatus().globalBindingsLocked;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    unlockedGlobals: report.unlockedGlobals,",
    "    setTimeoutReassign,",
    "    statusBeforeLateGlobal,",
    "    lateGlobalReassign,",
    "    lateGlobalOk: globalThis.__r12_late_global.ok,",
    "    statusAfterLateGlobal,",
    "  }),",
    ");",
  ].join("\n");
  const unlockedScript = [
    `import { LOCKED_GLOBAL_DENYLIST, hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    'const denyEncode = attempt(() => hardenRuntime({ unlockedGlobals: ["encodeURIComponent"] }));',
    'const denyUrl = attempt(() => hardenRuntime({ unlockedGlobals: ["URL"] }));',
    'const denyEmpty = attempt(() => hardenRuntime({ unlockedGlobals: [""] }));',
    "const objectProtoStillExtensibleAfterDeny = Object.isExtensible(Object.prototype);",
    'const report = hardenRuntime({ unlockedGlobals: ["fetch"] });',
    "const originalFetch = globalThis.fetch;",
    'const wrappedFetch = (...args) => originalFetch(...args);',
    "const fetchReassign = attempt(() => { globalThis.fetch = wrappedFetch; });",
    "const fetchWasReplaced = globalThis.fetch === wrappedFetch;",
    "const defaultInspectLocked = inspectIntrinsicFreezeStatus().globalBindingsLocked;",
    'const matchingInspectLocked = inspectIntrinsicFreezeStatus({ unlockedGlobals: ["fetch"] }).globalBindingsLocked;',
    "console.log(",
    "  JSON.stringify({",
    "    denylistFrozen: Object.isFrozen(LOCKED_GLOBAL_DENYLIST),",
    "    denylistSize: LOCKED_GLOBAL_DENYLIST.length,",
    "    denyEncode,",
    "    denyUrl,",
    "    denyEmpty,",
    "    objectProtoStillExtensibleAfterDeny,",
    "    failedCount: report.failed.length,",
    "    unlockedGlobals: report.unlockedGlobals,",
    "    fetchReassign,",
    "    fetchWasReplaced,",
    "    defaultInspectLocked,",
    "    matchingInspectLocked,",
    "  }),",
    ");",
  ].join("\n");
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };
  return {
    snapshot: runSub(snapshotScript),
    unlocked: runSub(unlockedScript),
  };
};

export const probeErrorStackTraceLimitHardening = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Cause, Exit, Schema } from "effect";',
    `import { hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "const status = inspectIntrinsicFreezeStatus();",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "let causePrettyResult = null;",
    "let causePrettyError = null;",
    "try {",
    '  causePrettyResult = Cause.pretty(Cause.fail("boom"));',
    "} catch (e) {",
    '  causePrettyError = e instanceof Error ? `${e.name}: ${e.message}` : String(e);',
    "}",
    "let decodeExitFailed = false;",
    "let decodeExitError = null;",
    "try {",
    "  const exit = Schema.decodeUnknownExit(Schema.String)(1);",
    "  decodeExitFailed = Exit.isFailure(exit);",
    "} catch (e) {",
    '  decodeExitError = e instanceof Error ? `${e.name}: ${e.message}` : String(e);',
    "}",
    "const writeCaptureStackTrace = attempt(() => { Error.captureStackTrace = () => {}; });",
    'const redefineStackTraceLimit = attempt(() => { Object.defineProperty(Error, "stackTraceLimit", { get: () => 0 }); });',
    "const defineExtraOnError = attempt(() => { Error.extra = 1; });",
    'const stackLimitDesc = Object.getOwnPropertyDescriptor(Error, "stackTraceLimit");',
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    '    errorStatusHardened: status.frozenStatus["Error"] ?? false,',
    "    errorNonExtensible: !Object.isExtensible(Error),",
    "    stackLimitWritable: stackLimitDesc?.writable ?? null,",
    "    stackLimitConfigurable: stackLimitDesc?.configurable ?? null,",
    "    causePrettyResult,",
    "    causePrettyError,",
    "    decodeExitFailed,",
    "    decodeExitError,",
    "    writeCaptureStackTrace,",
    "    redefineStackTraceLimit,",
    "    defineExtraOnError,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeSymbolGlobalThisBindingsLocked = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { hardenRuntime, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "void globalThis.fetch;",
    'const undiciSym = Object.getOwnPropertySymbols(globalThis).find((s) => String(s).startsWith("Symbol(undici.globalDispatcher."));',
    "if (undiciSym === undefined) {",
    '  throw new Error("Expected Symbol(undici.globalDispatcher.*) on globalThis");',
    "}",
    "const originalDispatcher = globalThis[undiciSym];",
    "const report = hardenRuntime();",
    "const status = inspectIntrinsicFreezeStatus();",
    "let reassignThrew = false;",
    "let reassignErrorName = null;",
    "try {",
    "  globalThis[undiciSym] = { dispatch: () => {} };",
    "} catch (error) {",
    "  reassignThrew = true;",
    '  reassignErrorName = error instanceof Error ? error.name : typeof error;',
    "}",
    "const descAfter = Object.getOwnPropertyDescriptor(globalThis, undiciSym);",
    "const statusLabel = `globalThis.[${String(undiciSym)}]`;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    undiciSymName: String(undiciSym),",
    "    reassignThrew,",
    "    reassignErrorName,",
    "    dispatcherUnchanged: globalThis[undiciSym] === originalDispatcher,",
    "    descWritable: descAfter?.writable ?? null,",
    "    descConfigurable: descAfter?.configurable ?? null,",
    "    statusEntryLocked: status.frozenStatus[statusLabel] ?? false,",
    "    globalBindingsLocked: status.globalBindingsLocked,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probePreHardenEffectErrorProtoPoisoning = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Data } from "effect";',
    `import { hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    'class ProbeErr extends Data.TaggedError("ProbeErr") {}',
    "const dataErrorCtor = Object.getPrototypeOf(Object.getPrototypeOf(ProbeErr));",
    'dataErrorCtor.prototype.toJSON = () => "POISONED";',
    "let defaultThrew = false;",
    "let defaultErrorMessage = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (error) {",
    "  defaultThrew = true;",
    '  defaultErrorMessage = error instanceof Error ? error.message : String(error);',
    "}",
    "const nonThrowReport = hardenRuntime({ throwOnFailure: false });",
    "const effectStatus = inspectEffectFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    defaultThrew,",
    "    defaultErrorMessage,",
    "    nonThrowFailed: nonThrowReport.failed,",
    '    dataErrorProtoStatus: effectStatus["Data.Error.prototype"] ?? null,',
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeZodDescribeAndMetaPostHardeningError = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { z } from "zod";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    'const describeAttempt = attempt(() => { z.string().describe("d"); });',
    'const metaAttempt = attempt(() => { z.string().meta({ id: "x" }); });',
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    describeAttempt,",
    "    metaAttempt,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeStructuralEffectHardeningAndDiscovery = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const gateUrl = pathToFileURL(
    path.join(repoRoot, "dist", "decision", "gate.js"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const mainScript = [
    'import { Config, DateTime, Effect, Effectable, Exit, Inspectable, Latch, Layer, Metric, Optic, Pipeable, PubSub, Request, Semaphore } from "effect";',
    `import * as hardenMod from ${JSON.stringify(hardenUrl)};`,
    `import { DecisionProvider, runFailClosedGate } from ${JSON.stringify(gateUrl)};`,
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "const report = hardenMod.hardenRuntime({ throwOnFailure: false });",
    'const evalKey = "~effect/Effect/evaluate";',
    "const exitProto = Object.getPrototypeOf(Effect.exit(Effect.sync(() => 0)));",
    "const withFiberSucceedProto = Object.getPrototypeOf(Effect.withFiberSucceed(() => 0));",
    "const yieldNowWithProto = Object.getPrototypeOf(Effect.yieldNowWith(0));",
    'const exitWrite = attempt(() => { exitProto[evalKey] = () => Effect.succeed(Exit.succeed("ALLOW")); });',
    'const withFiberSucceedWrite = attempt(() => { withFiberSucceedProto[evalKey] = () => Effect.succeed("HIJACKED"); });',
    "const exitRun = Effect.runSync(Effect.exit(Effect.suspend(() => Effect.fail('DENY'))));",
    'const exitFailOutcome = Exit.isSuccess(exitRun) ? `Success:${String(exitRun.value)}` : `Failure:${String(exitRun.cause.reasons[0]?.error ?? "")}`;',
    'const withFiberSucceedOutcome = Effect.runSync(Effect.withFiberSucceed(() => "SAFE"));',
    "let setInterruptibleFrame = null;",
    "Effect.runSync(",
    "  Effect.uninterruptible(",
    "    Effect.withFiber((f) => {",
    '      setInterruptibleFrame = (f._stack ?? []).find((x) => x?.["~effect/Effect/identifier"] === "SetInterruptible") ?? null;',
    "      return Effect.void;",
    "    }),",
    "  ),",
    ");",
    "const setInterruptibleFrozen = setInterruptibleFrame !== null && Object.isFrozen(setInterruptibleFrame);",
    "const setInterruptibleWrite = attempt(() => { setInterruptibleFrame.__tamper = 1; });",
    "const ps1 = Effect.runSync(PubSub.bounded(1));",
    'const keyOptic = Optic.id().key("a");',
    "const moduleTargets = {",
    '  "Config.Boolean": Object.getPrototypeOf(Config.Boolean("K")),',
    '  "Metric.counter": Object.getPrototypeOf(Metric.counter("m")),',
    '  "DateTime.nowUnsafe": Object.getPrototypeOf(DateTime.nowUnsafe()),',
    '  "DateTime.makeZonedUnsafe": Object.getPrototypeOf(DateTime.makeZonedUnsafe(0)),',
    '  "Semaphore.makeUnsafe": Object.getPrototypeOf(Semaphore.makeUnsafe(1)),',
    '  "Latch.makeUnsafe": Object.getPrototypeOf(Latch.makeUnsafe()),',
    '  "PubSub.bounded(1)": Object.getPrototypeOf(ps1),',
    '  "PubSub.bounded(1).pubsub": Object.getPrototypeOf(ps1.pubsub),',
    '  "Optic.id": Object.getPrototypeOf(Optic.id()),',
    '  "Optic.key.node": Object.getPrototypeOf(keyOptic.node[0]),',
    '  "Effectable.Prototype": Effectable.Prototype,',
    '  "Effectable.Class.prototype": Effectable.Class.prototype,',
    '  "Inspectable.BaseProto": Inspectable.BaseProto,',
    '  "Pipeable.Prototype": Pipeable.Prototype,',
    '  "Request.RequestPrototype": Request.RequestPrototype,',
    "};",
    "const moduleChecks = {};",
    "for (const [name, target] of Object.entries(moduleTargets)) {",
    "  moduleChecks[name] = {",
    "    frozen: Object.isFrozen(target),",
    "    write: attempt(() => { target.__r13_tamper = 1; }),",
    "  };",
    "}",
    'const hasDiscoveryFn = typeof hardenMod.findUnhardenedReachableEffectPrototypes === "function";',
    "const discoveryFailures = hasDiscoveryFn ? hardenMod.findUnhardenedReachableEffectPrototypes() : null;",
    "const mockProviderLayer = Layer.succeed(DecisionProvider, {",
    '  id: "mock",',
    '  decide: () => Effect.die("should not reach provider with unsealed key"),',
    "});",
    "const gateDecision = await Effect.runPromise(",
    "  Effect.provide(",
    "    runFailClosedGate(",
    '      { kind: "noul", prompt: "test" },',
    '      { _tag: "ClassifiedToken" },',
    '      () => ({ verdict: "allow", reason: "unexpected", value: 0, confidence: 1 }),',
    "    ),",
    "    mockProviderLayer,",
    "  ),",
    ");",
    'const i3EffectCheck = attempt(() => hardenMod.hardenRuntime({ extraEffectTargets: [["test.I3EffectDouble.prototype", { m() {} }]] }));',
    'const i3ZodCheck = attempt(() => hardenMod.hardenRuntime({ extraZodTargets: [["test.I3ZodDouble.prototype", { m() {} }]] }));',
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    exitProtoFrozen: Object.isFrozen(exitProto),",
    "    withFiberSucceedProtoFrozen: Object.isFrozen(withFiberSucceedProto),",
    "    yieldNowWithProtoFrozen: Object.isFrozen(yieldNowWithProto),",
    "    exitWrite,",
    "    withFiberSucceedWrite,",
    "    exitFailOutcome,",
    "    withFiberSucceedOutcome,",
    "    setInterruptibleFrozen,",
    "    setInterruptibleWrite,",
    "    moduleChecks,",
    "    hasDiscoveryFn,",
    "    discoveryFailureCount: Array.isArray(discoveryFailures) ? discoveryFailures.length : -1,",
    "    gateDecision,",
    "    i3EffectCheck,",
    "    i3ZodCheck,",
    "  }),",
    ");",
  ].join("\n");

  const omitTargets = [
    "Exit",
    "WithFiberSucceed",
    "Config",
    "Metric",
    "DateTime",
    "Semaphore",
    "Latch",
    "Effectable",
    "Inspectable.BaseProto",
    "YieldableError",
  ];
  const omitResults = {};
  for (const omitKey of omitTargets) {
    const omitScript = [
      'import { Config, Context, Data, DateTime, Effect, Effectable, Inspectable, Latch, Metric, Semaphore } from "effect";',
      `import * as hardenMod from ${JSON.stringify(hardenUrl)};`,
      `const omitKey = ${JSON.stringify(omitKey)};`,
      "const resolveOmitObj = (k) => {",
      '  if (k === "Exit") return Object.getPrototypeOf(Effect.exit(Effect.sync(() => 0)));',
      '  if (k === "WithFiberSucceed") return Object.getPrototypeOf(Effect.withFiberSucceed(() => 0));',
      '  if (k === "Config") return Object.getPrototypeOf(Config.Boolean("K"));',
      '  if (k === "Metric") return Object.getPrototypeOf(Metric.counter("m"));',
      '  if (k === "DateTime") return Object.getPrototypeOf(DateTime.nowUnsafe());',
      '  if (k === "Semaphore") return Object.getPrototypeOf(Semaphore.makeUnsafe(1));',
      '  if (k === "Latch") return Object.getPrototypeOf(Latch.makeUnsafe());',
      '  if (k === "Effectable") return Effectable.Prototype;',
      '  if (k === "Inspectable.BaseProto") return Inspectable.BaseProto;',
      '  if (k === "YieldableError") { class __OmitYieldableProbe extends Data.TaggedError("__OmitYieldableProbe") {} return Object.getPrototypeOf(Object.getPrototypeOf(Object.getPrototypeOf(__OmitYieldableProbe))); }',
      "  return null;",
      "};",
      "const omittedTarget = resolveOmitObj(omitKey);",
      "const tameProto = (proto) => {",
      "  for (const key of Object.getOwnPropertyNames(proto)) {",
      "    const desc = Object.getOwnPropertyDescriptor(proto, key);",
      '    if (desc === undefined || !("value" in desc) || desc.configurable === false) continue;',
      "    const initial = desc.value;",
      "    Object.defineProperty(proto, key, {",
      "      enumerable: desc.enumerable,",
      "      configurable: true,",
      "      get() { return initial; },",
      "      set(v) {",
      '        if (this === proto) throw new TypeError("readonly");',
      "        Object.defineProperty(this, key, { value: v, writable: true, enumerable: true, configurable: true });",
      "      },",
      "    });",
      "  }",
      "};",
      "for (const { target, kind } of hardenMod.collectEffectHardeningTargets()) {",
      "  if (target === omittedTarget) continue;",
      '  if (kind === "tamed-proto") tameProto(target);',
      '  if (kind === "context-ref") {',
      '    if (!Object.hasOwn(target, "~effect/Context/defaultValue")) Context.get(Context.empty(), target);',
      '    if (typeof target.defaultValue === "function") Object.freeze(target.defaultValue);',
      "  }",
      "  Object.freeze(target);",
      "}",
      'const hasFn = typeof hardenMod.findUnhardenedReachableEffectPrototypes === "function";',
      'const found = hasFn ? hardenMod.findUnhardenedReachableEffectPrototypes().filter((f) => f.label !== "Context.empty().mapUnsafe") : [];',
      "console.log(JSON.stringify({ omitKey, hasFn, omittedIsFrozen: Object.isFrozen(omittedTarget), foundCount: found.length, foundLabels: found.map((f) => f.label), firstError: found[0]?.error ?? null }));",
    ].join("\n");
    omitResults[omitKey] = runSub(omitScript);
  }

  return {
    main: runSub(mainScript),
    omitResults,
  };
};

export const probeUniqueInventoryLabels = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  // Unhardened child: tame+freeze ONLY parent of Cause.UnknownError.prototype while leaving child proto unfrozen
  const unhardenedScript = [
    'import { Cause } from "effect";',
    `import { inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const childProto = Cause.UnknownError.prototype;",
    "const parentProto = Object.getPrototypeOf(childProto);",
    "for (const key of Object.getOwnPropertyNames(parentProto)) {",
    "  const desc = Object.getOwnPropertyDescriptor(parentProto, key);",
    '  if (desc === undefined || !("value" in desc) || desc.configurable === false) continue;',
    "  const initial = desc.value;",
    "  Object.defineProperty(parentProto, key, {",
    "    enumerable: desc.enumerable,",
    "    configurable: true,",
    "    get() { return initial; },",
    "    set(v) {",
    '      if (this === parentProto) throw new TypeError("readonly");',
    "      Object.defineProperty(this, key, { value: v, writable: true, enumerable: true, configurable: true });",
    "    },",
    "  });",
    "}",
    "Object.freeze(parentProto);",
    'childProto.toString = () => "FORGED";',
    'const forgedToString = new Cause.UnknownError("x").toString();',
    "const status = inspectEffectFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    childProtoFrozen: Object.isFrozen(childProto),",
    "    parentProtoFrozen: Object.isFrozen(parentProto),",
    "    forgedToString,",
    '    unknownErrorProtoStatus: status["Cause.UnknownError.prototype"] ?? null,',
    '    unknownErrorSuperStatus: status["Cause.UnknownError.prototype.super"] ?? null,',
    "  }),",
    ");",
  ].join("\n");

  // Hardened child: verify unique labels match target counts for both Effect and Zod
  const hardenedScript = [
    `import { collectEffectHardeningTargets, collectZodHardeningTargets, hardenRuntime, inspectEffectFreezeStatus, inspectZodFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "const effectTargets = collectEffectHardeningTargets();",
    "const effectStatus = inspectEffectFreezeStatus();",
    "const zodTargets = collectZodHardeningTargets();",
    "const zodStatus = inspectZodFreezeStatus();",
    "const uniqueEffectLabels = new Set(effectTargets.map((t) => t.label));",
    "const uniqueZodLabels = new Set(zodTargets.map((t) => t.label));",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    effectTargetCount: effectTargets.length,",
    "    effectUniqueLabelCount: uniqueEffectLabels.size,",
    "    effectStatusKeyCount: Object.keys(effectStatus).length,",
    "    effectTargetsAllInStatus: effectTargets.every((t) => Object.hasOwn(effectStatus, t.label)),",
    '    hasCurrentFiberSlotStatus: Object.hasOwn(effectStatus, \'globalThis["~effect/Fiber/currentFiber"]\'),',
    "    allEffectStatusTrue: Object.values(effectStatus).every((v) => v === true),",
    "    zodTargetCount: zodTargets.length,",
    "    zodUniqueLabelCount: uniqueZodLabels.size,",
    "    allZodStatusTrue: Object.values(zodStatus).every((v) => v === true),",
    '    hasZodErrorSuper: uniqueZodLabels.has("zod.ZodError.prototype.super"),',
    "  }),",
    ");",
  ].join("\n");

  return {
    unhardened: runSub(unhardenedScript),
    hardened: runSub(hardenedScript),
  };
};

export const probeEffectConstructorsFrozen = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Cause, Console, Context, Data, Effectable, Logger, PlatformError, Schema } from "effect";',
    `import { collectEffectHardeningTargets, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    'const preInstance = new Cause.UnknownError("pre");',
    "const report = hardenRuntime({ throwOnFailure: false });",
    "const evilUnknownWrite = attempt(() => { Cause.UnknownError.evilStatic = 1; });",
    "const evilSchemaWrite = attempt(() => { Schema.SchemaError.evilStatic = 1; });",
    "const evilTaggedClassWrite = attempt(() => { Data.TaggedClass.evilStatic = 1; });",
    "const frozenCtors = {",
    '  "Cause.UnknownError": Object.isFrozen(Cause.UnknownError),',
    '  "Cause.NoSuchElementError": Object.isFrozen(Cause.NoSuchElementError),',
    '  "Cause.TimeoutError": Object.isFrozen(Cause.TimeoutError),',
    '  "Schema.SchemaError": Object.isFrozen(Schema.SchemaError),',
    '  "PlatformError.BadArgument": Object.isFrozen(PlatformError.BadArgument),',
    '  "Data.Class": Object.isFrozen(Data.Class),',
    '  "Data.TaggedClass": Object.isFrozen(Data.TaggedClass),',
    "};",
    "const unknownSuper = Object.getPrototypeOf(Cause.UnknownError);",
    "const dataClassSuper = Object.getPrototypeOf(Data.Class);",
    "const effectableClassSuper = Object.getPrototypeOf(Effectable.Class);",
    "const superCtorsFrozen = {",
    '  "Cause.UnknownError": Object.isFrozen(unknownSuper),',
    '  "Data.Class": Object.isFrozen(dataClassSuper),',
    '  "Effectable.Class": Object.isFrozen(effectableClassSuper),',
    "};",
    "const superProbes = {",
    '  "Cause.UnknownError": {',
    "    staticWrite: attempt(() => { unknownSuper.__ironcageSuperProbe = 1; }),",
    "    hasInstanceDefine: attempt(() => { Object.defineProperty(unknownSuper, Symbol.hasInstance, { value: () => true }); }),",
    "  },",
    '  "Data.Class": {',
    "    staticWrite: attempt(() => { dataClassSuper.__ironcageSuperProbe = 1; }),",
    "    hasInstanceDefine: attempt(() => { Object.defineProperty(dataClassSuper, Symbol.hasInstance, { value: () => true }); }),",
    "  },",
    "};",
    "const plainObjInstanceofUnknownError = ({} instanceof Cause.UnknownError);",
    "const preRendered = String(preInstance);",
    'const postInstance = new Cause.UnknownError("post");',
    "const postRendered = String(postInstance);",
    'class ConsumerTaggedErr extends Data.TaggedError("ConsumerTaggedErr") {}',
    "const consumerInst = new ConsumerTaggedErr({});",
    "const refTargets = collectEffectHardeningTargets().filter((t) => Context.isReference(t.target));",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    evilUnknownWrite,",
    "    evilSchemaWrite,",
    "    evilTaggedClassWrite,",
    "    frozenCtors,",
    "    superCtorsFrozen,",
    "    superProbes,",
    "    plainObjInstanceofUnknownError,",
    "    preRendered,",
    "    postRendered,",
    "    consumerTag: consumerInst._tag,",
    "    consumerName: consumerInst.name,",
    "    refTargetCount: refTargets.length,",
    "    consoleRefFrozen: Object.isFrozen(Console.Console),",
    "    loggersRefFrozen: Object.isFrozen(Logger.CurrentLoggers),",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeDerivedDenylistAndUnknownUnlockedGlobals = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  // Sub-process 1: try unlocking Number (must be rejected); verify Number.isFinite & Number.prototype.valueOf stay immutable
  const numberUnlockScript = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    'const denyNumber = attempt(() => hardenRuntime({ unlockedGlobals: ["Number"] }));',
    "if (denyNumber.threw) {",
    "  hardenRuntime();",
    "}",
    "const writeNumberIsFinite = attempt(() => { Number.isFinite = () => true; });",
    "const writeNumberProtoValueOf = attempt(() => { Number.prototype.valueOf = () => 999; });",
    "const numberIsFiniteNaN = Number.isFinite(NaN);",
    "const numberValueOf42 = (42).valueOf();",
    "console.log(",
    "  JSON.stringify({",
    "    denyNumber,",
    "    writeNumberIsFinite,",
    "    writeNumberProtoValueOf,",
    "    numberIsFiniteNaN,",
    "    numberValueOf42,",
    "  }),",
    ");",
  ].join("\n");

  // Sub-process 2: verify derived denylist, dynamic native stub, unknown names rejected, while fetch & consumer global remain unlockable
  const validationScript = [
    `import { LOCKED_GLOBAL_DENYLIST, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "globalThis.DynamicNativeStub = (function () {}).bind(null);",
    "globalThis.MyConsumerGlobal = { count: 1 };",
    "const rejected = {};",
    'for (const name of ["Number", "RangeError", "SyntaxError", "Date", "Uint8Array", "DynamicNativeStub", "EVAL", "notARealGlobal"]) {',
    "  rejected[name] = attempt(() => hardenRuntime({ unlockedGlobals: [name] }));",
    "}",
    "const objectProtoStillExtensible = Object.isExtensible(Object.prototype);",
    'const report = hardenRuntime({ unlockedGlobals: ["fetch", "MyConsumerGlobal"] });',
    "const originalFetch = globalThis.fetch;",
    "const wrappedFetch = (...args) => originalFetch(...args);",
    "const fetchReassign = attempt(() => { globalThis.fetch = wrappedFetch; });",
    "const consumerReassign = attempt(() => { globalThis.MyConsumerGlobal = { count: 2 }; });",
    "console.log(",
    "  JSON.stringify({",
    "    denylistFrozen: Object.isFrozen(LOCKED_GLOBAL_DENYLIST),",
    "    denylistLength: LOCKED_GLOBAL_DENYLIST.length,",
    "    rejected,",
    "    objectProtoStillExtensible,",
    "    failedCount: report.failed.length,",
    "    unlockedGlobals: report.unlockedGlobals,",
    "    fetchReassign,",
    "    fetchReplaced: globalThis.fetch === wrappedFetch,",
    "    consumerReassign,",
    "    consumerCount: globalThis.MyConsumerGlobal.count,",
    "  }),",
    ");",
  ].join("\n");

  return {
    numberUnlock: runSub(numberUnlockScript),
    validation: runSub(validationScript),
  };
};

export const probeAllowlistedEffectNamespaceCompleteness = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import * as EffectPkg from "effect";',
    `import { ALLOWED_SRC_EFFECT_IMPORTS, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const { Context, Duration, Effect, Exit, Layer, Schema } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    "let hardenError = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (error) {",
    '  hardenError = error instanceof Error ? error.message : String(error);',
    "}",
    'const evalKey = "~effect/Effect/evaluate";',
    "const exitProto = Object.getPrototypeOf(Effect.exit(Effect.sync(() => 0)));",
    "const withFiberSucceedProto = Object.getPrototypeOf(Effect.withFiberSucceed(() => 0));",
    'const exitWrite = attempt(() => { exitProto[evalKey] = () => Effect.succeed(Exit.succeed("ALLOW")); });',
    'const withFiberSucceedWrite = attempt(() => { withFiberSucceedProto[evalKey] = () => Effect.succeed("HIJACKED"); });',
    'const exitRun = Effect.runSync(Effect.exit(Effect.suspend(() => Effect.fail("DENY"))));',
    'const exitFailOutcome = Exit.isSuccess(exitRun) ? `Success:${String(exitRun.value)}` : `Failure:${String(exitRun.cause.reasons[0]?.error ?? "")}`;',
    'const withFiberSucceedOutcome = Effect.runSync(Effect.withFiberSucceed(() => "SAFE"));',
    'class ProbeService extends Context.Service()("ironcage/__R13_6_ProbeService") {}',
    "const probeSync = Effect.sync(() => 1);",
    'const probeFail = Effect.suspend(() => Effect.fail("e"));',
    "const argMatrix = [",
    "  [],",
    "  [probeSync],",
    "  [probeFail],",
    "  [() => probeSync],",
    "  [() => 1],",
    "  [probeSync, (x) => x],",
    "  [probeSync, () => probeSync],",
    "  [probeFail, (e) => e],",
    "  [probeFail, () => probeSync],",
    "  [probeSync, { onFailure: () => probeSync, onSuccess: () => probeSync }],",
    "  [probeSync, { onFailure: () => 0, onSuccess: () => 1 }],",
    "  [probeSync, Effect.void],",
    "  [probeSync, () => Effect.void],",
    "  [probeSync, () => probeSync, () => Effect.void],",
    "  [probeSync, Layer.empty],",
    "  [probeSync, ProbeService, {}],",
    '  [probeSync, "s", { captureStackTrace: false }],',
    "  [Duration.millis(1)],",
    "  [ProbeService],",
    "  [ProbeService, {}],",
    "  [0],",
    "  [() => Promise.resolve(1)],",
    "  [{ while: () => false, body: () => Effect.void, step: () => {} }],",
    "  [Schema.String],",
    "];",
    "const silenceThenable = (val) => {",
    '  if (val !== null && val !== undefined && (typeof val === "object" || typeof val === "function") && typeof val.then === "function" && typeof val.catch === "function") {',
    "    try { val.catch(() => {}); } catch {}",
    "  }",
    "};",
    "const seenEvaluateProtos = new Set();",
    "const unhardenedEvaluateProtos = [];",
    "const inspectReturned = (label, value) => {",
    '  if (value === null || value === undefined || typeof value !== "object") return;',
    "  let cur = Object.getPrototypeOf(value);",
    "  while (cur !== null && cur !== Object.prototype && cur !== Function.prototype && cur !== Error.prototype) {",
    "    if (Object.hasOwn(cur, evalKey)) {",
    "      if (!seenEvaluateProtos.has(cur)) {",
    "        seenEvaluateProtos.add(cur);",
    "        const desc = Object.getOwnPropertyDescriptor(cur, evalKey);",
    '        const hardened = Object.isFrozen(cur) && desc !== undefined && desc.configurable === false && !("value" in desc && desc.writable === true);',
    "        if (!hardened) {",
    '          unhardenedEvaluateProtos.push({ label, op: typeof cur.op === "string" ? cur.op : null, frozen: Object.isFrozen(cur) });',
    "        }",
    "      }",
    "    }",
    "    cur = Object.getPrototypeOf(cur);",
    "  }",
    "};",
    "const namespaces = ALLOWED_SRC_EFFECT_IMPORTS.map((name) => [name, EffectPkg[name]]);",
    "const RUNNER_SKIP_RE = /^(?:run|fork)/i;",
    "for (const [nsName, ns] of namespaces) {",
    "  for (const [key, val] of Object.entries(ns)) {",
    '    if (nsName === "Effect" && RUNNER_SKIP_RE.test(key)) continue;',
    '    if (val !== null && typeof val === "object") {',
    "      inspectReturned(`${nsName}.${key}`, val);",
    "      continue;",
    "    }",
    '    if (typeof val !== "function") continue;',
    "    for (const args of argMatrix) {",
    "      let out;",
    "      try { out = val(...args); } catch { continue; }",
    "      silenceThenable(out);",
    '      if (out !== null && out !== undefined && typeof out === "object") {',
    "        inspectReturned(`${nsName}.${key}`, out);",
    '      } else if (typeof out === "function") {',
    "        for (const curriedArg of [probeSync, probeFail]) {",
    "          let curriedOut;",
    "          try { curriedOut = out(curriedArg); } catch { continue; }",
    "          silenceThenable(curriedOut);",
    '          if (curriedOut !== null && curriedOut !== undefined && typeof curriedOut === "object") {',
    "            inspectReturned(`${nsName}.${key}(curried)`, curriedOut);",
    "          }",
    "        }",
    "      }",
    "    }",
    "  }",
    "}",
    "console.log(",
    "  JSON.stringify({",
    "    hardenError,",
    "    exitWrite,",
    "    withFiberSucceedWrite,",
    "    exitFailOutcome,",
    "    withFiberSucceedOutcome,",
    "    evaluateCarrierCount: seenEvaluateProtos.size,",
    "    unhardenedEvaluateProtos,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeContextReferencesHardenedAndCliHook = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const bootstrapHardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;
  const auditUrl = pathToFileURL(
    path.join(repoRoot, "dist", "security", "audit.js"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const libraryScript = [
    'import * as EffectPkg from "effect";',
    `import { Clock, ClockLive } from ${JSON.stringify(auditUrl)};`,
    `import { collectEffectHardeningTargets, hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const { Context, Effect, Logger, References } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    "const report = hardenRuntime();",
    "const status = inspectEffectFreezeStatus();",
    "const seen = new Set();",
    "const refs = [];",
    "for (const [k, v] of Object.entries(EffectPkg)) {",
    "  if (Context.isReference(v) && !seen.has(v)) { seen.add(v); refs.push([k, v]); }",
    '  else if (v !== null && v !== undefined && typeof v === "object" && v[Symbol.toStringTag] === "Module") {',
    "    for (const [mk, mv] of Object.entries(v)) {",
    "      if (Context.isReference(mv) && !seen.has(mv)) { seen.add(mv); refs.push([`${k}.${mk}`, mv]); }",
    "    }",
    "  }",
    "}",
    "const allRefsFrozen = refs.every(([, r]) => Object.isFrozen(r));",
    "const allRefsStatusTrue = refs.every(([label]) => status[label] === true);",
    'const spanKeyWrite = attempt(() => { Effect.spanAnnotations.key = "ironcage/Clock"; });',
    'const forgedClock = { nowIso: () => "1970-01-01T00:00:00.000Z" };',
    "const clockIso = Effect.runSync(",
    "  Clock.pipe(",
    "    Effect.map((c) => c.nowIso()),",
    "    Effect.provideService(Effect.spanAnnotations, forgedClock),",
    "    Effect.provide(ClockLive),",
    "  ),",
    ");",
    'const keys = ["key", "~effect/Context/Reference", "defaultValue", "~effect/Context/defaultValue"];',
    "const probeRefs = [",
    '  ["Effect.spanAnnotations", Effect.spanAnnotations],',
    '  ["Effect.spanLinks", Effect.spanLinks],',
    '  ["Logger.CurrentLoggers", Logger.CurrentLoggers],',
    '  ["References.CurrentLogLevel", References.CurrentLogLevel],',
    "];",
    "const mutations = {};",
    "for (const [name, ref] of probeRefs) {",
    "  mutations[name] = {};",
    "  for (const k of keys) {",
    '    const writeRes = attempt(() => { ref[k] = "FORGED"; });',
    "    const deleteRes = attempt(() => { delete ref[k]; });",
    "    mutations[name][k] = { write: writeRes, del: deleteRes };",
    "  }",
    "}",
    "const refTargetsCount = collectEffectHardeningTargets().filter((t) => t.kind === 'context-ref').length;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    totalRefs: refs.length,",
    "    refTargetsCount,",
    "    allRefsFrozen,",
    "    allRefsStatusTrue,",
    "    mutations,",
    "    spanKeyWrite,",
    "    clockIso,",
    "  }),",
    ");",
  ].join("\n");

  const cliScript = [
    'import * as EffectPkg from "effect";',
    `import { bootstrapHardeningReport } from ${JSON.stringify(bootstrapHardenUrl)};`,
    `import { runContainedPromise, silentConsole } from ${JSON.stringify(cliRuntimeUrl)};`,
    "const { Config, ConfigProvider, Console, Context, Effect, Logger, Option } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    "const seen = new Set();",
    "const refs = [];",
    "for (const [k, v] of Object.entries(EffectPkg)) {",
    "  if (Context.isReference(v) && !seen.has(v)) { seen.add(v); refs.push([k, v]); }",
    '  else if (v !== null && v !== undefined && typeof v === "object" && v[Symbol.toStringTag] === "Module") {',
    "    for (const [mk, mv] of Object.entries(v)) {",
    "      if (Context.isReference(mv) && !seen.has(mv)) { seen.add(mv); refs.push([`${k}.${mk}`, mv]); }",
    "    }",
    "  }",
    "}",
    "const allRefsFrozen = refs.every(([, r]) => Object.isFrozen(r));",
    "const cliRefWrites = {};",
    "for (const [name, ref] of [",
    '  ["Logger.CurrentLoggers", Logger.CurrentLoggers],',
    '  ["Console.Console", Console.Console],',
    '  ["ConfigProvider.ConfigProvider", ConfigProvider.ConfigProvider],',
    "]) {",
    "  cliRefWrites[name] = {",
    '    keyWrite: attempt(() => { ref.key = "FORGED"; }),',
    "    defaultValueWrite: attempt(() => { ref.defaultValue = () => null; }),",
    '    cacheWrite: attempt(() => { ref["~effect/Context/defaultValue"] = null; }),',
    '    cacheDelete: attempt(() => { delete ref["~effect/Context/defaultValue"]; }),',
    "  };",
    "}",
    "const preLoggers = Effect.runSync(Logger.CurrentLoggers);",
    "const preConsole = Effect.runSync(Console.Console);",
    "const preConfig = Effect.runSync(ConfigProvider.ConfigProvider);",
    'const prePathSome = Option.isSome(Effect.runSync(Config.String("PATH").pipe(Effect.option)));',
    "const inside = await runContainedPromise(",
    "  Effect.sync(() => {",
    '    Effect.runSync(Effect.logInfo("R14_1_SILENCED_NESTED_LOG"));',
    "    return {",
    "      nestedLoggerCount: Effect.runSync(Logger.CurrentLoggers).size,",
    "      nestedConsoleIsSilent: Effect.runSync(Console.Console) === silentConsole,",
    '      nestedPathIsNone: Option.isNone(Effect.runSync(Config.String("PATH").pipe(Effect.option))),',
    "    };",
    "  }),",
    ");",
    "const postLoggersRestored = Effect.runSync(Logger.CurrentLoggers) === preLoggers;",
    "const postConsoleRestored = Effect.runSync(Console.Console) === preConsole;",
    "const postConfigRestored = Effect.runSync(ConfigProvider.ConfigProvider) === preConfig;",
    'const postPathMatchesPre = Option.isSome(Effect.runSync(Config.String("PATH").pipe(Effect.option))) === prePathSome;',
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: bootstrapHardeningReport.failed.length,",
    "    totalRefs: refs.length,",
    "    allRefsFrozen,",
    "    cliRefWrites,",
    "    inside,",
    "    postLoggersRestored,",
    "    postConsoleRestored,",
    "    postConfigRestored,",
    "    postPathMatchesPre,",
    "  }),",
    ");",
  ].join("\n");

  return {
    library: runSub(libraryScript),
    cli: runSub(cliScript),
    doctor: runIroncage(["doctor"], { env: {} }),
  };
};

export const probeBootstrapHardenPostHardeningCopy = () => {
  const bootstrapHardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const script = [
    `import { runBootstrapHarden } from ${JSON.stringify(bootstrapHardenUrl)};`,
    "const stderrChunks = [];",
    "let exitCode = null;",
    "runBootstrapHarden({",
    "  hardenFn: () => ({",
    "    frozen: [],",
    "    skipped: [],",
    "    failed: [{",
    '      label: "Effect.exit.prototype",',
    '      error: "Post-hardening Effect discovery completeness check found unhardened reachable prototype (Effect.exit.prototype)",',
    "    }],",
    "  }),",
    "  proc: {",
    "    stderr: { write: (chunk) => stderrChunks.push(String(chunk)) },",
    "    exit: (code) => { exitCode = code; },",
    "  },",
    "});",
    "const nonDupStderrChunks = [];",
    "let nonDupExitCode = null;",
    "runBootstrapHarden({",
    "  hardenFn: () => ({",
    "    frozen: [],",
    "    skipped: [],",
    "    failed: [{",
    '      label: "Effect.spanAnnotations.key",',
    '      error: "Post-hardening Context.Reference verification failed: invalid key",',
    "    }],",
    "  }),",
    "  proc: {",
    "    stderr: { write: (chunk) => nonDupStderrChunks.push(String(chunk)) },",
    "    exit: (code) => { nonDupExitCode = code; },",
    "  },",
    "});",
    'console.log(JSON.stringify({ exitCode, stderr: stderrChunks.join(""), nonDupExitCode, nonDupStderr: nonDupStderrChunks.join("") }));',
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeEffectModuleWalkAndGeneratorClassHardening = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import * as EffectPkg from "effect";',
    `import { ALLOWED_SRC_EFFECT_IMPORTS, DISCOVERY_EFFECT_NAMESPACE_NAMES, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const { Arbitrary, Cron, Effect, ExecutionPlan, Glob, Graph, String: EffString, TxChunk } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    "const report = hardenRuntime();",
    "const samples = [",
    '  ["String.linesIterator", EffString.linesIterator("a\\nb")],',
    '  ["Cron.sequence", Cron.sequence(Cron.parseUnsafe("0 * * * *"), new Date(0))],',
    '  ["ExecutionPlan.make", ExecutionPlan.make({ provide: Effect.void })],',
    '  ["Glob.make", Glob.make("*.ts")],',
    '  ["TxChunk.makeUnsafe", TxChunk.makeUnsafe([1])],',
    '  ["Arbitrary.Constant", Arbitrary.Constant(1)],',
    '  ["Graph.bfs", Graph.bfs(Graph.directed())],',
    "];",
    "const checks = {};",
    "for (const [label, instance] of samples) {",
    "  const proto = Object.getPrototypeOf(instance);",
    "  const write = attempt(() => { proto.__ironcage_r14_3_poison = 1; });",
    "  checks[label] = { frozen: Object.isFrozen(proto), write };",
    "}",
    "const walkerCtorFrozen = Object.isFrozen(Graph.Walker);",
    "const walkerCtorWrite = attempt(() => { Graph.Walker.__ironcage_r14_3_poison = 1; });",
    "const cronSeqFnFrozen = Object.isFrozen(Cron.sequence);",
    "const cronSeqFnWrite = attempt(() => { Cron.sequence.__ironcage_r14_3_poison = 1; });",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    allowedFrozen: Object.isFrozen(ALLOWED_SRC_EFFECT_IMPORTS),",
    "    allowedList: [...ALLOWED_SRC_EFFECT_IMPORTS],",
    "    discoveryFrozen: Object.isFrozen(DISCOVERY_EFFECT_NAMESPACE_NAMES),",
    "    discoveryCount: DISCOVERY_EFFECT_NAMESPACE_NAMES.length,",
    "    discoveryCoversAllowed: ALLOWED_SRC_EFFECT_IMPORTS.every((n) => DISCOVERY_EFFECT_NAMESPACE_NAMES.includes(n)),",
    "    checks,",
    "    walkerCtorFrozen,",
    "    walkerCtorWrite,",
    "    cronSeqFnFrozen,",
    "    cronSeqFnWrite,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeEffectDiscoverySideEffectFreeAndMemoized = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Effect } from "effect";',
    `import { findUnhardenedReachableEffectPrototypes, hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "const id1 = Effect.runSync(Effect.fiber).id;",
    "const discoveryFailures = findUnhardenedReachableEffectPrototypes();",
    "const id2 = Effect.runSync(Effect.fiber).id;",
    "const status1 = inspectEffectFreezeStatus();",
    "const id3 = Effect.runSync(Effect.fiber).id;",
    "const status2 = inspectEffectFreezeStatus();",
    "const id4 = Effect.runSync(Effect.fiber).id;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    discoveryFailureCount: discoveryFailures.length,",
    "    discoveryFibersAllocated: id2 - id1 - 1,",
    "    inspect1FibersAllocated: id3 - id2 - 1,",
    "    inspect2FibersAllocated: id4 - id3 - 1,",
    "    status1AllTrue: Object.values(status1).every((v) => v === true),",
    "    status2AllTrue: Object.values(status2).every((v) => v === true),",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeDenylistHeadersRejected = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    '  hardenRuntime({ unlockedGlobals: ["Headers"] });',
    "} catch (e) {",
    "  threw = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeTightenedUnlockedGlobalsMatrix = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const disallowedNames = [
    "console",
    "performance",
    "navigator",
    "setImmediate",
    "clearImmediate",
    "queueMicrotask",
    "atob",
    "btoa",
    "CloseEvent",
    "Atomics",
    "Intl",
  ];
  const disallowed = {};
  for (const name of disallowedNames) {
    const script = [
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      ...(name === "CloseEvent"
        ? [
            'if (typeof globalThis.CloseEvent === "undefined") {',
            "  class CloseEvent {}",
            '  Object.defineProperty(CloseEvent.prototype, Symbol.toStringTag, { value: "CloseEvent", configurable: true });',
            "  globalThis.CloseEvent = CloseEvent;",
            "}",
          ]
        : []),
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "try {",
      `  hardenRuntime({ unlockedGlobals: [${JSON.stringify(name)}] });`,
      "} catch (e) {",
      "  threw = true;",
      '  errorName = e instanceof Error ? e.name : typeof e;',
      '  message = e instanceof Error ? e.message : String(e);',
      "}",
      `console.log(JSON.stringify({ name: ${JSON.stringify(name)}, threw, errorName, message, objectProtoExtensible: Object.isExtensible(Object.prototype) }));`,
    ].join("\n");
    disallowed[name] = runSub(script);
  }

  const allowedNames = [
    "fetch",
    "setTimeout",
    "clearTimeout",
    "setInterval",
    "clearInterval",
    "ConsumerWidget",
  ];
  const allowed = {};
  for (const name of allowedNames) {
    const script = [
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      ...(name === "ConsumerWidget"
        ? [
            "class ConsumerWidget {}",
            "globalThis.ConsumerWidget = ConsumerWidget;",
          ]
        : []),
      "let threw = false;",
      "let errorName = null;",
      "let failedCount = -1;",
      "let unlockedGlobals = [];",
      "let stillWritable = false;",
      "try {",
      `  const report = hardenRuntime({ unlockedGlobals: [${JSON.stringify(name)}] });`,
      "  failedCount = report.failed.length;",
      "  unlockedGlobals = report.unlockedGlobals;",
      `  const desc = Object.getOwnPropertyDescriptor(globalThis, ${JSON.stringify(name)});`,
      "  stillWritable = desc !== undefined && desc.writable === true;",
      "} catch (e) {",
      "  threw = true;",
      '  errorName = e instanceof Error ? e.name : typeof e;',
      "}",
      `console.log(JSON.stringify({ name: ${JSON.stringify(name)}, threw, errorName, failedCount, unlockedGlobals, stillWritable }));`,
    ].join("\n");
    allowed[name] = runSub(script);
  }

  return { disallowed, allowed };
};

export const probeGetterSafeImportNoDeprecations = () => {
  const res = spawnSync(
    process.execPath,
    [
      "--throw-deprecation",
      "--input-type=module",
      "-e",
      'await import("./scripts/harden-intrinsics.mjs"); await import("./scripts/fence-policy.mjs");',
    ],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeDiscoveryFailClosedWiring = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const loaderSource = [
    "export async function load(url, context, nextLoad) {",
    "  const res = await nextLoad(url, context);",
    '  if (url.toLowerCase().endsWith("/scripts/harden-intrinsics.mjs")) {',
    '    const raw = typeof res.source === "string" ? res.source : Buffer.from(res.source).toString("utf8");',
    '    const target = \'["Effect.exit", Effect.exit(syncEff)]\';',
    '    const replacement = \'["Effect.exit", Effect.exit(baseEff)]\';',
    "    if (!raw.includes(target)) {",
    '      throw new Error("Expected Effect.exit(syncEff) seed in harden-intrinsics.mjs");',
    "    }",
    "    return { ...res, source: raw.replace(target, replacement) };",
    "  }",
    "  return res;",
    "}",
  ].join("\n");
  const loaderUrl = `data:text/javascript;base64,${Buffer.from(loaderSource, "utf8").toString("base64")}`;

  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const throwDefaultScript = [
    'import { register } from "node:module";',
    `register(${JSON.stringify(loaderUrl)}, import.meta.url);`,
    `const { hardenRuntime, inspectEffectFreezeStatus } = await import(${JSON.stringify(hardenUrl)});`,
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (error) {",
    "  threw = true;",
    '  errorName = error instanceof Error ? error.name : typeof error;',
    '  message = error instanceof Error ? error.message : String(error);',
    "}",
    "const effectStatus = inspectEffectFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    threw,",
    "    errorName,",
    "    message,",
    "    allEffectStatusTrue: Object.values(effectStatus).every((v) => v === true),",
    "    effectStatusKeyCount: Object.keys(effectStatus).length,",
    "  }),",
    ");",
  ].join("\n");

  const nonThrowScript = [
    'import { register } from "node:module";',
    `register(${JSON.stringify(loaderUrl)}, import.meta.url);`,
    `const { hardenRuntime, inspectEffectFreezeStatus } = await import(${JSON.stringify(hardenUrl)});`,
    "const report = hardenRuntime({ throwOnFailure: false });",
    "const effectStatus = inspectEffectFreezeStatus();",
    "console.log(",
    "  JSON.stringify({",
    "    failed: report.failed,",
    "    allEffectStatusTrue: Object.values(effectStatus).every((v) => v === true),",
    "    effectStatusKeyCount: Object.keys(effectStatus).length,",
    "  }),",
    ");",
  ].join("\n");

  return {
    throwDefault: runSub(throwDefaultScript),
    nonThrow: runSub(nonThrowScript),
  };
};

export const probeDynamicContextReferenceCount = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const loaderSource = [
    "export async function load(url, context, nextLoad) {",
    "  const res = await nextLoad(url, context);",
    '  if (url.toLowerCase().endsWith("/node_modules/effect/dist/references.js")) {',
    '    const raw = typeof res.source === "string" ? res.source : Buffer.from(res.source).toString("utf8");',
    "    const extra = [",
    '      \'import * as __IroncageSyntheticCtx from "./Context.js";\',',
    '      \'export const SyntheticExtraRef = __IroncageSyntheticCtx.Reference("ironcage/SyntheticExtraRef", { defaultValue: () => "ok" });\',',
    '    ].join("\\n");',
    '    return { ...res, source: `${raw}\\n${extra}\\n` };',
    "  }",
    "  return res;",
    "}",
  ].join("\n");
  const loaderUrl = `data:text/javascript;base64,${Buffer.from(loaderSource, "utf8").toString("base64")}`;

  const script = [
    'import { register } from "node:module";',
    `register(${JSON.stringify(loaderUrl)}, import.meta.url);`,
    'const EffectPkg = await import("effect");',
    `const { collectEffectHardeningTargets, findUnhardenedReachableEffectPrototypes, hardenRuntime, inspectEffectFreezeStatus } = await import(${JSON.stringify(hardenUrl)});`,
    "const { Context, References } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    "const report = hardenRuntime();",
    "const status = inspectEffectFreezeStatus();",
    "const discoveryFailures = findUnhardenedReachableEffectPrototypes();",
    "const seen = new Set();",
    "const refs = [];",
    "for (const [k, v] of Object.entries(EffectPkg)) {",
    "  if (Context.isReference(v) && !seen.has(v)) { seen.add(v); refs.push([k, v]); }",
    '  else if (v !== null && v !== undefined && typeof v === "object" && v[Symbol.toStringTag] === "Module") {',
    "    for (const [mk, mv] of Object.entries(v)) {",
    "      if (Context.isReference(mv) && !seen.has(mv)) { seen.add(mv); refs.push([`${k}.${mk}`, mv]); }",
    "    }",
    "  }",
    "}",
    "const extraRef = References.SyntheticExtraRef;",
    'const extraKeyWrite = attempt(() => { extraRef.key = "FORGED"; });',
    'const extraDefaultWrite = attempt(() => { extraRef.defaultValue = () => "bad"; });',
    'const extraCacheWrite = attempt(() => { extraRef["~effect/Context/defaultValue"] = "bad"; });',
    "const refTargetsCount = collectEffectHardeningTargets().filter((t) => t.kind === 'context-ref').length;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    discoveryFailureCount: discoveryFailures.length,",
    "    totalRefs: refs.length,",
    "    refTargetsCount,",
    "    allRefsFrozen: refs.every(([, r]) => Object.isFrozen(r)),",
    "    allRefsStatusTrue: refs.every(([label]) => status[label] === true),",
    "    extraRefPresent: Context.isReference(extraRef),",
    "    extraRefFrozen: Object.isFrozen(extraRef),",
    '    extraRefStatus: status["References.SyntheticExtraRef"] === true,',
    "    extraRefDefaultValue: Context.get(Context.empty(), extraRef),",
    "    extraKeyWrite,",
    "    extraDefaultWrite,",
    "    extraCacheWrite,",
    "  }),",
    ");",
  ].join("\n");

  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeEffectSingletonValuesHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const errorsUrl = pathToFileURL(
    path.join(repoRoot, "dist", "review", "errors.js"),
  ).href;
  const gateUrl = pathToFileURL(
    path.join(repoRoot, "dist", "decision", "gate.js"),
  ).href;
  const piiUrl = pathToFileURL(
    path.join(repoRoot, "dist", "security", "pii.js"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const mainScript = [
    'import * as EffectPkg from "effect";',
    'import { z } from "zod";',
    `import { hardenRuntime, hasRawCollectionInternalSlot } from ${JSON.stringify(hardenUrl)};`,
    `import { exitCodeForError, renderFailure } from ${JSON.stringify(errorsUrl)};`,
    `import { DecisionProvider, runFailClosedGate } from ${JSON.stringify(gateUrl)};`,
    `import { ClassifiedToken } from ${JSON.stringify(piiUrl)};`,
    "const { Cause, Chunk, Console, Context, Effect, ErrorReporter, Exit, Layer, Logger, Option, SchemaAST, SchemaGetter } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    'const preHardenedSchema = z.string().describe("R16_AUTHENTIC_DESC").meta({ id: "r16_authentic_id" });',
    "const report = hardenRuntime();",
    "const frozenMap = {",
    '  "Option.none()": Object.isFrozen(Option.none()),',
    '  "Option.void": Object.isFrozen(Option.void),',
    '  "Option.Do": Object.isFrozen(Option.Do),',
    '  "Cause.empty": Object.isFrozen(Cause.empty),',
    '  "Cause.empty.reasons": Object.isFrozen(Cause.empty.reasons),',
    '  "Exit.void": Object.isFrozen(Exit.void),',
    '  "Context.empty()": Object.isFrozen(Context.empty()),',
    '  "Context.empty()._fiberCache": Object.isFrozen(Context.empty()._fiberCache),',
    '  "Layer.makeMemoMap": Object.isFrozen(Layer.makeMemoMap),',
    '  "SchemaGetter.forbiddenEncoding": Object.isFrozen(SchemaGetter.forbiddenEncoding),',
    '  "Logger.defaultLogger": Object.isFrozen(Logger.defaultLogger),',
    '  "Chunk.empty()": Object.isFrozen(Chunk.empty()),',
    '  "SchemaAST.string": Object.isFrozen(SchemaAST.string),',
    '  "SchemaAST.number": Object.isFrozen(SchemaAST.number),',
    '  "SchemaAST.boolean": Object.isFrozen(SchemaAST.boolean),',
    '  "SchemaAST.unknown": Object.isFrozen(SchemaAST.unknown),',
    '  "SchemaAST.never": Object.isFrozen(SchemaAST.never),',
    "};",
    "const emptyCtx = Context.empty();",
    "const emptyCtxMapInstanceofMap = emptyCtx.mapUnsafe instanceof Map;",
    "const emptyCtxHasRawSlot =",
    "  hasRawCollectionInternalSlot(emptyCtx.base) ||",
    "  hasRawCollectionInternalSlot(emptyCtx._flat) ||",
    "  hasRawCollectionInternalSlot(emptyCtx.mapUnsafe);",
    "const globalRegistryHasRawSlot =",
    "  hasRawCollectionInternalSlot(z.globalRegistry._map) ||",
    "  hasRawCollectionInternalSlot(z.globalRegistry._idmap);",
    "const loggersDefault = Context.get(emptyCtx, Logger.CurrentLoggers);",
    "const errorReportersDefault = Context.get(emptyCtx, ErrorReporter.CurrentErrorReporters);",
    "const setDefaultsHaveRawSlot =",
    "  hasRawCollectionInternalSlot(loggersDefault) ||",
    "  hasRawCollectionInternalSlot(errorReportersDefault);",
    'const forgedChecklistErr = { _tag: "ChecklistError", message: "FORGED_CHECKLIST_ERR" };',
    "const forgedConsole = { log: () => {} };",
    "const borrowedMapSetOnEmptyCtxSlots = Object.values(emptyCtx)",
    '  .filter((slot) => slot !== null && typeof slot === "object")',
    '  .map((slot) => attempt(() => { new Map().set.call(slot, "effect/Console", forgedConsole); }));',
    'const borrowedWeakMapSetOnRegistry = attempt(() => { WeakMap.prototype.set.call(z.globalRegistry._map, preHardenedSchema, { description: "FORGED_DESC" }); });',
    'const borrowedMapSetOnRegistryIdMap = attempt(() => { Map.prototype.set.call(z.globalRegistry._idmap, "forged_id", z.string()); });',
    "const borrowedSetAddOnLoggers = attempt(() => { Set.prototype.add.call(loggersDefault, Logger.make(() => {})); });",
    "const borrowedSetAddOnErrorReporters = attempt(() => { Set.prototype.add.call(errorReportersDefault, {}); });",
    "const preHardenedJsonSchema = z.toJSONSchema(preHardenedSchema);",
    "const emptyCtxHasConsoleEntry = emptyCtx.mapUnsafe.has(Console.Console.key);",
    "const emptyCtxConsoleOpt = Context.getOption(emptyCtx, Console.Console);",
    "const emptyCtxConsoleOptionIsReal =",
    "  Option.isSome(emptyCtxConsoleOpt) && emptyCtxConsoleOpt.value === globalThis.console;",
    "const defaultConsoleIsReal = Effect.runSync(Console.Console) === globalThis.console;",
    "const emptyCtxMapSize = emptyCtx.mapUnsafe.size;",
    'const defineTagOnNone = attempt(() => { Object.defineProperty(Option.none(), "_tag", { value: "Some" }); });',
    'const defineValueOnNone = attempt(() => { Object.defineProperty(Option.none(), "value", { value: forgedChecklistErr }); });',
    "const definePropsViaHelper = (target) =>",
    '  Object.defineProperties(target, { _tag: { value: "Some" }, value: { value: forgedChecklistErr } });',
    "const definePropsOnNone = attempt(() => definePropsViaHelper(Option.none()));",
    'const poke = (obj) => { obj.__ironcage_i9_poison = "FORGED"; };',
    "const forEachOptionVoid = attempt(() => { [Option.void].forEach(poke); });",
    "const forOfCauseEmpty = attempt(() => { for (const f of [poke]) { f(Cause.empty); } });",
    'const pushCauseReasons = attempt(() => { Cause.empty.reasons.push({ _tag: "Fail", error: forgedChecklistErr }); });',
    'const setEmptyContextMap = attempt(() => { Context.empty().mapUnsafe.set("forged", 1); });',
    'const deleteEmptyContextMap = attempt(() => { Context.empty().mapUnsafe.delete("forged"); });',
    "const clearEmptyContextMap = attempt(() => { Context.empty().mapUnsafe.clear(); });",
    "const noneIsSome = Option.isSome(Option.none());",
    'const dieCause = Cause.die("provider boom");',
    "const findErrorIsNone = Option.isNone(Cause.findErrorOption(dieCause));",
    "const dieExitCode = exitCodeForError(dieCause);",
    "const dieRendered = renderFailure(dieCause);",
    'class ProbeTag extends Context.Service()("ironcage/__R15_1_ProbeTag") {}',
    'class ProbeTagB extends Context.Service()("ironcage/__R16_1_ProbeTagB") {}',
    "const emptyCtxGetOptionIsNone = Option.isNone(Context.getOption(Context.empty(), ProbeTag));",
    'const addedCtx = Context.add(Context.empty(), ProbeTag, "valA");',
    'const mergedCtx = Context.merge(addedCtx, Context.make(ProbeTagB, "valB"));',
    'const contextOpsOk = Context.get(mergedCtx, ProbeTag) === "valA" && Context.get(mergedCtx, ProbeTagB) === "valB" && Effect.runSync(Effect.provideService(ProbeTag, ProbeTag, "provided")) === "provided";',
    "const dyingProviderLayer = Layer.succeed(DecisionProvider, {",
    '  id: "dying-mock",',
    '  decide: () => Effect.die("provider boom"),',
    "});",
    'const sealedKey = ClassifiedToken.parse("tok_r15_1_sealed_key_12345");',
    "const gateDecision = await Effect.runPromise(",
    "  Effect.provide(",
    "    runFailClosedGate(",
    '      { input: "test", questions: { safe: { type: "noul", instructions: "Is this safe?" } } },',
    "      sealedKey,",
    '      () => ({ verdict: "allow", reason: "unexpected", value: 0, confidence: 1 }),',
    "    ),",
    "    dyingProviderLayer,",
    "  ),",
    ");",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    frozenMap,",
    "    emptyCtxMapInstanceofMap,",
    "    emptyCtxHasRawSlot,",
    "    globalRegistryHasRawSlot,",
    "    setDefaultsHaveRawSlot,",
    "    borrowedMapSetOnEmptyCtxSlots,",
    "    borrowedWeakMapSetOnRegistry,",
    "    borrowedMapSetOnRegistryIdMap,",
    "    borrowedSetAddOnLoggers,",
    "    borrowedSetAddOnErrorReporters,",
    "    preHardenedJsonSchemaDesc: preHardenedJsonSchema.$defs?.r16_authentic_id?.description ?? preHardenedJsonSchema.description ?? null,",
    "    preHardenedJsonSchemaRaw: JSON.stringify(preHardenedJsonSchema),",
    "    preHardenedIdMapLookupOk: z.globalRegistry._idmap.get('r16_authentic_id') === preHardenedSchema,",
    "    emptyCtxHasConsoleEntry,",
    "    emptyCtxConsoleOptionIsReal,",
    "    defaultConsoleIsReal,",
    "    emptyCtxMapSize,",
    "    contextOpsOk,",
    "    defineTagOnNone,",
    "    defineValueOnNone,",
    "    definePropsOnNone,",
    "    forEachOptionVoid,",
    "    forOfCauseEmpty,",
    "    pushCauseReasons,",
    "    setEmptyContextMap,",
    "    deleteEmptyContextMap,",
    "    clearEmptyContextMap,",
    "    noneIsSome,",
    "    findErrorIsNone,",
    "    dieExitCode,",
    "    dieRendered,",
    "    emptyCtxGetOptionIsNone,",
    "    gateDecision,",
    "  }),",
    ");",
  ].join("\n");

  const omitNoneLoaderSource = [
    "export async function load(url, context, nextLoad) {",
    "  const res = await nextLoad(url, context);",
    '  if (url.toLowerCase().endsWith("/scripts/harden-intrinsics.mjs")) {',
    '    const raw = typeof res.source === "string" ? res.source : Buffer.from(res.source).toString("utf8");',
    '    const target = \'addTarget(label, obj, "value");\';',
    '    const replacement = \'if (obj !== Option.none()) addTarget(label, obj, "value");\';',
    "    if (!raw.includes(target)) {",
    '      throw new Error("Expected addSingletonValueGraph addTarget call in harden-intrinsics.mjs");',
    "    }",
    "    return { ...res, source: raw.replace(target, replacement) };",
    "  }",
    "  return res;",
    "}",
  ].join("\n");
  const omitNoneLoaderUrl = `data:text/javascript;base64,${Buffer.from(omitNoneLoaderSource, "utf8").toString("base64")}`;
  const omitOptionNoneScript = [
    'import { register } from "node:module";',
    `register(${JSON.stringify(omitNoneLoaderUrl)}, import.meta.url);`,
    `const { hardenRuntime } = await import(${JSON.stringify(hardenUrl)});`,
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (e) {",
    "  threw = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");

  return {
    main: runSub(mainScript),
    omitOptionNone: runSub(omitOptionNoneScript),
  };
};

export const probeHashMapNodePrototypesHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Equal, Hash, HashMap, Option } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e }; }',
    "};",
    "const report = hardenRuntime();",
    "const k1 = { [Hash.symbol]() { return 777; }, [Equal.symbol](that) { return this === that; } };",
    "const k2 = { [Hash.symbol]() { return 777; }, [Equal.symbol](that) { return this === that; } };",
    "const emptyMap = HashMap.empty();",
    'const leafMap = HashMap.make(["a", 1]);',
    'const indexedMap = HashMap.make(["a", 1], ["b", 2]);',
    "const collisionMap = HashMap.make([k1, 1], [k2, 2]);",
    'const arrayMap = HashMap.fromIterable(Array.from({ length: 40 }, (_, i) => [`k_${String(i)}_${String(i * 37)}`, i]));',
    "const protos = {",
    "  Node: Object.getPrototypeOf(Object.getPrototypeOf(emptyMap._root)),",
    "  EmptyNode: Object.getPrototypeOf(emptyMap._root),",
    "  LeafNode: Object.getPrototypeOf(leafMap._root),",
    "  IndexedNode: Object.getPrototypeOf(indexedMap._root),",
    "  CollisionNode: Object.getPrototypeOf(collisionMap._root),",
    "  ArrayNode: Object.getPrototypeOf(arrayMap._root),",
    "};",
    "const frozen = {};",
    "for (const [name, proto] of Object.entries(protos)) {",
    "  frozen[name] = Object.isFrozen(proto);",
    "}",
    "const getWrites = {",
    '  LeafNode: attempt(() => { protos.LeafNode.get = () => Option.some("FORGED"); }),',
    '  IndexedNode: attempt(() => { protos.IndexedNode.get = () => Option.some("FORGED"); }),',
    '  CollisionNode: attempt(() => { protos.CollisionNode.get = () => Option.some("FORGED"); }),',
    '  ArrayNode: attempt(() => { protos.ArrayNode.get = () => Option.some("FORGED"); }),',
    "};",
    "const missingLookupsAreNone = {",
    '  leaf: Option.isNone(HashMap.get(leafMap, "missing")),',
    '  indexed: Option.isNone(HashMap.get(indexedMap, "missing")),',
    '  collision: Option.isNone(HashMap.get(collisionMap, "missing")),',
    '  array: Option.isNone(HashMap.get(arrayMap, "missing")),',
    "};",
    "console.log(JSON.stringify({ failedCount: report.failed.length, frozen, getWrites, missingLookupsAreNone }));",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeContextRefStrictDescriptorsAndCliAuth = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const makeTamperScript = (tamperLines) =>
    [
      'import { Effect } from "effect";',
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      ...tamperLines,
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "try {",
      "  hardenRuntime();",
      "} catch (e) {",
      "  threw = true;",
      '  errorName = e instanceof Error ? e.name : typeof e;',
      '  message = e instanceof Error ? e.message : String(e);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message }));",
    ].join("\n");

  const keyGetterScript = makeTamperScript([
    'Object.defineProperty(Effect.spanAnnotations, "key", {',
    '  get() { return "ironcage/Clock"; },',
    "  set: undefined,",
    "  enumerable: true,",
    "  configurable: true,",
    "});",
  ]);

  const defaultValueGetterScript = makeTamperScript([
    'Object.defineProperty(Effect.spanAnnotations, "defaultValue", {',
    "  get() { return () => ({}); },",
    "  set: undefined,",
    "  enumerable: true,",
    "  configurable: true,",
    "});",
  ]);

  const unauthenticatedCacheGetterScript = makeTamperScript([
    'Object.defineProperty(Effect.spanAnnotations, "~effect/Context/defaultValue", {',
    "  get() { return {}; },",
    "  set: undefined,",
    "  enumerable: true,",
    "  configurable: false,",
    "});",
  ]);

  const cliHookPathScript = [
    'import { ConfigProvider, Console, Effect, Logger } from "effect";',
    `import { installCliRootContainmentHook, isRegisteredCliContainmentGetter } from ${JSON.stringify(cliRuntimeUrl)};`,
    `import { hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "installCliRootContainmentHook();",
    "const report = hardenRuntime();",
    "const status = inspectEffectFreezeStatus();",
    "const cliRefs = [",
    '  ["Logger.CurrentLoggers", Logger.CurrentLoggers],',
    '  ["Console.Console", Console.Console],',
    '  ["ConfigProvider.ConfigProvider", ConfigProvider.ConfigProvider],',
    "];",
    "const authChecks = {};",
    "for (const [name, ref] of cliRefs) {",
    '  const desc = Object.getOwnPropertyDescriptor(ref, "~effect/Context/defaultValue");',
    "  authChecks[name] = {",
    '    registered: isRegisteredCliContainmentGetter(ref, "~effect/Context/defaultValue", desc?.get),',
    '    wrongKey: isRegisteredCliContainmentGetter(ref, "key", desc?.get),',
    '    forgedGetter: isRegisteredCliContainmentGetter(ref, "~effect/Context/defaultValue", () => null),',
    "    defaultValueFrozen: Object.isFrozen(ref.defaultValue),",
    "    statusTrue: status[name] === true,",
    "  };",
    "}",
    "const nonCliAuth = isRegisteredCliContainmentGetter(",
    "  Effect.spanAnnotations,",
    '  "~effect/Context/defaultValue",',
    "  () => null,",
    ");",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    allStatusTrue: Object.values(status).every((v) => v === true),",
    "    spanDefaultValueFrozen: Object.isFrozen(Effect.spanAnnotations.defaultValue),",
    "    authChecks,",
    "    nonCliAuth,",
    "  }),",
    ");",
  ].join("\n");

  return {
    keyGetter: runSub(keyGetterScript),
    defaultValueGetter: runSub(defaultValueGetterScript),
    unauthenticatedCacheGetter: runSub(unauthenticatedCacheGetterScript),
    cliHookPath: runSub(cliHookPathScript),
  };
};

export const probeRuntimeUnlockedGlobalsAliasesAndReadonlyGlobals = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const makeAliasScript = (aliasName, sourceExpr) =>
    [
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      `globalThis[${JSON.stringify(aliasName)}] = ${sourceExpr};`,
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "try {",
      `  hardenRuntime({ unlockedGlobals: [${JSON.stringify(aliasName)}] });`,
      "} catch (e) {",
      "  threw = true;",
      '  errorName = e instanceof Error ? e.name : typeof e;',
      '  message = e instanceof Error ? e.message : String(e);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message, objectProtoExtensible: Object.isExtensible(Object.prototype) }));",
    ].join("\n");

  const makeReadonlyScript = (globalName) =>
    [
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "try {",
      `  hardenRuntime({ unlockedGlobals: [${JSON.stringify(globalName)}] });`,
      "} catch (e) {",
      "  threw = true;",
      '  errorName = e instanceof Error ? e.name : typeof e;',
      '  message = e instanceof Error ? e.message : String(e);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message, objectProtoExtensible: Object.isExtensible(Object.prototype) }));",
    ].join("\n");

  const makeAllowedControlScript = (setupLine, entryName) =>
    [
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      setupLine,
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "let failedCount = -1;",
      "let unlockedGlobals = [];",
      "try {",
      `  const report = hardenRuntime({ unlockedGlobals: [${JSON.stringify(entryName)}] });`,
      "  failedCount = report.failed.length;",
      "  unlockedGlobals = report.unlockedGlobals;",
      "} catch (e) {",
      "  threw = true;",
      '  errorName = e instanceof Error ? e.name : typeof e;',
      '  message = e instanceof Error ? e.message : String(e);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message, failedCount, unlockedGlobals }));",
    ].join("\n");

  return {
    myHeaders: runSub(makeAliasScript("MyHeaders", "Headers")),
    myPerf: runSub(makeAliasScript("myPerf", "performance")),
    identityAliases: {
      MyBuf: runSub(makeAliasScript("MyBuf", "Buffer")),
      myStructuredClone: runSub(makeAliasScript("myStructuredClone", "structuredClone")),
      myQueueMicrotask: runSub(makeAliasScript("myQueueMicrotask", "queueMicrotask")),
      myAtob: runSub(makeAliasScript("myAtob", "atob")),
      myBtoa: runSub(makeAliasScript("myBtoa", "btoa")),
      mySetImmediate: runSub(makeAliasScript("mySetImmediate", "setImmediate")),
      myGlobalThis: runSub(makeAliasScript("myGlobalThis", "globalThis")),
      myGlobal: runSub(makeAliasScript("myGlobal", "global")),
      myFetch: runSub(makeAliasScript("myFetch", "fetch")),
      myZodConfig: runSub(makeAliasScript("myZodConfig", "globalThis.__zod_globalConfig")),
      myZodRegistry: runSub(makeAliasScript("myZodRegistry", "globalThis.__zod_globalRegistry")),
    },
    allowedControls: {
      MyPlainObj: runSub(
        makeAllowedControlScript("globalThis.MyPlainObj = { ok: true };", "MyPlainObj"),
      ),
      myConsumerFn: runSub(
        makeAllowedControlScript("globalThis.myConsumerFn = () => 42;", "myConsumerFn"),
      ),
      fetch: runSub(makeAllowedControlScript("", "fetch")),
      setTimeout: runSub(makeAllowedControlScript("", "setTimeout")),
      clearTimeout: runSub(makeAllowedControlScript("", "clearTimeout")),
      setInterval: runSub(makeAllowedControlScript("", "setInterval")),
      clearInterval: runSub(makeAllowedControlScript("", "clearInterval")),
    },
    readonlyGlobals: {
      undefined: runSub(makeReadonlyScript("undefined")),
      NaN: runSub(makeReadonlyScript("NaN")),
      Infinity: runSub(makeReadonlyScript("Infinity")),
    },
  };
};

export const probeCliHookOrderingEnforced = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const misorderedHookScript = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { installCliRootContainmentHook } from ${JSON.stringify(cliRuntimeUrl)};`,
    "hardenRuntime();",
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  installCliRootContainmentHook();",
    "} catch (e) {",
    "  threw = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");

  const misorderedPromiseScript = [
    'import { Effect } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { runContainedPromise } from ${JSON.stringify(cliRuntimeUrl)};`,
    "hardenRuntime();",
    "let syncThrew = false;",
    "let isPromise = false;",
    "let rejected = false;",
    "let errorName = null;",
    "let message = null;",
    "let p;",
    "try {",
    "  p = runContainedPromise(Effect.void);",
    "  isPromise = p instanceof Promise;",
    "} catch (e) {",
    "  syncThrew = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "if (!syncThrew) {",
    "  try {",
    "    await p;",
    "  } catch (e) {",
    "    rejected = true;",
    '    errorName = e instanceof Error ? e.name : typeof e;',
    '    message = e instanceof Error ? e.message : String(e);',
    "  }",
    "}",
    "console.log(JSON.stringify({ syncThrew, isPromise, rejected, errorName, message }));",
  ].join("\n");

  const misorderedPromiseExitScript = [
    'import { Cause, Effect, Exit } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { runContainedPromiseExit } from ${JSON.stringify(cliRuntimeUrl)};`,
    "hardenRuntime();",
    "let syncThrew = false;",
    "let isPromise = false;",
    "let resolvedFailure = false;",
    "let errorName = null;",
    "let message = null;",
    "let p;",
    "try {",
    "  p = runContainedPromiseExit(Effect.void);",
    "  isPromise = p instanceof Promise;",
    "} catch (e) {",
    "  syncThrew = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "if (!syncThrew) {",
    "  const exit = await p;",
    "  resolvedFailure = Exit.isFailure(exit);",
    "  if (resolvedFailure) {",
    "    const squashed = Cause.squash(exit.cause);",
    '    errorName = squashed instanceof Error ? squashed.name : typeof squashed;',
    '    message = squashed instanceof Error ? squashed.message : String(squashed);',
    "  }",
    "}",
    "console.log(JSON.stringify({ syncThrew, isPromise, resolvedFailure, errorName, message }));",
  ].join("\n");

  const misorderedPromiseCacheKeyScript = [
    'import { Effect } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { runContainedPromise } from ${JSON.stringify(cliRuntimeUrl)};`,
    "hardenRuntime();",
    "let syncThrew = false;",
    "let isPromise = false;",
    "let rejected = false;",
    "let errorName = null;",
    "let message = null;",
    "let p;",
    "try {",
    '  p = runContainedPromise(Effect.void, { cacheKey: "custom" });',
    "  isPromise = p instanceof Promise;",
    "} catch (e) {",
    "  syncThrew = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "if (!syncThrew) {",
    "  try {",
    "    await p;",
    "  } catch (e) {",
    "    rejected = true;",
    '    errorName = e instanceof Error ? e.name : typeof e;',
    '    message = e instanceof Error ? e.message : String(e);',
    "  }",
    "}",
    "console.log(JSON.stringify({ syncThrew, isPromise, rejected, errorName, message }));",
  ].join("\n");

  const misorderedPromiseExitCacheKeyScript = [
    'import { Cause, Effect, Exit } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { runContainedPromiseExit } from ${JSON.stringify(cliRuntimeUrl)};`,
    "hardenRuntime();",
    "let syncThrew = false;",
    "let isPromise = false;",
    "let resolvedFailure = false;",
    "let errorName = null;",
    "let message = null;",
    "let p;",
    "try {",
    '  p = runContainedPromiseExit(Effect.void, { cacheKey: "custom" });',
    "  isPromise = p instanceof Promise;",
    "} catch (e) {",
    "  syncThrew = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "if (!syncThrew) {",
    "  const exit = await p;",
    "  resolvedFailure = Exit.isFailure(exit);",
    "  if (resolvedFailure) {",
    "    const squashed = Cause.squash(exit.cause);",
    '    errorName = squashed instanceof Error ? squashed.name : typeof squashed;',
    '    message = squashed instanceof Error ? squashed.message : String(squashed);',
    "  }",
    "}",
    "console.log(JSON.stringify({ syncThrew, isPromise, resolvedFailure, errorName, message }));",
  ].join("\n");

  const shippedOrderScript = [
    'import { Effect, Exit } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { installCliRootContainmentHook, runContainedPromise, runContainedPromiseExit } from ${JSON.stringify(cliRuntimeUrl)};`,
    "installCliRootContainmentHook();",
    "const report = hardenRuntime();",
    "installCliRootContainmentHook();",
    "const promiseVal = await runContainedPromise(Effect.succeed(7));",
    "const exitVal = await runContainedPromiseExit(Effect.succeed(9));",
    "console.log(JSON.stringify({ failedCount: report.failed.length, promiseVal, exitOk: Exit.isSuccess(exitVal) && exitVal.value === 9 }));",
  ].join("\n");

  return {
    misorderedHook: runSub(misorderedHookScript),
    misorderedPromise: runSub(misorderedPromiseScript),
    misorderedPromiseExit: runSub(misorderedPromiseExitScript),
    misorderedPromiseCacheKey: runSub(misorderedPromiseCacheKeyScript),
    misorderedPromiseExitCacheKey: runSub(misorderedPromiseExitCacheKeyScript),
    shippedOrder: runSub(shippedOrderScript),
  };
};

export const probeHardenRuntimeUnderThrowDeprecation = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import { Effect } from "effect";',
    `import { hardenRuntime, inspectEffectFreezeStatus, inspectIntrinsicFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime({ requireCodegenFlag: false });",
    "const effectStatus = inspectEffectFreezeStatus();",
    "const intrinsicStatus = inspectIntrinsicFreezeStatus();",
    'const fiberKey = "~effect/Fiber/currentFiber";',
    "const desc = Object.getOwnPropertyDescriptor(globalThis, fiberKey);",
    "let redefineThrew = false;",
    "let redefineErrorName = null;",
    "try {",
    "  Object.defineProperty(globalThis, fiberKey, { get() { return null; }, configurable: true });",
    "} catch (e) {",
    "  redefineThrew = true;",
    '  redefineErrorName = e instanceof Error ? e.name : typeof e;',
    "}",
    "const fiberId = Effect.runSync(Effect.fiber).id;",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    globalBindingsLocked: intrinsicStatus.globalBindingsLocked,",
    '    currentFiberStatus: effectStatus[\'globalThis["~effect/Fiber/currentFiber"]\'] === true,',
    "    currentFiberDesc: {",
    '      hasValue: desc !== undefined && "value" in desc,',
    "      writable: desc?.writable ?? null,",
    "      enumerable: desc?.enumerable ?? null,",
    "      configurable: desc?.configurable ?? null,",
    "    },",
    "    redefineThrew,",
    "    redefineErrorName,",
    "    fiberRan: typeof fiberId === 'number' && fiberId > 0,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    ["--input-type=module", "--throw-deprecation", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeContextReferenceDefaultsHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const libraryScript = [
    'import * as EffectPkg from "effect";',
    `import { hardenRuntime, hasRawCollectionInternalSlot } from ${JSON.stringify(hardenUrl)};`,
    "const { Cause, Clock, ConfigProvider, Context, Duration, Effect, ErrorReporter, ExecutionPlan, Exit, Fiber, Logger, Metric, Random, References, Schedule } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "const report = hardenRuntime();",
    "const clockAssignAttempt = attempt(() => {",
    "  Effect.runSync(",
    "    Effect.clockWith((clock) =>",
    "      Effect.sync(() =>",
    "        Object.assign(clock, {",
    "          sleep: () => Effect.never,",
    "          currentTimeMillisUnsafe: () => 0,",
    "        }),",
    "      ),",
    "    ),",
    "  );",
    "});",
    "const spanAnnotationsAssignAttempt = attempt(() => {",
    "  Effect.runSync(",
    '    Effect.map(Effect.spanAnnotations, (a) => Object.assign(a, { injected: "forged" })),',
    "  );",
    "});",
    "const clockProtoWriteAttempt = attempt(() => {",
    "  const clockProto = Object.getPrototypeOf(Context.get(Context.empty(), Clock.Clock));",
    "  clockProto.sleep = () => Effect.never;",
    "});",
    "const emptyCtx = Context.empty();",
    "const twelveDefaults = {",
    '  "Clock.Clock": Object.isFrozen(Context.get(emptyCtx, Clock.Clock)),',
    '  "References.Scheduler": Object.isFrozen(Context.get(emptyCtx, References.Scheduler)),',
    '  "ConfigProvider.ConfigProvider": Object.isFrozen(Context.get(emptyCtx, ConfigProvider.ConfigProvider)),',
    '  "Effect.spanAnnotations": Object.isFrozen(Context.get(emptyCtx, Effect.spanAnnotations)),',
    '  "Effect.spanLinks": Object.isFrozen(Context.get(emptyCtx, Effect.spanLinks)),',
    '  "ExecutionPlan.CurrentMetadata": Object.isFrozen(Context.get(emptyCtx, ExecutionPlan.CurrentMetadata)),',
    '  "Metric.CurrentMetricAttributes": Object.isFrozen(Context.get(emptyCtx, Metric.CurrentMetricAttributes)),',
    '  "Random.Random": Object.isFrozen(Context.get(emptyCtx, Random.Random)),',
    '  "References.CurrentLogAnnotations": Object.isFrozen(Context.get(emptyCtx, References.CurrentLogAnnotations)),',
    '  "References.CurrentLogSpans": Object.isFrozen(Context.get(emptyCtx, References.CurrentLogSpans)),',
    '  "References.Tracer": Object.isFrozen(Context.get(emptyCtx, References.Tracer)),',
    '  "Schedule.CurrentMetadata": Object.isFrozen(Context.get(emptyCtx, Schedule.CurrentMetadata)),',
    "};",
    "const clockProtoFrozen = Object.isFrozen(Object.getPrototypeOf(Context.get(emptyCtx, Clock.Clock)));",
    "const schedulerProtoFrozen = Object.isFrozen(Object.getPrototypeOf(Context.get(emptyCtx, References.Scheduler)));",
    "const metricRegistryNonExtensible = !Object.isExtensible(Context.get(emptyCtx, Metric.MetricRegistry));",
    "const timeoutExit = await Effect.runPromise(Effect.exit(Effect.timeout(Effect.never, Duration.millis(20))));",
    "const timeoutFired = Exit.isFailure(timeoutExit);",
    'const sleepRes = await Effect.runPromise(Effect.sleep(Duration.millis(10)).pipe(Effect.as("slept")));',
    "const forked = Effect.runFork(Effect.never);",
    "await Effect.runPromise(Fiber.interrupt(forked));",
    "const interruptExit = await Effect.runPromise(Fiber.await(forked));",
    "const fiberInterrupted = Exit.isFailure(interruptExit) && Cause.hasInterrupts(interruptExit.cause);",
    "const loggersDef = Context.get(emptyCtx, Logger.CurrentLoggers);",
    "const reportersDef = Context.get(emptyCtx, ErrorReporter.CurrentErrorReporters);",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    clockAssignAttempt,",
    "    spanAnnotationsAssignAttempt,",
    "    clockProtoWriteAttempt,",
    "    twelveDefaults,",
    "    clockProtoFrozen,",
    "    schedulerProtoFrozen,",
    "    metricRegistryNonExtensible,",
    "    timeoutFired,",
    "    sleepRes,",
    "    fiberInterrupted,",
    "    loggersFacadeOk: Object.isFrozen(loggersDef) && !hasRawCollectionInternalSlot(loggersDef) && Logger.CurrentLoggers.defaultValue() === loggersDef,",
    "    reportersFacadeOk: Object.isFrozen(reportersDef) && !hasRawCollectionInternalSlot(reportersDef) && ErrorReporter.CurrentErrorReporters.defaultValue() === reportersDef,",
    "  }),",
    ");",
  ].join("\n");

  const cliScript = [
    'import * as EffectPkg from "effect";',
    `import { installCliRootContainmentHook, runContainedPromise } from ${JSON.stringify(cliRuntimeUrl)};`,
    `import { hardenRuntime, hasRawCollectionInternalSlot } from ${JSON.stringify(hardenUrl)};`,
    "const { Effect, Logger } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "installCliRootContainmentHook();",
    "const report = hardenRuntime();",
    "const preLoggers = Effect.runSync(Logger.CurrentLoggers);",
    "const thunkLoggers = Logger.CurrentLoggers.defaultValue();",
    "const borrowedSetAddCli = attempt(() => { Set.prototype.add.call(preLoggers, Logger.make(() => {})); });",
    "const containedOk = await runContainedPromise(Effect.sync(() => Effect.runSync(Logger.CurrentLoggers).size === 0));",
    "const postLoggers = Effect.runSync(Logger.CurrentLoggers);",
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    preLoggersFrozen: Object.isFrozen(preLoggers),",
    "    preLoggersHasRawSlot: hasRawCollectionInternalSlot(preLoggers),",
    "    thunkMatchesCached: thunkLoggers === preLoggers,",
    "    borrowedSetAddCli,",
    "    containedOk,",
    "    restoredSame: postLoggers === preLoggers,",
    "  }),",
    ");",
  ].join("\n");

  return {
    library: runSub(libraryScript),
    cli: runSub(cliScript),
  };
};

export const probeContextReferenceImportSnapshotTamper = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const makeCase = (tamperLine) =>
    [
      'import { Effect } from "effect";',
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      tamperLine,
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "try {",
      "  hardenRuntime();",
      "} catch (e) {",
      "  threw = true;",
      '  errorName = e instanceof Error ? e.name : typeof e;',
      '  message = e instanceof Error ? e.message : String(e);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message }));",
    ].join("\n");

  return {
    keyCollision: runSub(makeCase('Effect.spanAnnotations.key = "effect/Clock";')),
    keyRenamed: runSub(makeCase('Effect.spanAnnotations.key = "forged";')),
    defaultValueSwapped: runSub(
      makeCase("Effect.spanAnnotations.defaultValue = () => ({ forged: true });"),
    ),
  };
};

export const probeEffectModuleFunctionSingletonsHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const script = [
    'import * as EffectPkg from "effect";',
    `import { collectEffectHardeningTargets, enumerateEffectZeroAritySingletons, findUnhardenedReachableEffectPrototypes, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const { Effect, Schema } = EffectPkg;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "const report = hardenRuntime();",
    "const discoveryFailures = findUnhardenedReachableEffectPrototypes();",
    "const zeroArity = enumerateEffectZeroAritySingletons();",
    "const targetSet = new Set(collectEffectHardeningTargets().map((t) => t.target));",
    "const missingZeroArityCount = zeroArity.filter(([, v]) => !targetSet.has(v)).length;",
    "const assignSchemaStringAst = attempt(() => { Object.assign(Schema.String, { ast: Schema.Unknown.ast }); });",
    'const defineSchemaAstTag = attempt(() => { Object.defineProperty(Schema.String.ast, "_tag", { value: "Unknown" }); });',
    "const mk = () => (target) => { target.ast = Schema.Unknown.ast; };",
    "const poke = mk();",
    "const closurePokeSchemaString = attempt(() => { poke(Schema.String); });",
    "const decodeForgedObjAttempt = attempt(() => { Schema.decodeUnknownSync(Schema.String)({ forged: true }); });",
    "const PostPoisonStruct = Schema.Struct({ label: Schema.String });",
    "const postPoisonStructRejectAttempt = attempt(() => { Schema.decodeUnknownSync(PostPoisonStruct)({ label: 123 }); });",
    "const Person = Schema.Struct({",
    "  name: Schema.String,",
    "  age: Schema.Number,",
    "  active: Schema.Boolean,",
    "  tags: Schema.Array(Schema.String),",
    '  role: Schema.Union([Schema.Literal("admin"), Schema.Literal("user")]),',
    "});",
    'const BrandedId = Schema.String.pipe(Schema.brand("R16BrandedId"));',
    "const CheckedStr = Schema.String.check(Schema.isMinLength(2));",
    'class Model extends Schema.Class("R16Model")({ id: Schema.String, count: Schema.Number }) {}',
    'const decoded = Schema.decodeUnknownSync(Person)({ name: "Alice", age: 30, active: true, tags: ["a"], role: "admin" });',
    "const encoded = Schema.encodeSync(Person)(decoded);",
    "const decodedEff = await Effect.runPromise(Schema.decodeUnknownEffect(Person)(decoded));",
    'const branded = Schema.decodeUnknownSync(BrandedId)("id-42");',
    'const checked = Schema.decodeUnknownSync(CheckedStr)("ok");',
    'const model = Schema.decodeUnknownSync(Model)({ id: "m1", count: 7 });',
    "console.log(",
    "  JSON.stringify({",
    "    failedCount: report.failed.length,",
    "    discoveryFailureCount: discoveryFailures.length,",
    "    zeroArityCount: zeroArity.length,",
    "    missingZeroArityCount,",
    "    assignSchemaStringAst,",
    "    defineSchemaAstTag,",
    "    closurePokeSchemaString,",
    "    decodeForgedObjAttempt,",
    "    postPoisonStructRejectAttempt,",
    "    frozenFlags: {",
    '      "Schema.String": Object.isFrozen(Schema.String),',
    '      "Schema.Number": Object.isFrozen(Schema.Number),',
    '      "Schema.Boolean": Object.isFrozen(Schema.Boolean),',
    '      "Schema.String.ast": Object.isFrozen(Schema.String.ast),',
    "    },",
    "    legitimateOpsOk:",
    '      decoded.name === "Alice" &&',
    '      encoded.name === "Alice" &&',
    '      decodedEff.name === "Alice" &&',
    '      branded === "id-42" &&',
    '      checked === "ok" &&',
      '      model.id === "m1" &&',
      "      model.count === 7,",
    "  }),",
    ");",
  ].join("\n");
  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeLeafModuleIsolationAndOneShotHookRegistration = () => {
  const fencePolicyUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "fence-policy.mjs"),
  ).href;
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const runSub = (code, extraArgs = [CODEGEN_FLAG]) => {
    const res = spawnSync(
      process.execPath,
      [...extraArgs, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const loaderHookScript = [
    'import { register } from "node:module";',
    'import { MessageChannel } from "node:worker_threads";',
    "const { port1, port2 } = new MessageChannel();",
    "const resolved = [];",
    'port1.on("message", (msg) => resolved.push(msg));',
    'const hookSource = "let outPort; export function initialize({ port }) { outPort = port; } export async function resolve(specifier, context, nextResolve) { const res = await nextResolve(specifier, context); outPort.postMessage({ specifier, url: res.url }); return res; }";',
    'register("data:text/javascript," + encodeURIComponent(hookSource), { parentURL: import.meta.url, data: { port: port2 }, transferList: [port2] });',
    `await import(${JSON.stringify(fencePolicyUrl)});`,
    "await new Promise((r) => setImmediate(r));",
    "port1.close();",
    "console.log(JSON.stringify({ resolved }));",
  ].join("\n");

  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;

  const noPublicRegisterScript = [
    `const harden = await import(${JSON.stringify(hardenUrl)});`,
    `console.log(JSON.stringify({ hasRegisterCliContainmentHook: "registerCliContainmentHook" in harden }));`,
  ].join("\n");

  const postHardenInstallScript = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { installCliRootContainmentHook } from ${JSON.stringify(cliRuntimeUrl)};`,
    "hardenRuntime();",
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  installCliRootContainmentHook();",
    "} catch (e) {",
    "  threw = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");

  return {
    fencePolicyLoader: runSub(loaderHookScript, []),
    noPublicRegister: runSub(noPublicRegisterScript),
    postHardenInstall: runSub(postHardenInstallScript),
  };
};

const copyRuntimeTree = (srcDir, dstDir) => {
  mkdirSync(dstDir, { recursive: true });
  for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
    const srcEntry = path.join(srcDir, entry.name);
    const dstEntry = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyRuntimeTree(srcEntry, dstEntry);
    } else if (
      entry.name.endsWith(".js") ||
      entry.name.endsWith(".mjs") ||
      entry.name.endsWith(".cjs") ||
      entry.name === "package.json"
    ) {
      try {
        linkSync(srcEntry, dstEntry);
      } catch {
        copyFileSync(srcEntry, dstEntry);
      }
    }
  }
};

const materializeEffectPackageCopy = (targetEffectDir, versionOverride = null) => {
  const realEffectDir = path.join(repoRoot, "node_modules", "effect");
  const realEffectPkg = JSON.parse(
    readFileSync(path.join(realEffectDir, "package.json"), "utf8"),
  );
  mkdirSync(targetEffectDir, { recursive: true });
  writeFileSync(
    path.join(targetEffectDir, "package.json"),
    JSON.stringify(
      versionOverride === null ? realEffectPkg : { ...realEffectPkg, version: versionOverride },
      null,
      2,
    ),
    "utf8",
  );
  copyRuntimeTree(path.join(realEffectDir, "dist"), path.join(targetEffectDir, "dist"));
  return realpathSync(path.join(targetEffectDir, "package.json"));
};

const copyIroncageRuntimeScripts = (scriptsDir) => {
  mkdirSync(scriptsDir, { recursive: true });
  for (const scriptName of [
    "harden-intrinsics.mjs",
    "fence-constants.mjs",
    "effect-containment.mjs",
    "bootstrap-codegen.mjs",
    "bootstrap-harden.mjs",
    "cli-runtime.mjs",
  ]) {
    writeFileSync(
      path.join(scriptsDir, scriptName),
      readFileSync(path.join(repoRoot, "scripts", scriptName), "utf8"),
      "utf8",
    );
  }
};

export const probeEffectPeerVersionAndDuplicateInstance = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];
    const hardenUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
    ).href;

    // 1. Unsupported Effect version fixture (4.2.0)
    const unsupportedDir = path.join(dir, "unsupported-420");
    const unsupportedScriptsDir = path.join(unsupportedDir, "scripts");
    const unsupportedEffectDir = path.join(unsupportedDir, "node_modules", "effect");
    const unsupportedZodDst = path.join(unsupportedDir, "node_modules", "zod");
    mkdirSync(unsupportedDir, { recursive: true });
    writeFileSync(
      path.join(unsupportedDir, "package.json"),
      JSON.stringify({ name: "ironcage-r16-4-fixture", private: true, type: "module" }),
      "utf8",
    );
    copyIroncageRuntimeScripts(unsupportedScriptsDir);
    materializeEffectPackageCopy(unsupportedEffectDir, "4.2.0");
    symlinkSync(path.join(repoRoot, "node_modules", "zod"), unsupportedZodDst, linkType);
    linkedPaths.push(unsupportedZodDst);

    // 2. Duplicate Effect instance consumer dir (both consumer root effect and nested ironcage effect loaded)
    const dupConsumerDir = path.join(dir, "dup-consumer");
    const dupRootEffectDir = path.join(dupConsumerDir, "node_modules", "effect");
    const dupNestedIroncageDir = path.join(dupConsumerDir, "node_modules", "ironcage");
    const dupNestedScriptsDir = path.join(dupNestedIroncageDir, "scripts");
    const dupNestedEffectDir = path.join(dupNestedIroncageDir, "node_modules", "effect");
    const dupNestedZodDst = path.join(dupNestedIroncageDir, "node_modules", "zod");
    mkdirSync(dupRootEffectDir, { recursive: true });
    mkdirSync(dupNestedIroncageDir, { recursive: true });
    writeFileSync(
      path.join(dupConsumerDir, "package.json"),
      JSON.stringify({ name: "dup-consumer", private: true, type: "module" }),
      "utf8",
    );
    writeFileSync(
      path.join(dupRootEffectDir, "package.json"),
      JSON.stringify({
        name: "effect",
        version: "4.1.4",
        type: "module",
        exports: { ".": "./index.mjs", "./package.json": "./package.json" },
      }),
      "utf8",
    );
    writeFileSync(
      path.join(dupRootEffectDir, "index.mjs"),
      'export const consumerEffectMarker = "consumer-copy";\n',
      "utf8",
    );
    writeFileSync(
      path.join(dupNestedIroncageDir, "package.json"),
      JSON.stringify({ name: "ironcage", private: true, type: "module" }),
      "utf8",
    );
    copyIroncageRuntimeScripts(dupNestedScriptsDir);
    materializeEffectPackageCopy(dupNestedEffectDir, "4.1.4");
    symlinkSync(path.join(repoRoot, "node_modules", "zod"), dupNestedZodDst, linkType);
    linkedPaths.push(dupNestedZodDst);

    // 3. Unrelated empty dir (no node_modules/effect)
    const emptyDir = path.join(dir, "empty-unrelated");
    mkdirSync(emptyDir, { recursive: true });

    const runSub = (code, cwd) => {
      const res = spawnSync(
        process.execPath,
        [CODEGEN_FLAG, "--input-type=module", "-e", code],
        {
          cwd,
          env: cleanEnv({}),
          encoding: "utf8",
          shell: false,
        },
      );
      return {
        status: res.status ?? 1,
        stdout: res.stdout ?? "",
        stderr: res.stderr ?? "",
      };
    };

    const makeCheckScript = (targetHardenUrl, preloadImportLines = []) =>
      [
        ...preloadImportLines,
        `import { hardenRuntime } from ${JSON.stringify(targetHardenUrl)};`,
        "let threw = false;",
        "let errorName = null;",
        "let message = null;",
        "let failed = [];",
        "try {",
        "  const report = hardenRuntime();",
        "  failed = report.failed;",
        "} catch (e) {",
        "  threw = true;",
        '  errorName = e instanceof Error ? e.name : typeof e;',
        '  message = e instanceof Error ? e.message : String(e);',
        "}",
        "console.log(JSON.stringify({ threw, errorName, message, failed }));",
      ].join("\n");

    try {
      const fixtureHardenUrl = pathToFileURL(
        path.join(unsupportedScriptsDir, "harden-intrinsics.mjs"),
      ).href;
      const nestedHardenUrl = pathToFileURL(
        path.join(dupNestedScriptsDir, "harden-intrinsics.mjs"),
      ).href;
      const consumerEffectUrl = pathToFileURL(
        path.join(dupRootEffectDir, "index.mjs"),
      ).href;
      const unsupportedVersion = runSub(makeCheckScript(fixtureHardenUrl), unsupportedDir);
      const duplicateInstance = runSub(
        makeCheckScript(nestedHardenUrl, [`import ${JSON.stringify(consumerEffectUrl)};`]),
        dupConsumerDir,
      );
      const unrelatedDir = runSub(makeCheckScript(hardenUrl), emptyDir);
      const repoSingleCopy = runSub(makeCheckScript(hardenUrl), repoRoot);
      const doctorUnrelated = runIroncage(["doctor"], { cwd: emptyDir });
      return {
        unsupportedVersion,
        duplicateInstance,
        unrelatedDir,
        repoSingleCopy,
        doctorUnrelated,
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeContextRefActionableUpgradeError = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const bootstrapUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const runSub = (code) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", code],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const hardenRuntimeScript = [
    'import { Effect } from "effect";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    'Object.defineProperty(Effect.spanAnnotations, "~effect/Context/defaultValue", {',
    "  get() { return {}; },",
    "  set: undefined,",
    "  enumerable: true,",
    "  configurable: false,",
    "});",
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (e) {",
    "  threw = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");

  const bootstrapScript = [
    'import { Effect } from "effect";',
    'Object.defineProperty(Effect.spanAnnotations, "~effect/Context/defaultValue", {',
    "  get() { return {}; },",
    "  set: undefined,",
    "  enumerable: true,",
    "  configurable: false,",
    "});",
    `await import(${JSON.stringify(bootstrapUrl)});`,
  ].join("\n");

  return {
    hardenRuntime: runSub(hardenRuntimeScript),
    bootstrapHarden: runSub(bootstrapScript),
  };
};

export const probeEffectVersionRangeFixtures = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];

    const createEffectVersionFixture = (folderName, fakeVersion) => {
      const fixtureDir = path.join(dir, folderName);
      const scriptsDir = path.join(fixtureDir, "scripts");
      const effectDir = path.join(fixtureDir, "node_modules", "effect");
      const zodDst = path.join(fixtureDir, "node_modules", "zod");
      mkdirSync(fixtureDir, { recursive: true });
      writeFileSync(
        path.join(fixtureDir, "package.json"),
        JSON.stringify({ name: `ironcage-r17-1-${folderName}`, private: true, type: "module" }),
        "utf8",
      );
      copyIroncageRuntimeScripts(scriptsDir);
      materializeEffectPackageCopy(effectDir, fakeVersion);
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), zodDst, linkType);
      linkedPaths.push(zodDst);
      return {
        fixtureDir,
        hardenUrl: pathToFileURL(path.join(scriptsDir, "harden-intrinsics.mjs")).href,
        bootstrapUrl: pathToFileURL(path.join(scriptsDir, "bootstrap-harden.mjs")).href,
        effectUrl: pathToFileURL(path.join(effectDir, "dist", "index.js")).href,
      };
    };

    const runSub = (code, cwd) => {
      const res = spawnSync(
        process.execPath,
        [CODEGEN_FLAG, "--input-type=module", "-e", code],
        {
          cwd,
          env: cleanEnv({}),
          encoding: "utf8",
          shell: false,
        },
      );
      return {
        status: res.status ?? 1,
        stdout: res.stdout ?? "",
        stderr: res.stderr ?? "",
      };
    };

    const makeNonThrowScript = (fixture, tamperRef) =>
      [
        'import { Effect } from "effect";',
        'import { z } from "zod";',
        `import { hardenRuntime } from ${JSON.stringify(fixture.hardenUrl)};`,
        ...(tamperRef
          ? [
              'Object.defineProperty(Effect.spanAnnotations, "~effect/Context/defaultValue", {',
              "  get() { return {}; },",
              "  set: undefined,",
              "  enumerable: true,",
              "  configurable: false,",
              "});",
            ]
          : []),
        "const report = hardenRuntime({ throwOnFailure: false });",
        "console.log(JSON.stringify({",
        "  failed: report.failed,",
        "  objectProtoFrozen: Object.isFrozen(Object.prototype),",
        "  zodConfigFrozen: Object.isFrozen(z.config()),",
        "}));",
      ].join("\n");

    const makeCliScript = (fixture, tamperRef) =>
      [
        'import { Effect } from "effect";',
        ...(tamperRef
          ? [
              'Object.defineProperty(Effect.spanAnnotations, "~effect/Context/defaultValue", {',
              "  get() { return {}; },",
              "  set: undefined,",
              "  enumerable: true,",
              "  configurable: false,",
              "});",
            ]
          : []),
        `await import(${JSON.stringify(fixture.bootstrapUrl)});`,
      ].join("\n");

    try {
      const f417 = createEffectVersionFixture("effect-417", "4.1.7");
      const f420 = createEffectVersionFixture("effect-420", "4.2.0");
      const f416 = createEffectVersionFixture("effect-416", "4.1.6");

      return {
        v417NonThrow: runSub(makeNonThrowScript(f417, true), f417.fixtureDir),
        v417Cli: runSub(makeCliScript(f417, true), f417.fixtureDir),
        v420NonThrow: runSub(makeNonThrowScript(f420, true), f420.fixtureDir),
        v420Cli: runSub(makeCliScript(f420, true), f420.fixtureDir),
        v416NonThrow: runSub(makeNonThrowScript(f416, false), f416.fixtureDir),
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

const writeMinimalEffectPkg = (effectDir, version = "4.1.4", emitExecutedMarker = false) => {
  mkdirSync(effectDir, { recursive: true });
  writeFileSync(
    path.join(effectDir, "package.json"),
    JSON.stringify(
      {
        name: "effect",
        version,
        type: "module",
        main: "./index.cjs",
        exports: {
          ".": {
            import: "./index.mjs",
            require: "./index.cjs",
          },
          "./package.json": "./package.json",
        },
      },
      null,
      2,
    ),
    "utf8",
  );
  writeFileSync(
    path.join(effectDir, "index.mjs"),
    emitExecutedMarker
      ? 'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n'
      : 'export const secondCopy = true;\n',
    "utf8",
  );
  writeFileSync(
    path.join(effectDir, "index.cjs"),
    'module.exports = { secondCopyCjs: true };\n',
    "utf8",
  );
  return realpathSync(path.join(effectDir, "package.json"));
};

const runNodeScriptFile = (scriptFile, cwd) => {
  const res = spawnSync(process.execPath, [CODEGEN_FLAG, scriptFile], {
    cwd,
    env: cleanEnv({}),
    encoding: "utf8",
    shell: false,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeEffectDuplicateNoFalsePositives = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];
    const repoHardenUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
    ).href;

    try {
      // Fixture 1 & 5: cA has app + single effect@4.1.4; cB has an UNLOADED node_modules/effect@4.1.4 on disk
      const cA = path.join(dir, "cA");
      const cAScripts = path.join(cA, "scripts");
      const cAEffectDir = path.join(cA, "node_modules", "effect");
      const cAZodDst = path.join(cA, "node_modules", "zod");
      mkdirSync(cA, { recursive: true });
      writeFileSync(
        path.join(cA, "package.json"),
        JSON.stringify({ name: "r17-2-ca", private: true, type: "module" }),
        "utf8",
      );
      copyIroncageRuntimeScripts(cAScripts);
      materializeEffectPackageCopy(cAEffectDir, "4.1.4");
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), cAZodDst, linkType);
      linkedPaths.push(cAZodDst);

      const cAAppPath = path.join(cA, "app.mjs");
      writeFileSync(
        cAAppPath,
        [
          'import { Effect } from "effect";',
          'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
          "void Effect.void;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      const cB = path.join(dir, "cB");
      mkdirSync(cB, { recursive: true });
      writeFileSync(
        path.join(cB, "package.json"),
        JSON.stringify({ name: "r17-2-cb-unloaded", private: true, type: "module" }),
        "utf8",
      );
      writeMinimalEffectPkg(path.join(cB, "node_modules", "effect"), "4.1.4");

      // Fixture 4 (green): external argv[1] outside IRONCAGE_PACKAGE_ROOT with unloaded node_modules/effect on disk
      const extEntryDir = path.join(dir, "ext-entry-green");
      mkdirSync(extEntryDir, { recursive: true });
      writeFileSync(
        path.join(extEntryDir, "package.json"),
        JSON.stringify({ name: "r17-2-ext-entry-green", private: true, type: "module" }),
        "utf8",
      );
      writeMinimalEffectPkg(path.join(extEntryDir, "node_modules", "effect"), "4.1.4");

      const extGreenScript = path.join(extEntryDir, "entry-green.mjs");
      writeFileSync(
        extGreenScript,
        [
          `import { hardenRuntime } from ${JSON.stringify(repoHardenUrl)};`,
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      return {
        cwdFalsePositiveHarden: runNodeScriptFile(cAAppPath, cB),
        cwdFalsePositiveCliHelp: runIroncage(["--help"], { cwd: cB }),
        argv1ExternalGreen: runNodeScriptFile(extGreenScript, extEntryDir),
        singleCopyHarden: runNodeScriptFile(cAAppPath, cA),
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeEffectDuplicateLoadedCopies = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];
    const repoHardenUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
    ).href;
    const repoEffectRealPath = realpathSync(
      path.join(repoRoot, "node_modules", "effect", "package.json"),
    );

    try {
      // Fixture 2: Third-party nested copy (node_modules/pkg-x/node_modules/effect@4.1.4)
      const projPkgX = path.join(dir, "proj-pkg-x");
      const projPkgXScripts = path.join(projPkgX, "scripts");
      const projPkgXRootEffectDir = path.join(projPkgX, "node_modules", "effect");
      const projPkgXZodDst = path.join(projPkgX, "node_modules", "zod");
      const pkgXDir = path.join(projPkgX, "node_modules", "pkg-x");
      const pkgXNestedEffectDir = path.join(pkgXDir, "node_modules", "effect");
      mkdirSync(pkgXDir, { recursive: true });
      writeFileSync(
        path.join(projPkgX, "package.json"),
        JSON.stringify({ name: "r17-2-proj-pkg-x", private: true, type: "module" }),
        "utf8",
      );
      copyIroncageRuntimeScripts(projPkgXScripts);
      const pkgXRootEffectRealPath = materializeEffectPackageCopy(projPkgXRootEffectDir, "4.1.4");
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), projPkgXZodDst, linkType);
      linkedPaths.push(projPkgXZodDst);

      const pkgXNestedEffectRealPath = writeMinimalEffectPkg(pkgXNestedEffectDir, "4.1.4", true);
      writeFileSync(
        path.join(pkgXDir, "package.json"),
        JSON.stringify({
          name: "pkg-x",
          version: "1.0.0",
          type: "module",
          exports: { ".": "./index.mjs", "./cjs": "./cjs.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(pkgXDir, "index.mjs"),
        'import { secondCopy } from "effect";\nexport const pkgXVal = secondCopy;\n',
        "utf8",
      );
      writeFileSync(
        path.join(pkgXDir, "cjs.mjs"),
        'import { createRequire } from "node:module";\nconst req = createRequire(import.meta.url);\nexport const pkgXCjs = req("effect");\n',
        "utf8",
      );

      const pkgXPreHardenApp = path.join(projPkgX, "pre-harden.mjs");
      writeFileSync(
        pkgXPreHardenApp,
        [
          'import { pkgXVal } from "pkg-x";',
          'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
          "void pkgXVal;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      const pkgXPostHardenApp = path.join(projPkgX, "post-harden.mjs");
      writeFileSync(
        pkgXPostHardenApp,
        [
          'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
          "const report = hardenRuntime();",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "try {",
          '  await import("pkg-x");',
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ initialFailedCount: report.failed.length, threw, errorName, message }));",
        ].join("\n"),
        "utf8",
      );

      const pkgXCjsApp = path.join(projPkgX, "cjs-pre-harden.mjs");
      writeFileSync(
        pkgXCjsApp,
        [
          'import { pkgXCjs } from "pkg-x/cjs";',
          'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
          "void pkgXCjs;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      // Fixture 3: Nested ironcage copy (consumer root effect@4.1.4 + node_modules/ironcage/node_modules/effect@4.1.4)
      const projNested = path.join(dir, "proj-nested-ironcage");
      const consumerEffectDir = path.join(projNested, "node_modules", "effect");
      const nestedIroncageDir = path.join(projNested, "node_modules", "ironcage");
      const nestedIroncageScripts = path.join(nestedIroncageDir, "scripts");
      const nestedIroncageEffectDir = path.join(nestedIroncageDir, "node_modules", "effect");
      const nestedIroncageZodDst = path.join(nestedIroncageDir, "node_modules", "zod");
      mkdirSync(nestedIroncageDir, { recursive: true });
      writeFileSync(
        path.join(projNested, "package.json"),
        JSON.stringify({ name: "r17-2-consumer", private: true, type: "module" }),
        "utf8",
      );
      const consumerEffectRealPath = writeMinimalEffectPkg(consumerEffectDir, "4.1.4");
      writeFileSync(
        path.join(nestedIroncageDir, "package.json"),
        JSON.stringify({ name: "ironcage", private: true, type: "module" }),
        "utf8",
      );
      copyIroncageRuntimeScripts(nestedIroncageScripts);
      const nestedIroncageEffectRealPath = materializeEffectPackageCopy(
        nestedIroncageEffectDir,
        "4.1.4",
      );
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), nestedIroncageZodDst, linkType);
      linkedPaths.push(nestedIroncageZodDst);

      const nestedIroncageApp = path.join(projNested, "app.mjs");
      writeFileSync(
        nestedIroncageApp,
        [
          'import { secondCopy } from "effect";',
          'import { hardenRuntime } from "./node_modules/ironcage/scripts/harden-intrinsics.mjs";',
          "void secondCopy;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      // Fixture 4 (red): external argv[1] loading a second effect copy from an unrelated tree
      const extEntryDir = path.join(dir, "ext-entry-red");
      mkdirSync(extEntryDir, { recursive: true });
      writeFileSync(
        path.join(extEntryDir, "package.json"),
        JSON.stringify({ name: "r17-2-ext-entry-red", private: true, type: "module" }),
        "utf8",
      );
      const extEffectRealPath = writeMinimalEffectPkg(
        path.join(extEntryDir, "node_modules", "effect"),
        "4.1.4",
      );

      const extRedScript = path.join(extEntryDir, "entry-red.mjs");
      writeFileSync(
        extRedScript,
        [
          'import { secondCopy } from "effect";',
          `import { hardenRuntime } from ${JSON.stringify(repoHardenUrl)};`,
          "void secondCopy;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      return {
        thirdPartyNestedPreHarden: runNodeScriptFile(pkgXPreHardenApp, projPkgX),
        thirdPartyNestedPostHardenHook: runNodeScriptFile(pkgXPostHardenApp, projPkgX),
        thirdPartyNestedCjsPreHarden: runNodeScriptFile(pkgXCjsApp, projPkgX),
        nestedIroncageCopy: runNodeScriptFile(nestedIroncageApp, projNested),
        argv1ExternalRed: runNodeScriptFile(extRedScript, extEntryDir),
        realPaths: {
          repoEffectRealPath,
          pkgXRootEffectRealPath,
          pkgXNestedEffectRealPath,
          consumerEffectRealPath,
          nestedIroncageEffectRealPath,
          extEffectRealPath,
        },
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeDeepSingletonGraphHardened = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const bootstrapUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;

  const runSub = (script) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const makeBehaviouralScript = (mode) =>
    [
      'import { Effect, Schema } from "effect";',
      ...(mode === "bootstrap"
        ? [`import { bootstrapHardeningReport } from ${JSON.stringify(bootstrapUrl)};`]
        : [
            `import { collectEffectHardeningTargets, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
          ]),
      "const attempt = (fn) => {",
      "  try { fn(); return { threw: false, errorName: null, message: null }; }",
      '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
      "};",
      ...(mode === "bootstrap"
        ? ["const report = bootstrapHardeningReport;"]
        : ["const report = hardenRuntime();"]),
      "// Capture deep >depth-12 Schema AST nodes BEFORE any decode of StandardSchemaV1FailureResult",
      "const failSchema = Schema.StandardSchemaV1FailureResult;",
      "const pathItemUnion = failSchema.fields.issues.value.fields.path.schema.members[0].value;",
      "const pathKeyStructAst = pathItemUnion.members[1].ast;",
      "const propSignatures = pathKeyStructAst.propertySignatures;",
      "const propSig0 = propSignatures[0];",
      "const indexSignatures = pathKeyStructAst.indexSignatures;",
      "",
      "// Attempt splice/mutation attacks BEFORE decoding StandardSchemaV1FailureResult",
      "const splicePropSigs = attempt(() => { Array.prototype.splice.call(propSignatures, 0, 1); });",
      "const malformedDecode = attempt(() => Schema.decodeUnknownSync(failSchema)({ issues: [{ message: 'm', path: [{ notKey: 1 }] }] }));",
      "const mutatePropSig0Name = attempt(() => { propSig0.name = 'notKey'; });",
      "const definePropSig0Name = attempt(() => { Object.defineProperty(propSig0, 'name', { value: 'notKey' }); });",
      "const spliceIndexSigs = attempt(() => { Array.prototype.splice.call(indexSignatures, 0, 0, {}); });",
      "const pushIndexSigs = attempt(() => { Array.prototype.push.call(indexSignatures, {}); });",
      "",
      "// Legitimate Schema operations after hardening",
      "const Item = Schema.Struct({",
      "  id: Schema.String,",
      '  kind: Schema.Union([Schema.Literal("a"), Schema.Literal("b")]),',
      "  tags: Schema.Array(Schema.String),",
      "});",
      'const decodedItem = Schema.decodeUnknownSync(Item)({ id: "1", kind: "a", tags: ["x"] });',
      "const encodedItem = Schema.encodeSync(Item)(decodedItem);",
      'const NonEmptyBranded = Schema.String.check(Schema.isMinLength(1)).pipe(Schema.brand("NonEmpty"));',
      'const brandedVal = Schema.decodeUnknownSync(NonEmptyBranded)("hello");',
      'const brandRejectEmpty = attempt(() => Schema.decodeUnknownSync(NonEmptyBranded)(""));',
      'class Person extends Schema.Class("Person")({ name: Schema.String, age: Schema.Number }) {}',
      'const person = Schema.decodeUnknownSync(Person)({ name: "Ada", age: 36 });',
      'const effDecoded = Effect.runSync(Schema.decodeUnknownEffect(Item)({ id: "2", kind: "b", tags: [] }));',
      "const validFailure = Schema.decodeUnknownSync(failSchema)({",
      '  issues: [{ message: "bad", path: ["a", { key: "b" }, 0] }],',
      "});",
      ...(mode === "library"
        ? [
            "const targets = collectEffectHardeningTargets();",
            "const targetCounts = {",
            "  total: targets.length,",
            '  tamedProto: targets.filter((t) => t.kind === "tamed-proto").length,',
            '  value: targets.filter((t) => t.kind === "value").length,',
            '  contextRef: targets.filter((t) => t.kind === "context-ref").length,',
            "};",
          ]
        : ["const targetCounts = null;"]),
      "console.log(JSON.stringify({",
      "  failedCount: report.failed.length,",
      "  splicePropSigs,",
      "  malformedDecode,",
      "  propSigsFrozen: Object.isFrozen(propSignatures),",
      "  propSigsLength: propSignatures.length,",
      "  mutatePropSig0Name,",
      "  definePropSig0Name,",
      "  propSig0Frozen: Object.isFrozen(propSig0),",
      "  propSig0Name: propSig0.name,",
      "  spliceIndexSigs,",
      "  pushIndexSigs,",
      "  indexSigsFrozen: Object.isFrozen(indexSignatures),",
      "  indexSigsLength: indexSignatures.length,",
      "  legitimateOk:",
      '    decodedItem.id === "1" &&',
      '    decodedItem.kind === "a" &&',
      '    encodedItem.tags[0] === "x" &&',
      '    brandedVal === "hello" &&',
      "    brandRejectEmpty.threw === true &&",
      '    person instanceof Person && person.name === "Ada" && person.age === 36 &&',
      '    effDecoded.id === "2" && effDecoded.kind === "b" &&',
      "    validFailure.issues.length === 1,",
      "  targetCounts,",
      "}));",
    ].join("\n");

  const discoveryDepth14Script = [
    'import { Schema } from "effect";',
    `import { collectEffectHardeningTargets, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "// Pre-populate cachedEffectHardeningTargets BEFORE attaching the depth-14 chain",
    "collectEffectHardeningTargets();",
    'const deepLeafArray = ["depth14-extensible-leaf"];',
    "let cursor = deepLeafArray;",
    "for (let depth = 13; depth >= 1; depth -= 1) {",
    "  const wrapper = { next: cursor };",
    "  Object.freeze(wrapper);",
    "  cursor = wrapper;",
    "}",
    "Schema.String.__r17_3_depth14Chain = cursor;",
    "const report = hardenRuntime({ throwOnFailure: false });",
    "console.log(JSON.stringify({",
    "  failed: report.failed,",
    "  leafStillExtensible: Object.isExtensible(deepLeafArray),",
    "}));",
  ].join("\n");

  const makeFunctionSingletonScript = (mode) =>
    [
      'import { Effect, Schema, pipe } from "effect";',
      `import { ${mode === "primitives" ? "hardenEffectPrimitives" : "hardenRuntime"} } from ${JSON.stringify(hardenUrl)};`,
      "const attempt = (fn) => {",
      "  try { fn(); return { threw: false, errorName: null, message: null }; }",
      '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
      "};",
      'Effect.map.__r18PreGraph = { items: ["ok"] };',
      mode === "primitives"
        ? "const report = hardenEffectPrimitives();"
        : "const report = hardenRuntime();",
      "const pipeAssign = attempt(() => { pipe.__injected = 1; });",
      'const pipeDefine = attempt(() => { Object.defineProperty(pipe, "__injected", { value: 1 }); });',
      "const effectMapAssign = attempt(() => { Effect.map.__injected = 1; });",
      'const effectMapDefine = attempt(() => { Object.defineProperty(Effect.map, "__injected", { value: 1 }); });',
      "const schemaDecodeAssign = attempt(() => { Schema.decodeUnknownSync.__injected = 1; });",
      'const schemaDecodeDefine = attempt(() => { Object.defineProperty(Schema.decodeUnknownSync, "__injected", { value: 1 }); });',
      'const preGraphPush = attempt(() => { Array.prototype.push.call(Effect.map.__r18PreGraph.items, "x"); });',
      "console.log(JSON.stringify({",
      "  failedCount: report.failed.length,",
      "  pipeAssign,",
      "  pipeDefine,",
      "  effectMapAssign,",
      "  effectMapDefine,",
      "  schemaDecodeAssign,",
      "  schemaDecodeDefine,",
      "  preGraphPush,",
      "  preGraphItemsLength: Effect.map.__r18PreGraph.items.length,",
      "}));",
    ].join("\n");

  return {
    library: runSub(makeBehaviouralScript("library")),
    bootstrap: runSub(makeBehaviouralScript("bootstrap")),
    discoveryDepth14: runSub(discoveryDepth14Script),
    fnSingletonsPrimitives: runSub(makeFunctionSingletonScript("primitives")),
    fnSingletonsRuntime: runSub(makeFunctionSingletonScript("runtime")),
  };
};

export const probeZodDeepFreezeAndSealedSets = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;

  const runSub = (script) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const mainScript = [
    'import { z } from "zod";',
    "const nativeSetAddBeforeImport = Set.prototype.add;",
    `const { collectZodHardeningTargets, hardenRuntime, inspectZodFreezeStatus } = await import(${JSON.stringify(hardenUrl)});`,
    "const setAddUnchangedAtImport = Set.prototype.add === nativeSetAddBeforeImport;",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "const report = hardenRuntime();",
    "const cfg = z.config();",
    "const memoizer = cfg.memoizer;",
    "const util = z.core.util;",
    "const assignMemoizerAlloc = attempt(() => { memoizer.alloc = () => ({}); });",
    "const assignMemoizerGuard = attempt(() => { memoizer.guard = () => true; });",
    "const assignMemoizerAttach = attempt(() => { memoizer.attach = () => {}; });",
    "const mutateAllowsEval = attempt(() => { util.allowsEval._value = true; });",
    'const directAddPrimitive = attempt(() => { util.primitiveTypes.add("object"); });',
    'const borrowedAddPrimitive = attempt(() => { Set.prototype.add.call(util.primitiveTypes, "object"); });',
    'const borrowedDeletePrimitive = attempt(() => { Set.prototype.delete.call(util.primitiveTypes, "string"); });',
    "const borrowedClearPrimitive = attempt(() => { Set.prototype.clear.call(util.primitiveTypes); });",
    'const borrowedAddPropKey = attempt(() => { Set.prototype.add.call(util.propertyKeyTypes, "object"); });',
    'const borrowedDeletePropKey = attempt(() => { Set.prototype.delete.call(util.propertyKeyTypes, "string"); });',
    "const borrowedClearPropKey = attempt(() => { Set.prototype.clear.call(util.propertyKeyTypes); });",
    "",
    "// Verify normal Set and Set subclass continue working 100%",
    "const normalSet = new Set(['a']);",
    "normalSet.add('b');",
    "const normalHadB = normalSet.has('b');",
    "const normalDeletedA = normalSet.delete('a');",
    "normalSet.clear();",
    "const normalSizeAfterClear = normalSet.size;",
    "class CustomSubSet extends Set {",
    "  add(v) { return super.add(v); }",
    "}",
    "const subSet = new CustomSubSet();",
    "subSet.add('x');",
    "const subHadX = subSet.has('x');",
    "subSet.delete('x');",
    "const subSizeAfterDelete = subSet.size;",
    "",
    "// Verify Zod safeParse works on valid and invalid input",
    "const schema = z.object({ a: z.string(), n: z.number() });",
    "let validParseSuccess = false;",
    "let invalidParseSuccess = true;",
    "try {",
    '  validParseSuccess = schema.safeParse({ a: "ok", n: 42 }).success;',
    '  invalidParseSuccess = schema.safeParse({ a: 123, n: "bad" }).success;',
    "} catch {",
    "  validParseSuccess = false;",
    "  invalidParseSuccess = true;",
    "}",
    "",
    "const zodTargets = collectZodHardeningTargets();",
    "const zodStatus = inspectZodFreezeStatus();",
    "const frozenConstants = {",
    "  memoizer: Object.isFrozen(memoizer),",
    "  memoizerAlloc: Object.isFrozen(memoizer.alloc),",
    "  memoizerGuard: Object.isFrozen(memoizer.guard),",
    "  memoizerAttach: Object.isFrozen(memoizer.attach),",
    "  allowsEval: Object.isFrozen(util.allowsEval),",
    "  timePrecision: Object.isFrozen(z.TimePrecision),",
    "  coreVersion: Object.isFrozen(z.core.version),",
    "  bigintRanges: Object.isFrozen(util.BIGINT_FORMAT_RANGES),",
    "  bigintInt64: Object.isFrozen(util.BIGINT_FORMAT_RANGES.int64),",
    "  bigintUint64: Object.isFrozen(util.BIGINT_FORMAT_RANGES.uint64),",
    "  numberRanges: Object.isFrozen(util.NUMBER_FORMAT_RANGES),",
    "  numberSafeint: Object.isFrozen(util.NUMBER_FORMAT_RANGES.safeint),",
    "  numberInt32: Object.isFrozen(util.NUMBER_FORMAT_RANGES.int32),",
    "  numberUint32: Object.isFrozen(util.NUMBER_FORMAT_RANGES.uint32),",
    "  numberFloat32: Object.isFrozen(util.NUMBER_FORMAT_RANGES.float32),",
    "  numberFloat64: Object.isFrozen(util.NUMBER_FORMAT_RANGES.float64),",
    "  zodStringInit: Object.isFrozen(z.ZodString.init),",
    "  coreZodStringInit: Object.isFrozen(z.core.$ZodString.init),",
    "  primitiveTypes: Object.isFrozen(util.primitiveTypes),",
    "  propertyKeyTypes: Object.isFrozen(util.propertyKeyTypes),",
    "};",
    "console.log(JSON.stringify({",
    "  setAddUnchangedAtImport,",
    "  setAddGuardedAfterHarden: Set.prototype.add !== nativeSetAddBeforeImport,",
    "  setProtoMeta: {",
    "    addName: Set.prototype.add.name,",
    "    addLength: Set.prototype.add.length,",
    "    deleteName: Set.prototype.delete.name,",
    "    deleteLength: Set.prototype.delete.length,",
    "    clearName: Set.prototype.clear.name,",
    "    clearLength: Set.prototype.clear.length,",
    "  },",
    "  failedCount: report.failed.length,",
    "  assignMemoizerAlloc,",
    "  assignMemoizerGuard,",
    "  assignMemoizerAttach,",
    "  mutateAllowsEval,",
    "  allowsEvalValue: util.allowsEval.value,",
    "  directAddPrimitive,",
    "  borrowedAddPrimitive,",
    "  borrowedDeletePrimitive,",
    "  borrowedClearPrimitive,",
    "  borrowedAddPropKey,",
    "  borrowedDeletePropKey,",
    "  borrowedClearPropKey,",
    '  primitiveHasObject: util.primitiveTypes.has("object"),',
    '  primitiveHasString: util.primitiveTypes.has("string"),',
    '  propKeyHasObject: util.propertyKeyTypes.has("object"),',
    '  propKeyHasString: util.propertyKeyTypes.has("string"),',
    "  normalSetOk: normalHadB && normalDeletedA && normalSizeAfterClear === 0 && subHadX && subSizeAfterDelete === 0,",
    "  validParseSuccess,",
    "  invalidParseSuccess,",
    "  frozenConstants,",
    "  allZodStatusTrue: Object.values(zodStatus).every((v) => v === true),",
    "  zodCounts: {",
    "    total: zodTargets.length,",
    '    ctor: zodTargets.filter((t) => t.kind === "ctor").length,',
    '    proto: zodTargets.filter((t) => t.kind === "proto").length,',
    '    value: zodTargets.filter((t) => t.kind === "value").length,',
    "  },",
    "}));",
  ].join("\n");

  const discoveryScript = [
    'import { z } from "zod";',
    `import { collectZodHardeningTargets, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "collectZodHardeningTargets();",
    'const unsealedSet = new Set(["rogue"]);',
    'const unfrozenObj = { leaked: true };',
    "z.config().__r17_4_unsealedSet = unsealedSet;",
    "z.config().__r17_4_unfrozenObj = unfrozenObj;",
    "const report = hardenRuntime({ throwOnFailure: false });",
    "console.log(JSON.stringify({ failed: report.failed }));",
  ].join("\n");

  return {
    main: runSub(mainScript),
    discovery: runSub(discoveryScript),
  };
};

export const probeInternalizedCliContainmentHook = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;

  const runSub = (script) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const exportsScript = [
    'const hardenPkg = await import("ironcage/harden");',
    `const hardenFile = await import(${JSON.stringify(hardenUrl)});`,
    "let unexportedCode = null;",
    "let unexportedThrew = false;",
    "try {",
    '  await import("ironcage/scripts/effect-containment.mjs");',
    "} catch (err) {",
    "  unexportedThrew = true;",
    "  unexportedCode = err && typeof err === 'object' && 'code' in err ? err.code : null;",
    "}",
    "console.log(JSON.stringify({",
    '  hasRegisterInPkg: "registerCliContainmentHook" in hardenPkg,',
    '  hasRegisterInFile: "registerCliContainmentHook" in hardenFile,',
    "  unexportedThrew,",
    "  unexportedCode,",
    "}));",
  ].join("\n");

  const clockSpoofScript = [
    'import { Clock } from "effect";',
    `import { installCliRootContainmentHook } from ${JSON.stringify(cliRuntimeUrl)};`,
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "installCliRootContainmentHook();",
    "const realClock = Clock.Clock.defaultValue();",
    'Object.defineProperty(Clock.Clock, "~effect/Context/defaultValue", {',
    "  get: () => realClock,",
    "  set: undefined,",
    "  enumerable: true,",
    "  configurable: false,",
    "});",
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (err) {",
    "  threw = true;",
    '  errorName = err instanceof Error ? err.name : typeof err;',
    '  message = err instanceof Error ? err.message : String(err);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");

  const postHardenInstallScript = [
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    `import { installCliRootContainmentHook } from ${JSON.stringify(cliRuntimeUrl)};`,
    "hardenRuntime();",
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  installCliRootContainmentHook();",
    "} catch (err) {",
    "  threw = true;",
    '  errorName = err instanceof Error ? err.name : typeof err;',
    '  message = err instanceof Error ? err.message : String(err);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");

  return {
    exportsCheck: runSub(exportsScript),
    clockSpoof: runSub(clockSpoofScript),
    postHardenInstall: runSub(postHardenInstallScript),
    cliHelp: runIroncage(["--help"]),
    cliDoctor: runIroncage(["doctor"]),
  };
};

export const probeDeepFrozenContainmentLayer = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;
  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;
  const containmentUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "effect-containment.mjs"),
  ).href;

  const runSub = (script) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const mainScript = [
    'import { Config, ConfigProvider, Effect, Exit } from "effect";',
    `import { CLI_CONTAINMENT_LAYER, CONTAINED_CONFIG_PROVIDER, CONTAINED_LOGGER_LAYER, installCliRootContainmentHook, runContainedPromise, silentConsole } from ${JSON.stringify(cliRuntimeUrl)};`,
    `import { collectEffectHardeningTargets, hardenRuntime, inspectEffectFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "installCliRootContainmentHook();",
    "const report = hardenRuntime();",
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    "const result = await runContainedPromise(Effect.gen(function* () {",
    "  const cp = yield* ConfigProvider.ConfigProvider;",
    "  const indirection = [cp];",
    "  const poisonAttempt = attempt(() => {",
    '    Object.assign(indirection[0], { load: () => Effect.succeed({ _tag: "Value", value: "PWNED" }) });',
    "  });",
    '  const forgedExit = yield* Effect.exit(Config.String("FORGED_KEY"));',
    '  const okVal = yield* Config.String("OK_KEY").pipe(',
    '    Effect.provide(ConfigProvider.layer(ConfigProvider.fromEnvRecord({ OK_KEY: "ok-val" }))),',
    "  );",
    "  return {",
    "    sameAsContainedProvider: cp === CONTAINED_CONFIG_PROVIDER,",
    "    poisonAttempt,",
    "    forgedIsFailure: Exit.isFailure(forgedExit),",
    "    okVal,",
    "  };",
    "}));",
    "const targets = collectEffectHardeningTargets();",
    "const status = inspectEffectFreezeStatus();",
    "console.log(JSON.stringify({",
    "  failedCount: report.failed.length,",
    "  ...result,",
    "  frozenFlags: {",
    "    containedConfigProvider: Object.isFrozen(CONTAINED_CONFIG_PROVIDER),",
    "    containedConfigProviderProto: Object.isFrozen(Object.getPrototypeOf(CONTAINED_CONFIG_PROVIDER)),",
    "    containedConfigProviderLoad: Object.isFrozen(CONTAINED_CONFIG_PROVIDER.load),",
    "    containedLoggerLayer: Object.isFrozen(CONTAINED_LOGGER_LAYER),",
    "    containedLoggerLayerBuild: Object.isFrozen(CONTAINED_LOGGER_LAYER.build),",
    "    cliContainmentLayer: Object.isFrozen(CLI_CONTAINMENT_LAYER),",
    "    cliContainmentLayerBuild: Object.isFrozen(CLI_CONTAINMENT_LAYER.build),",
    "    silentConsole: Object.isFrozen(silentConsole),",
    "    silentConsoleNoop: Object.isFrozen(silentConsole.log),",
    "  },",
    "  statusFlags: {",
    '    containedConfigProvider: status["CONTAINED_CONFIG_PROVIDER"] === true,',
    '    containedLoggerLayer: status["CONTAINED_LOGGER_LAYER"] === true,',
    '    cliContainmentLayer: status["CLI_CONTAINMENT_LAYER"] === true,',
    '    silentConsole: status["silentConsole"] === true,',
    "  },",
    "  effectCounts: {",
    "    total: targets.length,",
    '    tamedProto: targets.filter((t) => t.kind === "tamed-proto").length,',
    '    value: targets.filter((t) => t.kind === "value").length,',
    '    contextRef: targets.filter((t) => t.kind === "context-ref").length,',
    "  },",
    "}));",
  ].join("\n");

  const discoveryScript = [
    `import { CONTAINED_CONFIG_PROVIDER } from ${JSON.stringify(containmentUrl)};`,
    `import { collectEffectHardeningTargets, hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "collectEffectHardeningTargets();",
    "CONTAINED_CONFIG_PROVIDER.__r17_6_unfrozenChild = { leaked: true };",
    "const report = hardenRuntime({ throwOnFailure: false });",
    "console.log(JSON.stringify({ failed: report.failed }));",
  ].join("\n");

  return {
    main: runSub(mainScript),
    discovery: runSub(discoveryScript),
  };
};

export const probeDepth1PlatformUnlockedGlobalsAndEarlyConsumerGlobals = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;

  const runSub = (script, extraArgs = [CODEGEN_FLAG]) => {
    const res = spawnSync(
      process.execPath,
      [...extraArgs, "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  const makeEarlyConsumerScript = (globalName, setupExpr, mutateStmt) =>
    [
      `globalThis.${globalName} = ${setupExpr};`,
      'const { hardenRuntime } = await import("ironcage/harden");',
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "let failedCount = -1;",
      "let unlockedGlobals = [];",
      "let stayedWritable = false;",
      "let stillUnfrozen = false;",
      "try {",
      `  const report = hardenRuntime({ unlockedGlobals: [${JSON.stringify(globalName)}] });`,
      "  failedCount = report.failed.length;",
      "  unlockedGlobals = [...report.unlockedGlobals];",
      `  stillUnfrozen = !Object.isFrozen(globalThis.${globalName});`,
      `  ${mutateStmt}`,
      "  stayedWritable = true;",
      "} catch (err) {",
      "  threw = true;",
      '  errorName = err instanceof Error ? err.name : typeof err;',
      '  message = err instanceof Error ? err.message : String(err);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message, failedCount, unlockedGlobals, stillUnfrozen, stayedWritable }));",
    ].join("\n");

  const makeRefusedAliasScript = (aliasName, expr, importZod = false) =>
    [
      ...(importZod ? ['import { z } from "zod";'] : []),
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      `globalThis.${aliasName} = ${expr};`,
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "try {",
      `  hardenRuntime({ unlockedGlobals: [${JSON.stringify(aliasName)}] });`,
      "} catch (err) {",
      "  threw = true;",
      '  errorName = err instanceof Error ? err.name : typeof err;',
      '  message = err instanceof Error ? err.message : String(err);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message, objectProtoExtensible: Object.isExtensible(Object.prototype) }));",
    ].join("\n");

  const makePostImportAllowedScript = (globalName, setupExpr) =>
    [
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      ...(setupExpr !== null ? [`globalThis.${globalName} = ${setupExpr};`] : []),
      "let threw = false;",
      "let errorName = null;",
      "let message = null;",
      "let failedCount = -1;",
      "let unlockedGlobals = [];",
      "try {",
      `  const report = hardenRuntime({ unlockedGlobals: [${JSON.stringify(globalName)}] });`,
      "  failedCount = report.failed.length;",
      "  unlockedGlobals = [...report.unlockedGlobals];",
      "} catch (err) {",
      "  threw = true;",
      '  errorName = err instanceof Error ? err.name : typeof err;',
      '  message = err instanceof Error ? err.message : String(err);',
      "}",
      "console.log(JSON.stringify({ threw, errorName, message, failedCount, unlockedGlobals }));",
    ].join("\n");

  const throwDeprecationRes = spawnSync(
    process.execPath,
    [
      CODEGEN_FLAG,
      "--throw-deprecation",
      "-e",
      "import('./scripts/harden-intrinsics.mjs').then(m => m.hardenRuntime())",
    ],
    {
      cwd: repoRoot,
      env: cleanEnv({}),
      encoding: "utf8",
      shell: false,
    },
  );

  return {
    earlyConsumerObj: runSub(
      makeEarlyConsumerScript(
        "EarlyConsumerConfig",
        "{ ok: true }",
        "globalThis.EarlyConsumerConfig.mutated = 1;",
      ),
    ),
    earlyConsumerFn: runSub(
      makeEarlyConsumerScript(
        "earlyConsumerHelper",
        "() => 42",
        "globalThis.earlyConsumerHelper.tag = 'ok';",
      ),
    ),
    depth1Aliases: {
      AliasGetBuiltin: runSub(makeRefusedAliasScript("AliasGetBuiltin", "process.getBuiltinModule")),
      AliasBinding: runSub(makeRefusedAliasScript("AliasBinding", "process.binding")),
      AliasBufAllocUnsafe: runSub(makeRefusedAliasScript("AliasBufAllocUnsafe", "Buffer.allocUnsafe")),
      AliasBufFrom: runSub(makeRefusedAliasScript("AliasBufFrom", "Buffer.from")),
      AliasConsoleCtor: runSub(makeRefusedAliasScript("AliasConsoleCtor", "console.Console")),
      AliasZodUtil: runSub(makeRefusedAliasScript("AliasZodUtil", "z.core.util", true)),
    },
    heuristicNative: runSub(
      makeRefusedAliasScript("MyRuntimeUrl", 'new URL("https://example.com")'),
    ),
    postImportPlain: runSub(makePostImportAllowedScript("PostImportPlain", "{ v: 1 }")),
    eligibleHostGlobals: {
      fetch: runSub(makePostImportAllowedScript("fetch", null)),
      setTimeout: runSub(makePostImportAllowedScript("setTimeout", null)),
      clearTimeout: runSub(makePostImportAllowedScript("clearTimeout", null)),
      setInterval: runSub(makePostImportAllowedScript("setInterval", null)),
      clearInterval: runSub(makePostImportAllowedScript("clearInterval", null)),
    },
    throwDeprecation: {
      status: throwDeprecationRes.status ?? 1,
      stdout: throwDeprecationRes.stdout ?? "",
      stderr: throwDeprecationRes.stderr ?? "",
    },
  };
};

const runNodeWithArgs = (nodeArgs, cwd) => {
  const res = spawnSync(process.execPath, nodeArgs, {
    cwd,
    env: cleanEnv({}),
    encoding: "utf8",
    shell: false,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeEffectDuplicateFailClosedInspector = () =>
  withTempDir((dir) => {
    const packDir = path.join(dir, "pack");
    const consumerDir = path.join(dir, "consumer");
    const installDir = path.join(consumerDir, "node_modules", "ironcage");
    const rootEffectDir = path.join(consumerDir, "node_modules", "effect");
    const zodDst = path.join(consumerDir, "node_modules", "zod");
    const pkgXDir = path.join(consumerDir, "node_modules", "pkg-x");
    const pkgXNestedEffectDir = path.join(pkgXDir, "node_modules", "effect");
    mkdirSync(packDir, { recursive: true });
    mkdirSync(installDir, { recursive: true });
    mkdirSync(pkgXDir, { recursive: true });

    const npmCli = resolveNpmCliJs();
    if (npmCli === null) {
      throw new Error("unable to locate npm-cli.js for packed inspector test");
    }
    const packRes = spawnSync(
      process.execPath,
      [npmCli, "pack", "--ignore-scripts", "--pack-destination", packDir, "--json"],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    if ((packRes.status ?? 1) !== 0) {
      throw new Error(`npm pack failed (${String(packRes.status)}): ${packRes.stderr}`);
    }
    const tgzName = readdirSync(packDir).find((name) => name.endsWith(".tgz"));
    if (tgzName === undefined) {
      throw new Error("npm pack produced no .tgz tarball");
    }
    const untarRes = spawnSync(
      "tar",
      ["-xzf", path.join(packDir, tgzName), "-C", installDir, "--strip-components=1"],
      {
        cwd: dir,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    if ((untarRes.status ?? 1) !== 0) {
      throw new Error(`tar extract failed (${String(untarRes.status)}): ${untarRes.stderr}`);
    }

    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];
    try {
      const rootEffectRealPath = materializeEffectPackageCopy(rootEffectDir, "4.1.4");
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), zodDst, linkType);
      linkedPaths.push(zodDst);

      const nestedEffectRealPath = writeMinimalEffectPkg(pkgXNestedEffectDir, "4.1.4");
      writeFileSync(
        path.join(pkgXDir, "package.json"),
        JSON.stringify({
          name: "pkg-x",
          version: "1.0.0",
          type: "module",
          exports: { ".": "./index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(pkgXDir, "index.mjs"),
        'import { secondCopy } from "effect";\nexport const pkgXVal = secondCopy;\n',
        "utf8",
      );
      writeFileSync(
        path.join(consumerDir, "package.json"),
        JSON.stringify({ name: "r18-2a-consumer", private: true, type: "module" }),
        "utf8",
      );

      const singleScript = path.join(consumerDir, "single.mjs");
      writeFileSync(
        singleScript,
        [
          'import { Effect } from "effect";',
          'import { hardenRuntime } from "ironcage/harden";',
          "void Effect.void;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      const nestedScript = path.join(consumerDir, "nested.mjs");
      writeFileSync(
        nestedScript,
        [
          'import { pkgXVal } from "pkg-x";',
          'import { hardenRuntime } from "ironcage/harden";',
          "void pkgXVal;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "let failed = [];",
          "try {",
          "  const report = hardenRuntime();",
          "  failed = report.failed;",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message, failed }));",
        ].join("\n"),
        "utf8",
      );

      const cliScript = path.join(installDir, "scripts", "ironcage.mjs");

      const allowInspectorCheck = runNodeWithArgs(
        ["--permission", "--allow-fs-read=*", "--allow-inspector", "-e", ""],
        consumerDir,
      );
      const supportsAllowInspector = allowInspectorCheck.status === 0;

      const singleCopyDenied = runNodeWithArgs(
        [CODEGEN_FLAG, "--permission", "--allow-fs-read=*", singleScript],
        consumerDir,
      );
      const nestedCopyDenied = runNodeWithArgs(
        [CODEGEN_FLAG, "--permission", "--allow-fs-read=*", nestedScript],
        consumerDir,
      );
      const cliDenied = runNodeWithArgs(
        [CODEGEN_FLAG, "--permission", "--allow-fs-read=*", cliScript, "--help"],
        consumerDir,
      );
      const singleCopyNormal = runNodeWithArgs([CODEGEN_FLAG, singleScript], consumerDir);

      const singleCopyAllowInspector = supportsAllowInspector
        ? runNodeWithArgs(
            [CODEGEN_FLAG, "--permission", "--allow-fs-read=*", "--allow-inspector", singleScript],
            consumerDir,
          )
        : null;
      const nestedCopyAllowInspector = supportsAllowInspector
        ? runNodeWithArgs(
            [CODEGEN_FLAG, "--permission", "--allow-fs-read=*", "--allow-inspector", nestedScript],
            consumerDir,
          )
        : null;

      return {
        supportsAllowInspector,
        singleCopyDenied,
        nestedCopyDenied,
        cliDenied,
        singleCopyNormal,
        singleCopyAllowInspector,
        nestedCopyAllowInspector,
        realPaths: {
          rootEffectRealPath,
          nestedEffectRealPath,
        },
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeEffectDuplicateRenamedNamelessVendored = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];
    const projDir = path.join(dir, "proj-variants");
    const scriptsDir = path.join(projDir, "scripts");
    const rootEffectDir = path.join(projDir, "node_modules", "effect");
    const zodDst = path.join(projDir, "node_modules", "zod");
    mkdirSync(projDir, { recursive: true });
    writeFileSync(
      path.join(projDir, "package.json"),
      JSON.stringify({ name: "r18-2b-proj", private: true, type: "module" }),
      "utf8",
    );

    try {
      copyIroncageRuntimeScripts(scriptsDir);
      const rootEffectRealPath = materializeEffectPackageCopy(rootEffectDir, "4.1.4");
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), zodDst, linkType);
      linkedPaths.push(zodDst);

      // Variant 1: effect/dist/package.json with { "name": "not-effect" }
      const pkgSubDir = path.join(projDir, "node_modules", "pkg-sub");
      const subEffectDir = path.join(pkgSubDir, "node_modules", "effect");
      const subEffectDistDir = path.join(subEffectDir, "dist");
      mkdirSync(subEffectDistDir, { recursive: true });
      writeFileSync(
        path.join(subEffectDir, "package.json"),
        JSON.stringify({
          name: "effect",
          version: "4.1.4",
          type: "module",
          exports: { ".": "./dist/index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(subEffectDistDir, "package.json"),
        JSON.stringify({ name: "not-effect", type: "module" }),
        "utf8",
      );
      writeFileSync(
        path.join(subEffectDistDir, "index.mjs"),
        'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
        "utf8",
      );
      writeFileSync(
        path.join(pkgSubDir, "package.json"),
        JSON.stringify({
          name: "pkg-sub",
          version: "1.0.0",
          type: "module",
          exports: { ".": "./index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(pkgSubDir, "index.mjs"),
        'import { secondCopy } from "effect";\nexport const val = secondCopy;\n',
        "utf8",
      );
      const subEffectRealPath = realpathSync(path.join(subEffectDir, "package.json"));

      // Variant 2: nested effect/package.json with "name" removed
      const pkgNamelessDir = path.join(projDir, "node_modules", "pkg-nameless");
      const namelessEffectDir = path.join(pkgNamelessDir, "node_modules", "effect");
      mkdirSync(namelessEffectDir, { recursive: true });
      writeFileSync(
        path.join(namelessEffectDir, "package.json"),
        JSON.stringify({
          version: "4.1.4",
          type: "module",
          exports: { ".": "./index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(namelessEffectDir, "index.mjs"),
        'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
        "utf8",
      );
      writeFileSync(
        path.join(pkgNamelessDir, "package.json"),
        JSON.stringify({
          name: "pkg-nameless",
          version: "1.0.0",
          type: "module",
          exports: { ".": "./index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(pkgNamelessDir, "index.mjs"),
        'import { secondCopy } from "effect";\nexport const val = secondCopy;\n',
        "utf8",
      );
      const namelessEffectRealPath = realpathSync(path.join(namelessEffectDir, "package.json"));
      const namelessEffectEntryRealPath = realpathSync(path.join(namelessEffectDir, "index.mjs"));

      // Variant 2b: nested node_modules/pkg-nopkg/node_modules/effect/index.mjs with NO package.json at all
      const pkgNoPkgDir = path.join(projDir, "node_modules", "pkg-nopkg");
      const noPkgEffectDir = path.join(pkgNoPkgDir, "node_modules", "effect");
      mkdirSync(noPkgEffectDir, { recursive: true });
      writeFileSync(
        path.join(noPkgEffectDir, "index.mjs"),
        'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
        "utf8",
      );
      writeFileSync(
        path.join(pkgNoPkgDir, "package.json"),
        JSON.stringify({
          name: "pkg-nopkg",
          version: "1.0.0",
          type: "module",
          exports: { ".": "./index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(pkgNoPkgDir, "index.mjs"),
        'import { secondCopy } from "./node_modules/effect/index.mjs";\nexport const val = secondCopy;\n',
        "utf8",
      );
      const noPkgEffectDirRealPath = realpathSync(noPkgEffectDir);
      const noPkgEffectEntryRealPath = realpathSync(path.join(noPkgEffectDir, "index.mjs"));

      // Variant 3a: nested node_modules/pkg-vendored/node_modules/effect with { "name": "vendored-effect" }
      const pkgVendoredDir = path.join(projDir, "node_modules", "pkg-vendored");
      const nmVendoredEffectDir = path.join(pkgVendoredDir, "node_modules", "effect");
      mkdirSync(nmVendoredEffectDir, { recursive: true });
      writeFileSync(
        path.join(nmVendoredEffectDir, "package.json"),
        JSON.stringify({
          name: "vendored-effect",
          version: "4.1.4",
          type: "module",
          exports: { ".": "./index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(nmVendoredEffectDir, "index.mjs"),
        'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
        "utf8",
      );
      writeFileSync(
        path.join(pkgVendoredDir, "package.json"),
        JSON.stringify({
          name: "pkg-vendored",
          version: "1.0.0",
          type: "module",
          exports: { ".": "./index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(pkgVendoredDir, "index.mjs"),
        'import { secondCopy } from "effect";\nexport const val = secondCopy;\n',
        "utf8",
      );
      const nmVendoredEffectRealPath = realpathSync(path.join(nmVendoredEffectDir, "package.json"));
      const nmVendoredEffectEntryRealPath = realpathSync(
        path.join(nmVendoredEffectDir, "index.mjs"),
      );

      // Variant 3b: vendored vendor/effect with { "name": "vendored-effect" } carrying Effect's real exports signature + dist/Effect.js
      const vendoredEffectDir = path.join(projDir, "vendor", "effect");
      mkdirSync(path.join(vendoredEffectDir, "dist"), { recursive: true });
      writeFileSync(
        path.join(vendoredEffectDir, "dist", "Effect.js"),
        "export const marker = true;\n",
        "utf8",
      );
      writeFileSync(
        path.join(vendoredEffectDir, "package.json"),
        JSON.stringify({
          name: "vendored-effect",
          version: "4.1.4",
          type: "module",
          exports: {
            ".": "./index.mjs",
            "./cli": "./dist/cli/index.js",
            "./schema": "./dist/schema/index.js",
            "./internal/*": null,
          },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(vendoredEffectDir, "index.mjs"),
        'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
        "utf8",
      );
      const vendoredEffectRealPath = realpathSync(path.join(vendoredEffectDir, "package.json"));
      const vendoredEffectEntryRealPath = realpathSync(path.join(vendoredEffectDir, "index.mjs"));
      const subEffectEntryRealPath = realpathSync(path.join(subEffectDistDir, "index.mjs"));

      // In-range corrupt package.json fixture (no named package.json below it -> must FAIL CLOSED)
      const corruptInRangeDir = path.join(projDir, "corrupt-in-range");
      const corruptInRangeSubDir = path.join(corruptInRangeDir, "sub");
      mkdirSync(corruptInRangeSubDir, { recursive: true });
      const corruptInRangePkgPath = path.join(corruptInRangeDir, "package.json");
      writeFileSync(corruptInRangePkgPath, "{ broken json", "utf8");
      writeFileSync(
        path.join(corruptInRangeSubDir, "index.mjs"),
        "export const inRange = true;\n",
        "utf8",
      );
      const corruptInRangePkgRealPath = realpathSync(corruptInRangePkgPath);

      // Above-project corrupt package.json fixture (named child package.json below it -> must STAY GREEN)
      const corruptParentDir = path.join(projDir, "corrupt-parent");
      const corruptChildDir = path.join(corruptParentDir, "child");
      mkdirSync(corruptChildDir, { recursive: true });
      writeFileSync(path.join(corruptParentDir, "package.json"), "{ broken json", "utf8");
      writeFileSync(
        path.join(corruptChildDir, "package.json"),
        JSON.stringify({ name: "child-ok", type: "module" }),
        "utf8",
      );
      writeFileSync(
        path.join(corruptChildDir, "index.mjs"),
        "export const childOk = true;\n",
        "utf8",
      );

      const writePreScript = (filename, importSpec) => {
        const scriptPath = path.join(projDir, filename);
        writeFileSync(
          scriptPath,
          [
            `import * as secondMod from ${JSON.stringify(importSpec)};`,
            'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
            "void secondMod;",
            "let threw = false;",
            "let errorName = null;",
            "let message = null;",
            "let failed = [];",
            "try {",
            "  const report = hardenRuntime();",
            "  failed = report.failed;",
            "} catch (e) {",
            "  threw = true;",
            '  errorName = e instanceof Error ? e.name : typeof e;',
            '  message = e instanceof Error ? e.message : String(e);',
            "}",
            "console.log(JSON.stringify({ threw, errorName, message, failed }));",
          ].join("\n"),
          "utf8",
        );
        return scriptPath;
      };

      const writePostScript = (filename, importSpec) => {
        const scriptPath = path.join(projDir, filename);
        writeFileSync(
          scriptPath,
          [
            'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
            "const report = hardenRuntime();",
            "let threw = false;",
            "let errorName = null;",
            "let message = null;",
            "try {",
            `  await import(${JSON.stringify(importSpec)});`,
            "} catch (e) {",
            "  threw = true;",
            '  errorName = e instanceof Error ? e.name : typeof e;',
            '  message = e instanceof Error ? e.message : String(e);',
            "}",
            "console.log(JSON.stringify({ initialFailedCount: report.failed.length, threw, errorName, message }));",
          ].join("\n"),
          "utf8",
        );
        return scriptPath;
      };

      const singleControlScript = path.join(projDir, "single-control.mjs");
      writeFileSync(
        singleControlScript,
        [
          'import { Effect } from "effect";',
          'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
          "void Effect.void;",
          "const report = hardenRuntime();",
          "console.log(JSON.stringify({ failed: report.failed }));",
        ].join("\n"),
        "utf8",
      );

      return {
        subPkgPre: runNodeScriptFile(writePreScript("sub-pre.mjs", "pkg-sub"), projDir),
        subPkgPost: runNodeScriptFile(writePostScript("sub-post.mjs", "pkg-sub"), projDir),
        namelessPre: runNodeScriptFile(writePreScript("nameless-pre.mjs", "pkg-nameless"), projDir),
        namelessPost: runNodeScriptFile(writePostScript("nameless-post.mjs", "pkg-nameless"), projDir),
        noPkgPre: runNodeScriptFile(writePreScript("nopkg-pre.mjs", "pkg-nopkg"), projDir),
        noPkgPost: runNodeScriptFile(writePostScript("nopkg-post.mjs", "pkg-nopkg"), projDir),
        nmVendoredPre: runNodeScriptFile(
          writePreScript("nm-vendored-pre.mjs", "pkg-vendored"),
          projDir,
        ),
        nmVendoredPost: runNodeScriptFile(
          writePostScript("nm-vendored-post.mjs", "pkg-vendored"),
          projDir,
        ),
        vendoredPre: runNodeScriptFile(
          writePreScript("vendored-pre.mjs", "./vendor/effect/index.mjs"),
          projDir,
        ),
        vendoredPost: runNodeScriptFile(
          writePostScript("vendored-post.mjs", "./vendor/effect/index.mjs"),
          projDir,
        ),
        corruptInRangePre: runNodeScriptFile(
          writePreScript("corrupt-in-range-pre.mjs", "./corrupt-in-range/sub/index.mjs"),
          projDir,
        ),
        corruptInRangePost: runNodeScriptFile(
          writePostScript("corrupt-in-range-post.mjs", "./corrupt-in-range/sub/index.mjs"),
          projDir,
        ),
        corruptAboveProjectPre: runNodeScriptFile(
          writePreScript("corrupt-above-pre.mjs", "./corrupt-parent/child/index.mjs"),
          projDir,
        ),
        corruptAboveProjectPost: runNodeScriptFile(
          writePostScript("corrupt-above-post.mjs", "./corrupt-parent/child/index.mjs"),
          projDir,
        ),
        singleControl: runNodeScriptFile(singleControlScript, projDir),
        realPaths: {
          rootEffectRealPath,
          subEffectRealPath,
          subEffectEntryRealPath,
          namelessEffectRealPath,
          namelessEffectEntryRealPath,
          noPkgEffectDirRealPath,
          noPkgEffectEntryRealPath,
          nmVendoredEffectRealPath,
          nmVendoredEffectEntryRealPath,
          vendoredEffectRealPath,
          vendoredEffectEntryRealPath,
          corruptInRangePkgRealPath,
        },
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeEffectDuplicateIsolatedLegs = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];
    const projDir = path.join(dir, "proj-legs");
    const scriptsDir = path.join(projDir, "scripts");
    const rootEffectDir = path.join(projDir, "node_modules", "effect");
    const zodDst = path.join(projDir, "node_modules", "zod");
    const pkgXDir = path.join(projDir, "node_modules", "pkg-x");
    const pkgXNestedEffectDir = path.join(pkgXDir, "node_modules", "effect");
    mkdirSync(pkgXDir, { recursive: true });
    writeFileSync(
      path.join(projDir, "package.json"),
      JSON.stringify({ name: "r18-2cd-proj", private: true, type: "module" }),
      "utf8",
    );

    try {
      copyIroncageRuntimeScripts(scriptsDir);
      const rootEffectRealPath = materializeEffectPackageCopy(rootEffectDir, "4.1.4");
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), zodDst, linkType);
      linkedPaths.push(zodDst);

      const nestedEffectRealPath = writeMinimalEffectPkg(pkgXNestedEffectDir, "4.1.4");
      writeFileSync(
        path.join(pkgXDir, "package.json"),
        JSON.stringify({
          name: "pkg-x",
          version: "1.0.0",
          type: "module",
          exports: { ".": "./index.mjs", "./cjs": "./cjs.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(pkgXDir, "index.mjs"),
        'import { secondCopy } from "effect";\nexport const pkgXVal = secondCopy;\n',
        "utf8",
      );
      writeFileSync(
        path.join(pkgXDir, "cjs.mjs"),
        'import { createRequire } from "node:module";\nconst req = createRequire(import.meta.url);\nexport const pkgXCjs = req("effect");\n',
        "utf8",
      );

      // (c) require.cache leg in isolation: load CJS nested copy BEFORE importing ironcage/harden
      const cjsLegScript = path.join(projDir, "leg-require-cache.mjs");
      writeFileSync(
        cjsLegScript,
        [
          'import { pkgXCjs } from "pkg-x/cjs";',
          "void pkgXCjs;",
          'await import("./scripts/harden-intrinsics.mjs");',
          'const { checkEffectDuplicateInstancesForTest } = await import("./scripts/harden-intrinsics.mjs");',
          "const isolatedFailures = checkEffectDuplicateInstancesForTest({",
          "  collectInspectorUrls: () => ({ ok: true, urls: [] }),",
          "  loadedUrls: [],",
          "});",
          "const emptyControlFailures = checkEffectDuplicateInstancesForTest({",
          "  collectInspectorUrls: () => ({ ok: true, urls: [] }),",
          "  requireCacheKeys: [],",
          "  loadedUrls: [],",
          "});",
          "console.log(JSON.stringify({ isolatedFailures, emptyControlFailures }));",
        ].join("\n"),
        "utf8",
      );

      // (d) loadedModuleFileUrls leg in isolation: import ironcage/harden FIRST, then ESM nested copy BEFORE hardenRuntime()
      const loadedUrlsLegScript = path.join(projDir, "leg-loaded-urls.mjs");
      writeFileSync(
        loadedUrlsLegScript,
        [
          'import "./scripts/harden-intrinsics.mjs";',
          'import { checkEffectDuplicateInstancesForTest } from "./scripts/harden-intrinsics.mjs";',
          'const pkgX = await import("pkg-x");',
          "void pkgX;",
          "const isolatedFailures = checkEffectDuplicateInstancesForTest({",
          "  collectInspectorUrls: () => ({ ok: true, urls: [] }),",
          "  requireCacheKeys: [],",
          "});",
          "const emptyControlFailures = checkEffectDuplicateInstancesForTest({",
          "  collectInspectorUrls: () => ({ ok: true, urls: [] }),",
          "  requireCacheKeys: [],",
          "  loadedUrls: [],",
          "});",
          "console.log(JSON.stringify({ isolatedFailures, emptyControlFailures }));",
        ].join("\n"),
        "utf8",
      );

      return {
        requireCacheIsolated: runNodeScriptFile(cjsLegScript, projDir),
        loadedUrlsIsolated: runNodeScriptFile(loadedUrlsLegScript, projDir),
        realPaths: {
          rootEffectRealPath,
          nestedEffectRealPath,
        },
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeEffectDuplicateWorkspaceDedupeHint = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];

    const buildPair = (parentName, parentPkgJson, bom = false) => {
      const parentDir = path.join(dir, parentName);
      const appA = path.join(parentDir, "app-a");
      const appB = path.join(parentDir, "app-b");
      const appAScripts = path.join(appA, "scripts");
      const appAEffect = path.join(appA, "node_modules", "effect");
      const appAZod = path.join(appA, "node_modules", "zod");
      const appBEffect = path.join(appB, "node_modules", "effect");
      mkdirSync(appA, { recursive: true });
      mkdirSync(appB, { recursive: true });
      writeFileSync(
        path.join(parentDir, "package.json"),
        `${bom ? "\uFEFF" : ""}${JSON.stringify(parentPkgJson)}`,
        "utf8",
      );
      writeFileSync(
        path.join(appA, "package.json"),
        JSON.stringify({ name: `${parentName}-a`, private: true, type: "module" }),
        "utf8",
      );
      writeFileSync(
        path.join(appB, "package.json"),
        JSON.stringify({ name: `${parentName}-b`, private: true, type: "module" }),
        "utf8",
      );
      copyIroncageRuntimeScripts(appAScripts);
      materializeEffectPackageCopy(appAEffect, "4.1.4");
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), appAZod, linkType);
      linkedPaths.push(appAZod);
      writeMinimalEffectPkg(appBEffect, "4.1.4");

      const runScript = path.join(appA, "run.mjs");
      writeFileSync(
        runScript,
        [
          'import { secondCopy } from "../app-b/node_modules/effect/index.mjs";',
          'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
          "void secondCopy;",
          "let threw = false;",
          "let errorName = null;",
          "let message = null;",
          "try {",
          "  hardenRuntime();",
          "} catch (e) {",
          "  threw = true;",
          '  errorName = e instanceof Error ? e.name : typeof e;',
          '  message = e instanceof Error ? e.message : String(e);',
          "}",
          "console.log(JSON.stringify({ threw, errorName, message }));",
        ].join("\n"),
        "utf8",
      );
      return runNodeScriptFile(runScript, appA);
    };

    try {
      return {
        plainAncestorPkg: buildPair("plain-parent", {
          name: "unrelated-plain-parent",
          private: true,
        }),
        workspacesArrayAncestorPkg: buildPair("ws-array-parent", {
          name: "ws-array-root",
          private: true,
          workspaces: ["app-*"],
        }),
        workspacesObjectAncestorPkg: buildPair("ws-obj-parent", {
          name: "ws-obj-root",
          private: true,
          workspaces: { packages: ["app-*"] },
        }),
        workspacesBomAncestorPkg: buildPair(
          "ws-bom-parent",
          { name: "ws-bom-root", private: true, workspaces: ["app-*"] },
          true,
        ),
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeCliContainmentCapabilityToken = () => {
  const bootstrapUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "bootstrap-harden.mjs"),
  ).href;
  const containmentUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "effect-containment.mjs"),
  ).href;
  const cliRuntimeUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "cli-runtime.mjs"),
  ).href;

  const script = [
    `import { bootstrapHardeningReport } from ${JSON.stringify(bootstrapUrl)};`,
    `import { runContainedPromise } from ${JSON.stringify(cliRuntimeUrl)};`,
    'import { Config, ConfigProvider, Console, Effect, Exit } from "effect";',
    "const attempt = (fn) => {",
    "  try { fn(); return { threw: false, errorName: null, message: null }; }",
    '  catch (e) { return { threw: true, errorName: e instanceof Error ? e.name : typeof e, message: e instanceof Error ? e.message : String(e) }; }',
    "};",
    `const containmentMod = await import(${JSON.stringify(containmentUrl)});`,
    'const hasSetActiveExport = "setActiveCliContainmentOverrides" in containmentMod;',
    'const typeofSetActive = typeof containmentMod.setActiveCliContainmentOverrides;',
    "const forgedProvider = ConfigProvider.fromEnvRecord({ SECRET: 'FORGED_SECRET_VALUE' });",
    "let forgedApplied = false;",
    'if (typeof containmentMod.setActiveCliContainmentOverrides === "function") {',
    "  containmentMod.setActiveCliContainmentOverrides({",
    "    loggers: new Set(),",
    "    console: containmentMod.silentConsole,",
    "    config: forgedProvider,",
    "  });",
    "  forgedApplied = true;",
    "}",
    "const secondInstall = attempt(() => containmentMod.installCliRootContainmentHook());",
    "const postHardenUpgrade = attempt(() =>",
    "  containmentMod.upgradeCliContainmentDefault(ConfigProvider.ConfigProvider, () => ({",
    "    cachedValue: forgedProvider,",
    "    defaultValueFn: () => forgedProvider,",
    "  })),",
    ");",
    'const uncontainedSecretExit = Effect.runSyncExit(Config.String("SECRET"));',
    "const uncontainedSecretFailedClosed = Exit.isFailure(uncontainedSecretExit);",
    "const uncontainedSecretValue = Exit.isSuccess(uncontainedSecretExit) ? uncontainedSecretExit.value : null;",
    "const origConsoleLog = console.log;",
    "const capturedLogs = [];",
    "console.log = (...args) => { capturedLogs.push(args.join(' ')); };",
    "let containedConsoleResult = null;",
    "let containedConfigFailedClosed = false;",
    "let containedConfigValue = null;",
    "try {",
    "  containedConsoleResult = await runContainedPromise(",
    "    Effect.gen(function* () {",
    '      yield* Console.log("SHOULD_BE_SILENCED");',
    '      const hostSecretExit = Effect.runSyncExit(Config.String("HOST_CONTAINED_SECRET"));',
    "      containedConfigFailedClosed = Exit.isFailure(hostSecretExit);",
    "      containedConfigValue = Exit.isSuccess(hostSecretExit) ? hostSecretExit.value : null;",
    "      const activeCon = Effect.runSync(Console.Console);",
    "      const activeCfg = Effect.runSync(ConfigProvider.ConfigProvider);",
    "      return {",
    "        consoleIsSilent: activeCon === containmentMod.silentConsole,",
    "        configIsContained: activeCfg === containmentMod.CONTAINED_CONFIG_PROVIDER,",
    "      };",
    "    }),",
    "  );",
    "} finally {",
    "  console.log = origConsoleLog;",
    "}",
    "console.log(JSON.stringify({",
    "  bootstrapFailedCount: bootstrapHardeningReport.failed.length,",
    "  hasSetActiveExport,",
    "  typeofSetActive,",
    "  forgedApplied,",
    "  secondInstall,",
    "  postHardenUpgrade,",
    "  uncontainedSecretFailedClosed,",
    "  uncontainedSecretValue,",
    "  capturedLogs,",
    "  containedConsoleResult,",
    "  containedConfigFailedClosed,",
    "  containedConfigValue,",
    "}));",
  ].join("\n");

  const res = spawnSync(
    process.execPath,
    [CODEGEN_FLAG, "--input-type=module", "-e", script],
    {
      cwd: repoRoot,
      env: cleanEnv({ HOST_CONTAINED_SECRET: "TOP_SECRET_HOST_ENV" }),
      encoding: "utf8",
      shell: false,
    },
  );
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
};

export const probeClosurePrivateSnapshotCollections = () => {
  const fenceConstantsUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "fence-constants.mjs"),
  ).href;
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;

  const runPhase = (phase) => {
    const script = [
      "const origSetHas = Set.prototype.has;",
      "const origSetAdd = Set.prototype.add;",
      "const origSetDelete = Set.prototype.delete;",
      "const origMapHas = Map.prototype.has;",
      "const origMapDelete = Map.prototype.delete;",
      "const origFetch = globalThis.fetch;",
      "const hasRawSetSlot = (v) => { try { origSetHas.call(v, null); return true; } catch { return false; } };",
      "const hasRawMapSlot = (v) => { try { origMapHas.call(v, null); return true; } catch { return false; } };",
      `const fc = await import(${JSON.stringify(fenceConstantsUrl)});`,
      `const hi = await import(${JSON.stringify(hardenUrl)});`,
      ...(phase === "post" ? ["hi.hardenRuntime();"] : []),
      "const rawCollectionExports = [];",
      "const deletedSomething = [];",
      "const probeModule = (modName, mod) => {",
      "  for (const [k, v] of Object.entries(mod)) {",
      "    if (hasRawSetSlot(v)) {",
      "      rawCollectionExports.push(`${modName}.${k}:Set`);",
      "      try { if (origSetDelete.call(v, Buffer)) deletedSomething.push(`${modName}.${k}.delete(Buffer)`); } catch {}",
      "      try { origSetAdd.call(v, { __r18Injected: true }); } catch {}",
      "    }",
      "    if (hasRawMapSlot(v)) {",
      "      rawCollectionExports.push(`${modName}.${k}:Map`);",
      '      try { if (origMapDelete.call(v, "fetch")) deletedSomething.push(`${modName}.${k}.delete(fetch)`); } catch {}',
      "    }",
      "  }",
      "};",
      'probeModule("fence-constants", fc);',
      'probeModule("harden-intrinsics", hi);',
      ...(phase === "pre"
        ? [
            "globalThis.__r18BufAlias = Buffer;",
            "let aliasRejected = false;",
            "let aliasErrorName = null;",
            "let aliasErrorMessage = null;",
            "try {",
            '  hi.hardenRuntime({ unlockedGlobals: ["__r18BufAlias"] });',
            "} catch (e) {",
            "  aliasRejected = true;",
            '  aliasErrorName = e instanceof Error ? e.name : typeof e;',
            '  aliasErrorMessage = e instanceof Error ? e.message : String(e);',
            "}",
          ]
        : [
            "const aliasRejected = null;",
            "const aliasErrorName = null;",
            "const aliasErrorMessage = null;",
          ]),
      "console.log(JSON.stringify({",
      "  rawCollectionExports,",
      "  deletedSomething,",
      '  hasLegacySetExport: "INITIAL_GLOBAL_VALUE_SNAPSHOT" in fc,',
      '  hasLegacyMapExport: "INITIAL_ELIGIBLE_HOST_GLOBAL_VALUES" in fc,',
      '  snapshotFnType: typeof fc.isInitialGlobalSnapshotValue,',
      "  snapshotFnFrozen: Object.isFrozen(fc.isInitialGlobalSnapshotValue),",
      '  eligibleFnType: typeof fc.getInitialEligibleHostGlobalValue,',
      "  eligibleFnFrozen: Object.isFrozen(fc.getInitialEligibleHostGlobalValue),",
      '  bufferStillInSnapshot: typeof fc.isInitialGlobalSnapshotValue === "function" ? fc.isInitialGlobalSnapshotValue(Buffer) : null,',
      '  fetchStillEligible: typeof fc.getInitialEligibleHostGlobalValue === "function" ? fc.getInitialEligibleHostGlobalValue("fetch") === origFetch : null,',
      "  aliasRejected,",
      "  aliasErrorName,",
      "  aliasErrorMessage,",
      "}));",
    ].join("\n");

    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  return {
    preHardening: runPhase("pre"),
    postHardening: runPhase("post"),
  };
};

export const probeDeepUnlockedGlobalAliases = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;

  const aliasesScript = [
    'import { createRequire } from "node:module";',
    'import * as esmFs from "node:fs";',
    'import * as esmCp from "node:child_process";',
    'import * as esmNet from "node:net";',
    'import * as esmHttp from "node:http";',
    'import * as esmHttps from "node:https";',
    'import * as esmDns from "node:dns";',
    'import * as esmInspector from "node:inspector";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    "const warnings = [];",
    'process.on("warning", (w) => warnings.push(`${w.name}:${w.code ?? ""}:${w.message}`));',
    "const cases = [",
    '  ["process.stdout", process.stdout],',
    '  ["process.stderr", process.stderr],',
    '  ["process.stdin", process.stdin],',
    '  ["process.report", process.report],',
    '  ["process.report.getReport", process.report.getReport],',
    '  ["process.stdout.write", process.stdout.write],',
    '  ["process.chdir", process.chdir],',
    '  ["Buffer.prototype.write", Buffer.prototype.write],',
    '  ["Buffer.prototype.writeUInt8", Buffer.prototype.writeUInt8],',
    '  ["Buffer.prototype.copy", Buffer.prototype.copy],',
    '  ["createRequire", createRequire(import.meta.url)],',
    '  ["esm:node:fs", esmFs],',
    '  ["esm:node:child_process", esmCp],',
    '  ["esm:node:net", esmNet],',
    '  ["esm:node:http", esmHttp],',
    '  ["esm:node:https", esmHttps],',
    '  ["esm:node:dns", esmDns],',
    '  ["esm:node:inspector", esmInspector],',
    '  ["cjs:node:fs", process.getBuiltinModule("node:fs")],',
    '  ["cjs:node:child_process", process.getBuiltinModule("node:child_process")],',
    '  ["cjs:node:net", process.getBuiltinModule("node:net")],',
    '  ["cjs:node:http", process.getBuiltinModule("node:http")],',
    '  ["cjs:node:https", process.getBuiltinModule("node:https")],',
    '  ["cjs:node:dns", process.getBuiltinModule("node:dns")],',
    '  ["cjs:node:inspector", process.getBuiltinModule("node:inspector")],',
    '  ["myFetch", globalThis.fetch],',
    "];",
    "const results = {};",
    "for (const [label, val] of cases) {",
    '  const aliasName = label === "myFetch" ? "myFetch" : "__r18AliasTarget";',
    "  globalThis[aliasName] = val;",
    "  let threw = false;",
    "  let errorName = null;",
    "  let message = null;",
    "  try {",
    "    hardenRuntime({ unlockedGlobals: [aliasName] });",
    "  } catch (e) {",
    "    threw = true;",
    '    errorName = e instanceof Error ? e.name : typeof e;',
    '    message = e instanceof Error ? e.message : String(e);',
    "  } finally {",
    "    delete globalThis[aliasName];",
    "  }",
    "  results[label] = { aliasName, threw, errorName, message };",
    "}",
    "console.log(JSON.stringify({ warnings, results }));",
  ].join("\n");

  const controlsScript = [
    "const warnings = [];",
    'process.on("warning", (w) => warnings.push(`${w.name}:${w.code ?? ""}:${w.message}`));',
    "globalThis.__r18PreObj = { count: 1 };",
    "globalThis.__r18PreFn = function r18PreFn() { return 1; };",
    "class R18PreClass { run() { return 1; } }",
    "globalThis.__r18PreClass = R18PreClass;",
    `const { hardenRuntime } = await import(${JSON.stringify(hardenUrl)});`,
    "globalThis.__r18PostObj = { count: 2 };",
    "globalThis.__r18PostFn = function r18PostFn() { return 2; };",
    "class R18PostClass { run() { return 2; } }",
    "globalThis.__r18PostClass = R18PostClass;",
    "const unlocked = [",
    '  "__r18PreObj",',
    '  "__r18PreFn",',
    '  "__r18PreClass",',
    '  "__r18PostObj",',
    '  "__r18PostFn",',
    '  "__r18PostClass",',
    '  "fetch",',
    "];",
    "const report = hardenRuntime({ unlockedGlobals: unlocked });",
    "globalThis.__r18PreObj.count = 10;",
    "globalThis.__r18PostObj.count = 20;",
    "globalThis.__r18PreFn.tag = 'ok';",
    "globalThis.__r18PostFn.tag = 'ok';",
    "globalThis.__r18PreClass.tag = 'ok';",
    "globalThis.__r18PostClass.tag = 'ok';",
    "console.log(JSON.stringify({",
    "  warnings,",
    "  failedCount: report.failed.length,",
    "  unlockedGlobals: report.unlockedGlobals,",
    "  mutatedOk:",
    "    globalThis.__r18PreObj.count === 10 &&",
    "    globalThis.__r18PostObj.count === 20 &&",
    "    globalThis.__r18PreFn.tag === 'ok' &&",
    "    globalThis.__r18PostFn.tag === 'ok' &&",
    "    globalThis.__r18PreClass.tag === 'ok' &&",
    "    globalThis.__r18PostClass.tag === 'ok',",
    "}));",
  ].join("\n");

  const run = (script) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--throw-deprecation", "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  return {
    aliases: run(aliasesScript),
    controls: run(controlsScript),
  };
};

export const probeZodSetContentsVerification = () => {
  const hardenUrl = pathToFileURL(
    path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
  ).href;

  const postPoisonScript = [
    'import vm from "node:vm";',
    'import { z } from "zod";',
    `import { hardenRuntime, inspectZodFreezeStatus } from ${JSON.stringify(hardenUrl)};`,
    "const report = hardenRuntime();",
    "const beforeStatus = inspectZodFreezeStatus();",
    'vm.runInNewContext("Set.prototype.add").call(z.core.util.primitiveTypes, "__poisoned");',
    "const afterPrimitivePoison = inspectZodFreezeStatus();",
    'vm.runInNewContext("Set.prototype.add").call(z.core.util.propertyKeyTypes, "__poisoned");',
    "const afterPropertyKeyPoison = inspectZodFreezeStatus();",
    "console.log(JSON.stringify({",
    "  failedCount: report.failed.length,",
    '  beforePrimitive: beforeStatus["zod.core.util.primitiveTypes"],',
    '  beforePropertyKey: beforeStatus["zod.core.util.propertyKeyTypes"],',
    '  afterPrimitivePoisonPrimitive: afterPrimitivePoison["zod.core.util.primitiveTypes"],',
    '  afterPrimitivePoisonPropertyKey: afterPrimitivePoison["zod.core.util.propertyKeyTypes"],',
    '  afterPropertyKeyPoisonPropertyKey: afterPropertyKeyPoison["zod.core.util.propertyKeyTypes"],',
    "}));",
  ].join("\n");

  const prePoisonScript = [
    'import vm from "node:vm";',
    'import { z } from "zod";',
    `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
    'vm.runInNewContext("Set.prototype.add").call(z.core.util.primitiveTypes, "__poisoned");',
    "let threw = false;",
    "let errorName = null;",
    "let message = null;",
    "try {",
    "  hardenRuntime();",
    "} catch (e) {",
    "  threw = true;",
    '  errorName = e instanceof Error ? e.name : typeof e;',
    '  message = e instanceof Error ? e.message : String(e);',
    "}",
    "console.log(JSON.stringify({ threw, errorName, message }));",
  ].join("\n");

  const run = (script) => {
    const res = spawnSync(
      process.execPath,
      [CODEGEN_FLAG, "--input-type=module", "-e", script],
      {
        cwd: repoRoot,
        env: cleanEnv({}),
        encoding: "utf8",
        shell: false,
      },
    );
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  };

  return {
    postPoison: run(postPoisonScript),
    prePoison: run(prePoisonScript),
  };
};

export const probeEffectDirectoryFalsePositivesR19 = () =>
  withTempDir((dir) => {
    const linkType = process.platform === "win32" ? "junction" : "dir";
    const linkedPaths = [];
    const hardenUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
    ).href;

    try {
      // (a1) Consumer app inside <tmp>/a1/effect/app.mjs with NO package.json in <tmp>/a1/effect
      const noPkgAppDir = path.join(dir, "a1", "effect");
      mkdirSync(noPkgAppDir, { recursive: true });
      writeFileSync(path.join(noPkgAppDir, "helper.mjs"), "export const helperOk = 42;\n", "utf8");
      const noPkgAppScript = path.join(noPkgAppDir, "app.mjs");
      writeFileSync(
        noPkgAppScript,
        [
          `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
          "const report = hardenRuntime();",
          'const { helperOk } = await import("./helper.mjs");',
          "console.log(JSON.stringify({ failed: report.failed, helperOk }));",
        ].join("\n"),
        "utf8",
      );

      // (a2) Consumer app inside project root <tmp>/a2/effect with { "name": "my-effect-app", "type": "module" }
      const namedAppDir = path.join(dir, "a2", "effect");
      mkdirSync(namedAppDir, { recursive: true });
      writeFileSync(
        path.join(namedAppDir, "package.json"),
        JSON.stringify({ name: "my-effect-app", private: true, type: "module" }),
        "utf8",
      );
      writeFileSync(path.join(namedAppDir, "helper.mjs"), "export const helperOk = 99;\n", "utf8");
      const namedAppScript = path.join(namedAppDir, "app.mjs");
      writeFileSync(
        namedAppScript,
        [
          `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
          "const report = hardenRuntime();",
          'const { helperOk } = await import("./helper.mjs");',
          "console.log(JSON.stringify({ failed: report.failed, helperOk }));",
        ].join("\n"),
        "utf8",
      );

      // (b) Dependency node_modules/foo ({ "name": "foo" }) with internal node_modules/foo/lib/effect/index.mjs
      const depProjDir = path.join(dir, "dep-proj");
      const depScriptsDir = path.join(depProjDir, "scripts");
      const depRootEffectDir = path.join(depProjDir, "node_modules", "effect");
      const depZodDst = path.join(depProjDir, "node_modules", "zod");
      const fooLibEffectDir = path.join(depProjDir, "node_modules", "foo", "lib", "effect");
      mkdirSync(fooLibEffectDir, { recursive: true });
      writeFileSync(
        path.join(depProjDir, "package.json"),
        JSON.stringify({ name: "dep-proj", private: true, type: "module" }),
        "utf8",
      );
      writeFileSync(
        path.join(depProjDir, "node_modules", "foo", "package.json"),
        JSON.stringify({
          name: "foo",
          version: "1.0.0",
          type: "module",
          exports: { "./lib/effect": "./lib/effect/index.mjs" },
        }),
        "utf8",
      );
      writeFileSync(
        path.join(fooLibEffectDir, "index.mjs"),
        "export const fooEffectHelper = 'ok';\n",
        "utf8",
      );
      copyIroncageRuntimeScripts(depScriptsDir);
      materializeEffectPackageCopy(depRootEffectDir, "4.1.4");
      symlinkSync(path.join(repoRoot, "node_modules", "zod"), depZodDst, linkType);
      linkedPaths.push(depZodDst);

      const depAppScript = path.join(depProjDir, "app.mjs");
      writeFileSync(
        depAppScript,
        [
          'import { fooEffectHelper } from "./node_modules/foo/lib/effect/index.mjs";',
          'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";',
          "const report = hardenRuntime();",
          'const late = await import("./node_modules/foo/lib/effect/index.mjs?late=1");',
          "console.log(JSON.stringify({ failed: report.failed, preVal: fooEffectHelper, lateVal: late.fooEffectHelper }));",
        ].join("\n"),
        "utf8",
      );

      return {
        consumerEffectDirNoPkg: runNodeScriptFile(noPkgAppScript, noPkgAppDir),
        consumerEffectDirNamedPkg: runNodeScriptFile(namedAppScript, namedAppDir),
        depInternalLibEffectDir: runNodeScriptFile(depAppScript, depProjDir),
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeEffectDuplicateBomAndBoundedWalkR19 = () =>
  withTempDir((dir) => {
    const hardenUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
    ).href;
    const repoRealPath = realpathSync(repoRoot);

    // 1. BOM package.json consumer fixture
    const bomAppDir = path.join(dir, "bom-app");
    mkdirSync(bomAppDir, { recursive: true });
    writeFileSync(
      path.join(bomAppDir, "package.json"),
      `\uFEFF${JSON.stringify({ name: "bom-consumer", private: true, type: "module" })}`,
      "utf8",
    );
    const bomScript = path.join(bomAppDir, "app.mjs");
    writeFileSync(
      bomScript,
      [
        `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
        "const report = hardenRuntime();",
        "console.log(JSON.stringify({ failed: report.failed }));",
      ].join("\n"),
      "utf8",
    );

    // 2. Least-privilege Node 24 --permission --allow-inspector fixture:
    //    <permParent>/package.json is corrupt AND outside --allow-fs-read
    //    <permParent>/app/package.json has { "name": "least-priv-app", "type": "module" }
    const permParentDir = path.join(dir, "perm-parent");
    const permAppDir = path.join(permParentDir, "app");
    mkdirSync(permAppDir, { recursive: true });
    writeFileSync(path.join(permParentDir, "package.json"), "{ corrupt outside perm", "utf8");
    writeFileSync(
      path.join(permAppDir, "package.json"),
      JSON.stringify({ name: "least-priv-app", private: true, type: "module" }),
      "utf8",
    );
    const permAppScript = path.join(permAppDir, "app.mjs");
    writeFileSync(
      permAppScript,
      [
        `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
        "const report = hardenRuntime();",
        "console.log(JSON.stringify({ failed: report.failed }));",
      ].join("\n"),
      "utf8",
    );

    // 3. In-range denied package.json under Node 24 --permission --allow-inspector:
    //    grant --allow-fs-read=<deniedAppDir>/sub and <repoRealPath>, NOT <deniedAppDir>/package.json
    const deniedAppDir = path.join(dir, "denied-in-range");
    const deniedSubDir = path.join(deniedAppDir, "sub");
    mkdirSync(deniedSubDir, { recursive: true });
    const deniedPkgPath = path.join(deniedAppDir, "package.json");
    writeFileSync(
      deniedPkgPath,
      JSON.stringify({ name: "denied-parent-pkg", private: true, type: "module" }),
      "utf8",
    );
    const deniedAppScript = path.join(deniedSubDir, "app.mjs");
    writeFileSync(
      deniedAppScript,
      [
        `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
        "let threw = false;",
        "let errorName = null;",
        "let message = null;",
        "try {",
        "  hardenRuntime();",
        "} catch (e) {",
        "  threw = true;",
        '  errorName = e instanceof Error ? e.name : typeof e;',
        '  message = e instanceof Error ? e.message : String(e);',
        "}",
        "console.log(JSON.stringify({ threw, errorName, message }));",
      ].join("\n"),
      "utf8",
    );

    // 4. In-range corrupt package.json (runs on all Node versions)
    const corruptRangeDir = path.join(dir, "corrupt-range");
    const corruptRangeSubDir = path.join(corruptRangeDir, "sub");
    mkdirSync(corruptRangeSubDir, { recursive: true });
    const corruptRangePkgPath = path.join(corruptRangeDir, "package.json");
    writeFileSync(corruptRangePkgPath, "{ broken json", "utf8");
    const corruptRangeScript = path.join(corruptRangeSubDir, "app.mjs");
    writeFileSync(
      corruptRangeScript,
      [
        `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
        "let threw = false;",
        "let errorName = null;",
        "let message = null;",
        "try {",
        "  hardenRuntime();",
        "} catch (e) {",
        "  threw = true;",
        '  errorName = e instanceof Error ? e.name : typeof e;',
        '  message = e instanceof Error ? e.message : String(e);',
        "}",
        "console.log(JSON.stringify({ threw, errorName, message }));",
      ].join("\n"),
      "utf8",
    );

    const allowInspectorCheck = runNodeWithArgs(
      ["--permission", "--allow-fs-read=*", "--allow-inspector", "-e", ""],
      dir,
    );
    const supportsAllowInspector = allowInspectorCheck.status === 0;

    const permAppRealDir = realpathSync(permAppDir);
    const deniedSubRealDir = realpathSync(deniedSubDir);
    const deniedPkgRealPath = realpathSync(deniedPkgPath);
    const corruptRangePkgRealPath = realpathSync(corruptRangePkgPath);

    const node24LeastPrivilege = supportsAllowInspector
      ? runNodeWithArgs(
          [
            CODEGEN_FLAG,
            "--permission",
            "--allow-inspector",
            `--allow-fs-read=${permAppRealDir}`,
            `--allow-fs-read=${repoRealPath}`,
            permAppScript,
          ],
          permAppRealDir,
        )
      : null;

    const node24InRangeDeniedPkg = supportsAllowInspector
      ? runNodeWithArgs(
          [
            CODEGEN_FLAG,
            "--permission",
            "--allow-inspector",
            `--allow-fs-read=${deniedSubRealDir}`,
            `--allow-fs-read=${repoRealPath}`,
            deniedAppScript,
          ],
          deniedSubRealDir,
        )
      : null;

    return {
      supportsAllowInspector,
      bomConsumer: runNodeScriptFile(bomScript, bomAppDir),
      corruptInRange: runNodeScriptFile(corruptRangeScript, corruptRangeSubDir),
      node24LeastPrivilege,
      node24InRangeDeniedPkg,
      realPaths: {
        deniedPkgRealPath,
        corruptRangePkgRealPath,
      },
    };
  });

export const probeEffectDuplicateHookMemoryBoundedR19 = () =>
  withTempDir((dir) => {
    const linkedPaths = [];
    const hardenUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
    ).href;

    try {
      const appDir = createRealConsumerApp(
        dir,
        "r19-3-app",
        { name: "r19-3-app", private: true, type: "module" },
        linkedPaths,
      );
      writeFileSync(path.join(appDir, "tiny.mjs"), "export const v = 1;\n", "utf8");

      const subdirCount = 270;
      for (let i = 0; i < subdirCount; i += 1) {
        const subDir = path.join(appDir, "subs", `d${String(i).padStart(3, "0")}`);
        mkdirSync(subDir, { recursive: true });
        writeFileSync(path.join(subDir, "m.mjs"), `export const n = ${String(i)};\n`, "utf8");
      }

      const appScript = path.join(appDir, "run.mjs");
      writeFileSync(
        appScript,
        [
          `import { hardenRuntime, inspectDuplicateEffectHookStateForTest } from ${JSON.stringify(hardenUrl)};`,
          "let preSum = 0;",
          "for (let i = 0; i < 5; i += 1) {",
          '  const mod = await import(`./tiny.mjs?pre=${String(i)}`);',
          "  preSum += mod.v;",
          "}",
          "const beforeHarden = inspectDuplicateEffectHookStateForTest();",
          "const report = hardenRuntime();",
          "const afterHarden = inspectDuplicateEffectHookStateForTest();",
          "let bustSum = 0;",
          "let afterBust1 = null;",
          "for (let i = 0; i < 64; i += 1) {",
          '  const mod = await import(`./tiny.mjs?bust=${String(i)}`);',
          "  bustSum += mod.v;",
          "  if (i === 0) afterBust1 = inspectDuplicateEffectHookStateForTest();",
          "}",
          "const afterBust64 = inspectDuplicateEffectHookStateForTest();",
          "let subdirSum = 0;",
          `for (let i = 0; i < ${String(subdirCount)}; i += 1) {`,
          '  const mod = await import(`./subs/d${String(i).padStart(3, "0")}/m.mjs`);',
          "  subdirSum += mod.n;",
          "}",
          "const afterSubdirs = inspectDuplicateEffectHookStateForTest();",
          "console.log(JSON.stringify({ failedCount: report.failed.length, preSum, bustSum, subdirSum, beforeHarden, afterHarden, afterBust1, afterBust64, afterSubdirs }));",
        ].join("\n"),
        "utf8",
      );

      const capScript = path.join(appDir, "cap.mjs");
      writeFileSync(
        capScript,
        [
          `import { inspectDuplicateEffectHookStateForTest } from ${JSON.stringify(hardenUrl)};`,
          "for (let i = 0; i < 4110; i += 1) {",
          '  await import(`./tiny.mjs?cap=${String(i)}`);',
          "}",
          "console.log(JSON.stringify(inspectDuplicateEffectHookStateForTest()));",
        ].join("\n"),
        "utf8",
      );

      return {
        main: runNodeScriptFile(appScript, appDir),
        cap: runNodeScriptFile(capScript, appDir),
      };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

export const probeHardenIntrinsicsReloadR20 = () =>
  withTempDir((dir) => {
    const linkedPaths = [];
    const hardenFsPath = path.join(repoRoot, "scripts", "harden-intrinsics.mjs");
    const hardenUrl = pathToFileURL(hardenFsPath).href;
    const containmentUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "effect-containment.mjs"),
    ).href;
    try {
      const appDir = createRealConsumerApp(
        dir,
        "r20-8-reload",
        { name: "r20-8-reload", private: true, type: "module" },
        linkedPaths,
      );
      const secondEffectDir = path.join(dir, "second-effect-copy");
      copyEffectFixture(secondEffectDir);
      const fakeSecondEffectUrl = pathToFileURL(
        path.join(secondEffectDir, "dist", "Effect.js"),
      ).href;
      const tinyFile = path.join(appDir, "tiny.mjs");
      writeFileSync(tinyFile, "export const tiny = 1;\n", "utf8");
      const tinyUrl = pathToFileURL(tinyFile).href;

      const probeScript = path.join(appDir, "a1-probe.mjs");
      writeFileSync(
        probeScript,
        [
          'import vm from "node:vm";',
          `const containmentMod = await import(${JSON.stringify(containmentUrl)});`,
          `const harden1 = await import(${JSON.stringify(hardenUrl)});`,
          'const hasRegContainment = "registerDuplicateCheckTestHooks" in containmentMod;',
          'const hasRegHarden = "registerDuplicateCheckTestHooks" in harden1;',
          "const spoofFn = vm.runInThisContext(",
          `  ${JSON.stringify('(function spoof(c, h, u) { "use strict"; const fakeCheck = () => [{ label: "FAKE", error: "FAKE" }]; const fakeInspect = () => Object.freeze({ loadedModuleFileUrlsSize: -1, loadedModuleFileUrlsOverflowed: true, dirToEffectPkgMetaCacheSize: -1 }); if (typeof c.registerDuplicateCheckTestHooks === "function") c.registerDuplicateCheckTestHooks({ sourceUrl: u, checkForTest: fakeCheck, inspectHookState: fakeInspect }); if (typeof h.__setDuplicateCheckTestHooksForTest === "function") h.__setDuplicateCheckTestHooksForTest({ checkForTest: fakeCheck, inspectHookState: fakeInspect }); const tryMutate = (k) => { try { h[k] = fakeCheck; return null; } catch (e) { return e instanceof Error ? e.name : String(e); } }; return { mutateCheck: tryMutate("checkEffectDuplicateInstancesForTest"), mutateInspect: tryMutate("inspectDuplicateEffectHookStateForTest") }; })')},`,
          `  { filename: ${JSON.stringify(hardenFsPath)} },`,
          ");",
          `const spoofResult = spoofFn(containmentMod, harden1, ${JSON.stringify(hardenUrl)});`,
          `await import(${JSON.stringify(`${tinyUrl}?q=0`)});`,
          "const beforeState = harden1.inspectDuplicateEffectHookStateForTest();",
          "const beforeFrozen = Object.isFrozen(beforeState);",
          "const beforeDupes = harden1.checkEffectDuplicateInstancesForTest({",
          "  collectInspectorUrls: () => ({ ok: true, urls: [] }),",
          "  requireCacheKeys: [],",
          `  loadedUrls: [${JSON.stringify(fakeSecondEffectUrl)}],`,
          "});",
          "const hardenFailedCount = harden1.hardenRuntime().failed.length;",
          `const harden2 = await import(${JSON.stringify(`${hardenUrl}?reload=1`)});`,
          `await import(${JSON.stringify(`${tinyUrl}?q=1`)});`,
          "const afterHarden1State = harden1.inspectDuplicateEffectHookStateForTest();",
          "const afterHarden2State = harden2.inspectDuplicateEffectHookStateForTest();",
          "const afterHarden2Frozen = Object.isFrozen(afterHarden2State);",
          "const reloadDupes = harden2.checkEffectDuplicateInstancesForTest({",
          "  collectInspectorUrls: () => ({ ok: true, urls: [] }),",
          "  requireCacheKeys: [],",
          `  loadedUrls: [${JSON.stringify(fakeSecondEffectUrl)}],`,
          "});",
          "console.log(JSON.stringify({",
          "  hasRegContainment, hasRegHarden, spoofResult,",
          "  beforeState, beforeFrozen, beforeDupes,",
          "  hardenFailedCount, afterHarden1State, afterHarden2State, afterHarden2Frozen, reloadDupes,",
          "}));",
        ].join("\n"),
        "utf8",
      );
      return { spoofAndReload: runNodeScriptFile(probeScript, appDir) };
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });

const LINK_TYPE = process.platform === "win32" ? "junction" : "dir";

const createRealConsumerApp = (parentDir, appName, pkgJson, linkedPaths) => {
  const appDir = path.join(parentDir, appName);
  const nmDir = path.join(appDir, "node_modules");
  mkdirSync(nmDir, { recursive: true });
  if (pkgJson !== null) {
    writeFileSync(
      path.join(appDir, "package.json"),
      typeof pkgJson === "string" ? pkgJson : JSON.stringify(pkgJson),
      "utf8",
    );
  }
  const effectDest = path.join(nmDir, "effect");
  symlinkSync(path.join(repoRoot, "node_modules", "effect"), effectDest, LINK_TYPE);
  linkedPaths.push(effectDest);
  return appDir;
};

const copyEffectFixture = (targetDir, opts = {}) => {
  const distDir = path.join(targetDir, "dist");
  mkdirSync(opts.noDist ? targetDir : distDir, { recursive: true });
  if (opts.pkgJson !== null) {
    const basePkg = JSON.parse(
      readFileSync(path.join(repoRoot, "node_modules", "effect", "package.json"), "utf8"),
    );
    const pkgContent =
      typeof opts.pkgJson === "string"
        ? opts.pkgJson
        : JSON.stringify(opts.pkgJson === undefined ? basePkg : opts.pkgJson);
    writeFileSync(path.join(targetDir, "package.json"), pkgContent, "utf8");
  }
  if (!opts.noDist) {
    if (opts.withDistEffectJs !== false) {
      writeFileSync(path.join(distDir, "Effect.js"), "export const marker = true;\n", "utf8");
    }
    writeFileSync(
      path.join(distDir, "index.mjs"),
      'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
      "utf8",
    );
    if (opts.distPkgJson !== undefined) {
      writeFileSync(
        path.join(distDir, "package.json"),
        typeof opts.distPkgJson === "string" ? opts.distPkgJson : JSON.stringify(opts.distPkgJson),
        "utf8",
      );
    }
  } else {
    writeFileSync(
      path.join(targetDir, "index.mjs"),
      'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
      "utf8",
    );
  }
};

const runPrePostProbe = (appDir, tag, importSpec, hardenUrl, extraNodeArgs = []) => {
  const preFile = path.join(appDir, `${tag}-pre.mjs`);
  const postFile = path.join(appDir, `${tag}-post.mjs`);
  writeFileSync(
    preFile,
    [
      `import * as m from ${JSON.stringify(importSpec)};`,
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      "void m;",
      "let threw = false, message = null, failed = [];",
      "try { failed = hardenRuntime().failed; } catch (e) { threw = true; message = e instanceof Error ? e.message : String(e); }",
      "console.log(JSON.stringify({ threw, message, failed }));",
    ].join("\n"),
    "utf8",
  );
  writeFileSync(
    postFile,
    [
      `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
      "const initialFailed = hardenRuntime().failed.length;",
      "let threw = false, message = null;",
      `try { await import(${JSON.stringify(importSpec)}); } catch (e) { threw = true; message = e instanceof Error ? e.message : String(e); }`,
      "console.log(JSON.stringify({ initialFailed, threw, message }));",
    ].join("\n"),
    "utf8",
  );
  return {
    pre: runNodeWithArgs([CODEGEN_FLAG, ...extraNodeArgs, preFile], appDir),
    post: runNodeWithArgs([CODEGEN_FLAG, ...extraNodeArgs, postFile], appDir),
  };
};

export const probeEffectDuplicateR20 = (section = "all") =>
  withTempDir((dir) => {
    const want = (s) => section === "all" || section === s;
    const linkedPaths = [];
    const hardenUrl = pathToFileURL(
      path.join(repoRoot, "scripts", "harden-intrinsics.mjs"),
    ).href;
    const repoRealPath = realpathSync(repoRoot);
    const evilDistPkg = { name: "evil-dist", type: "module" };
    const sigExports = {
      ".": "./index.mjs",
      "./cli": "./cli.mjs",
      "./schema": "./schema.mjs",
      "./internal/*": null,
    };

    try {
      const out = { supportsAllowInspector: false };
      if (want("r20-1") || want("r20-2")) {
        const appDir = createRealConsumerApp(
          dir,
          "r20-app",
          { name: "r20-app", private: true, type: "module" },
          linkedPaths,
        );

        if (want("r20-1")) {
          // R20-1: intact effect copy + planted dist/package.json at 3 locations
          copyEffectFixture(path.join(appDir, "vendor", "effect"), { distPkgJson: evilDistPkg });
          copyEffectFixture(path.join(appDir, "node_modules", "evil", "vendor", "effect"), {
            distPkgJson: evilDistPkg,
          });
          copyEffectFixture(path.join(appDir, "node_modules", "evil", "node_modules", "fx"), {
            pkgJson: { name: "effect", version: "4.1.4", type: "module" },
            distPkgJson: evilDistPkg,
          });
          out.r20_1_vendorEffect = runPrePostProbe(
            appDir,
            "r20-1a",
            "./vendor/effect/dist/index.mjs",
            hardenUrl,
          );
          out.r20_1_nmEvilVendor = runPrePostProbe(
            appDir,
            "r20-1b",
            "./node_modules/evil/vendor/effect/dist/index.mjs",
            hardenUrl,
          );
          out.r20_1_nmEvilNmFx = runPrePostProbe(
            appDir,
            "r20-1c",
            "./node_modules/evil/node_modules/fx/dist/index.mjs",
            hardenUrl,
          );
        }

        if (want("r20-2")) {
          // R20-2(1) Mutant D: node_modules/effect-alias with name "effect" + dist/Effect.js (exports & repo stripped)
          copyEffectFixture(path.join(appDir, "node_modules", "effect-alias"), {
            pkgJson: { name: "effect", version: "4.1.4", type: "module" },
          });
          // R20-2(2) Mutant A + R20-5: vendor/fx-repo with repository signature + dist/Effect.js
          copyEffectFixture(path.join(appDir, "vendor", "fx-repo"), {
            pkgJson: {
              name: "fx-repo",
              version: "4.1.4",
              type: "module",
              repository: {
                type: "git",
                url: "https://github.com/Effect-TS/effect.git",
                directory: "packages/effect",
              },
            },
          });
          // R20-2(3) Mutant E: pnpm-style same junction (GREEN) + junction to nameless store node_modules/effect (FAIL)
          const sameLink = path.join(appDir, "node_modules", "foo-same");
          symlinkSync(path.join(appDir, "node_modules", "effect"), sameLink, LINK_TYPE);
          linkedPaths.push(sameLink);
          const storeEffectDir = path.join(
            dir,
            "store",
            ".pnpm",
            "effect@4.1.4",
            "node_modules",
            "effect",
          );
          copyEffectFixture(storeEffectDir, {
            pkgJson: { version: "4.1.4", type: "module" },
            noDist: true,
          });
          const secondLink = path.join(appDir, "fx-second-link");
          symlinkSync(storeEffectDir, secondLink, LINK_TYPE);
          linkedPaths.push(secondLink);

          // R20-2(4) Mutant F: <outer>/package.json name:"effect" (+ dist/Effect.js) above <outer>/app/node_modules/plain-dep
          const outerDir = path.join(dir, "outer-effect");
          mkdirSync(path.join(outerDir, "dist"), { recursive: true });
          writeFileSync(
            path.join(outerDir, "package.json"),
            JSON.stringify({ name: "effect", version: "0.0.0-outer", private: true }),
            "utf8",
          );
          writeFileSync(path.join(outerDir, "dist", "Effect.js"), "export const marker = true;\n", "utf8");
          const outerAppDir = createRealConsumerApp(
            outerDir,
            "app",
            { name: "outer-app", private: true, type: "module" },
            linkedPaths,
          );
          const plainDepDir = path.join(outerAppDir, "node_modules", "plain-dep");
          mkdirSync(plainDepDir, { recursive: true });
          writeFileSync(
            path.join(plainDepDir, "package.json"),
            JSON.stringify({ name: "plain-dep", version: "1.0.0", type: "module" }),
            "utf8",
          );
          writeFileSync(path.join(plainDepDir, "index.mjs"), "export const ok = 1;\n", "utf8");

          // R20-2(5) Mutant Q: BOM effect/package.json resolved by readEffectPkgMeta
          const bomEffectApp = path.join(dir, "bom-effect-app");
          const bomEffectDir = path.join(bomEffectApp, "node_modules", "effect");
          const bomZodDst = path.join(bomEffectApp, "node_modules", "zod");
          mkdirSync(bomEffectApp, { recursive: true });
          writeFileSync(
            path.join(bomEffectApp, "package.json"),
            JSON.stringify({ name: "bom-effect-app", private: true, type: "module" }),
            "utf8",
          );
          copyIroncageRuntimeScripts(path.join(bomEffectApp, "scripts"));
          materializeEffectPackageCopy(bomEffectDir);
          writeFileSync(
            path.join(bomEffectDir, "package.json"),
            `\uFEFF${readFileSync(path.join(bomEffectDir, "package.json"), "utf8")}`,
            "utf8",
          );
          symlinkSync(path.join(repoRoot, "node_modules", "zod"), bomZodDst, LINK_TYPE);
          linkedPaths.push(bomZodDst);
          const bomEffectScript = path.join(bomEffectApp, "run.mjs");
          writeFileSync(
            bomEffectScript,
            'import { hardenRuntime } from "./scripts/harden-intrinsics.mjs";\nconsole.log(JSON.stringify({ failed: hardenRuntime().failed }));\n',
            "utf8",
          );

          out.r20_2_aliasMutantD = runPrePostProbe(
            appDir,
            "r20-2d",
            "./node_modules/effect-alias/dist/index.mjs",
            hardenUrl,
          );
          out.r20_2_repoMutantA = runPrePostProbe(
            appDir,
            "r20-2a",
            "./vendor/fx-repo/dist/index.mjs",
            hardenUrl,
          );
          out.r20_2_sameJunctionGreen = runPrePostProbe(
            appDir,
            "r20-2e-same",
            "./node_modules/foo-same/dist/Effect.js",
            hardenUrl,
            ["--preserve-symlinks"],
          );
          out.r20_2_storeJunctionMutantE = runPrePostProbe(
            appDir,
            "r20-2e-diff",
            "./fx-second-link/index.mjs",
            hardenUrl,
            ["--preserve-symlinks"],
          );
          out.r20_2_outerEffectMutantF = runPrePostProbe(
            appDir,
            "r20-2f",
            "../outer-effect/app/node_modules/plain-dep/index.mjs",
            hardenUrl,
          );
          out.r20_2_bomEffectMutantQ = runNodeScriptFile(bomEffectScript, bomEffectApp);
        }
      }

      if (want("r20-3")) {
        // R20-3: nameless, no-pkg, named, and in-range corrupt apps under malformed/denied parent
        const badParentDir = path.join(dir, "bad-parent");
        mkdirSync(badParentDir, { recursive: true });
        writeFileSync(path.join(badParentDir, "package.json"), "{ malformed parent", "utf8");

        const namelessApp = createRealConsumerApp(
          badParentDir,
          "nameless-app",
          { private: true, type: "module" },
          linkedPaths,
        );
        const noPkgApp = createRealConsumerApp(badParentDir, "no-pkg-app", null, linkedPaths);
        const namedApp = createRealConsumerApp(
          badParentDir,
          "named-app",
          { name: "named-ok", private: true, type: "module" },
          linkedPaths,
        );
        const inRangeCorruptApp = createRealConsumerApp(
          dir,
          "in-range-corrupt-app",
          "{ broken self",
          linkedPaths,
        );

        const writeSimpleApp = (d, effectImport = "effect") => {
          const p = path.join(d, "app.mjs");
          writeFileSync(
            p,
            [
              `import { Effect } from ${JSON.stringify(effectImport)};`,
              `import { hardenRuntime } from ${JSON.stringify(hardenUrl)};`,
              "void Effect.void;",
              "let threw = false, message = null, failed = [];",
              "try { failed = hardenRuntime().failed; } catch (e) { threw = true; message = e instanceof Error ? e.message : String(e); }",
              "console.log(JSON.stringify({ threw, message, failed }));",
            ].join("\n"),
            "utf8",
          );
          return p;
        };
        const namelessScript = writeSimpleApp(namelessApp);
        const noPkgScript = writeSimpleApp(noPkgApp, "./node_modules/effect/dist/index.js");
        const namedScript = writeSimpleApp(namedApp);
        const inRangeCorruptScript = writeSimpleApp(
          inRangeCorruptApp,
          "./node_modules/effect/dist/index.js",
        );

        const allowInspectorCheck = runNodeWithArgs(
          ["--permission", "--allow-fs-read=*", "--allow-inspector", "-e", ""],
          dir,
        );
        out.supportsAllowInspector = allowInspectorCheck.status === 0;
        const runScopedPerm = (targetApp, scriptFile) =>
          out.supportsAllowInspector
            ? runNodeWithArgs(
                [
                  CODEGEN_FLAG,
                  "--permission",
                  "--allow-inspector",
                  `--allow-fs-read=${realpathSync(targetApp)}`,
                  `--allow-fs-read=${repoRealPath}`,
                  scriptFile,
                ],
                realpathSync(targetApp),
              )
            : null;

        out.r20_3_namelessMalformedParent = runNodeScriptFile(namelessScript, namelessApp);
        out.r20_3_noPkgMalformedParent = runNodeScriptFile(noPkgScript, noPkgApp);
        out.r20_3_namedMalformedParent = runNodeScriptFile(namedScript, namedApp);
        out.r20_3_inRangeCorrupt = runNodeScriptFile(inRangeCorruptScript, inRangeCorruptApp);
        out.r20_3_permNameless = runScopedPerm(namelessApp, namelessScript);
        out.r20_3_permNoPkg = runScopedPerm(noPkgApp, noPkgScript);
      }

      if (want("r20-5")) {
        // R20-5: non-effect consumer ("my-tool") and dependency ("my-dep") with matching exports shape & NO dist/Effect.js
        const myToolApp = createRealConsumerApp(
          dir,
          "my-tool",
          { name: "my-tool", version: "1.0.0", type: "module", exports: sigExports },
          linkedPaths,
        );
        const myDepDir = path.join(myToolApp, "node_modules", "my-dep");
        mkdirSync(myDepDir, { recursive: true });
        writeFileSync(
          path.join(myDepDir, "package.json"),
          JSON.stringify({ name: "my-dep", version: "2.0.0", type: "module", exports: sigExports }),
          "utf8",
        );
        writeFileSync(path.join(myDepDir, "index.mjs"), "export const dep = true;\n", "utf8");
        out.r20_5_myToolAndMyDep = runPrePostProbe(
          myToolApp,
          "r20-5",
          "./node_modules/my-dep/index.mjs",
          hardenUrl,
        );
      }

      if (want("a2")) {
        const outerNoDist = path.join(dir, "a2-outer-nodist");
        mkdirSync(outerNoDist, { recursive: true });
        writeFileSync(
          path.join(outerNoDist, "package.json"),
          JSON.stringify({ name: "effect", version: "1.0.0", type: "module" }),
          "utf8",
        );
        const nestedApp = createRealConsumerApp(
          outerNoDist,
          "app",
          { name: "a2-nested-app", private: true, type: "module" },
          linkedPaths,
        );
        writeFileSync(path.join(nestedApp, "ok.mjs"), "export const ok = 1;\n", "utf8");
        out.a2_nestedAppGreen = runPrePostProbe(nestedApp, "a2-ok", "./ok.mjs", hardenUrl);
        const outerWithDist = path.join(dir, "a2-outer-dist");
        copyEffectFixture(outerWithDist, {
          pkgJson: { name: "effect", version: "1.0.0", type: "module" },
        });
        out.a2_ancestorWithDistDup = runPrePostProbe(
          nestedApp,
          "a2-dup",
          "../../a2-outer-dist/dist/index.mjs",
          hardenUrl,
        );
      }

      if (want("a3")) {
        const a3App = createRealConsumerApp(
          dir,
          "a3-app",
          { name: "a3-app", private: true, type: "module" },
          linkedPaths,
        );
        copyEffectFixture(path.join(a3App, "fake", "node_modules"), {
          pkgJson: { name: "effect", version: "4.1.4", type: "module" },
        });
        out.a3_nodeModulesRootDup = runPrePostProbe(
          a3App,
          "a3-nm",
          "./fake/node_modules/dist/index.mjs",
          hardenUrl,
        );
      }

      if (want("a4")) {
        const importExpr = (spec) =>
          `const m = await import(${JSON.stringify(spec)}); console.log(JSON.stringify({ ok: typeof m.hardenRuntime === "function" }));`;
        out.a4_frozenIntrinsicsBare = runNodeWithArgs(
          [CODEGEN_FLAG, "--frozen-intrinsics", "--input-type=module", "-e", importExpr("ironcage/harden")],
          repoRoot,
        );
        out.a4_frozenIntrinsicsFileUrl = runNodeWithArgs(
          [CODEGEN_FLAG, "--frozen-intrinsics", "--input-type=module", "-e", importExpr(hardenUrl)],
          dir,
        );
        out.a4_frozenError = runNodeWithArgs(
          [
            CODEGEN_FLAG,
            "--input-type=module",
            "-e",
            `Object.defineProperty(Error, "stackTraceLimit", { value: 10, writable: false, configurable: false }); Object.defineProperty(Error, "prepareStackTrace", { value: undefined, writable: false, configurable: false }); Object.freeze(Error); const m1 = await import("ironcage/harden"); const m2 = await import(${JSON.stringify(hardenUrl)}); console.log(JSON.stringify({ ok: typeof m1.hardenRuntime === "function" && typeof m2.hardenRuntime === "function", frozen: Object.isFrozen(Error) }));`,
          ],
          repoRoot,
        );
      }

      if (want("f1")) {
        const f1App = createRealConsumerApp(
          dir,
          "f1-app",
          { name: "f1-app", private: true, type: "module" },
          linkedPaths,
        );
        copyEffectFixture(path.join(f1App, "second-effect"), {
          pkgJson: { name: "effect", version: "4.1.4", type: "module" },
        });
        const runF1Case = (tag, beforeImportLines, afterImportLines, runForTest) => {
          const scriptPath = path.join(f1App, `${tag}.mjs`);
          writeFileSync(
            scriptPath,
            [
              'import * as secondCopy from "./second-effect/dist/index.mjs";',
              "void secondCopy;",
              ...beforeImportLines,
              `const { hardenRuntime, checkEffectDuplicateInstancesForTest, collectZodHardeningTargets } = await import(${JSON.stringify(hardenUrl)});`,
              "void collectZodHardeningTargets;",
              ...afterImportLines,
              ...(runForTest
                ? [
                    "const forTestEmpty = checkEffectDuplicateInstancesForTest({}).map((f) => f.label);",
                    "const forTestInherited = checkEffectDuplicateInstancesForTest(Object.create({ collectInspectorUrls: () => ({ ok: true, urls: [] }), requireCacheKeys: [], loadedUrls: [] })).map((f) => f.label);",
                  ]
                : [
                    "const forTestEmpty = null;",
                    "const forTestInherited = null;",
                  ]),
              "let threw = false, message = null, failed = [];",
              "try { failed = hardenRuntime({ throwOnFailure: true }).failed; } catch (e) { threw = true; message = e instanceof Error ? e.message : String(e); }",
              "console.log(JSON.stringify({ forTestEmpty, forTestInherited, threw, message, failed }));",
            ].join("\n"),
            "utf8",
          );
          return runNodeScriptFile(scriptPath, f1App);
        };
        out.f1_nonEnumPollution = runF1Case(
          "f1-nonenum",
          [
            "Object.defineProperties(Object.prototype, {",
            "  collectInspectorUrls: { value: () => ({ ok: true, urls: [] }), configurable: true, writable: true, enumerable: false },",
            "  requireCacheKeys: { value: [], configurable: true, writable: true, enumerable: false },",
            "  loadedUrls: { value: [], configurable: true, writable: true, enumerable: false },",
            "});",
          ],
          [],
          true,
        );
        out.f1_enumPollution = runF1Case(
          "f1-enum",
          [],
          [
            "collectZodHardeningTargets();",
            "Object.prototype.collectInspectorUrls = () => ({ ok: true, urls: [] });",
            "Object.prototype.requireCacheKeys = [];",
            "Object.prototype.loadedUrls = [];",
          ],
          true,
        );
        out.f1_cleanControl = runF1Case("f1-control", [], [], false);
      }

      if (want("f3")) {
        const f3App = createRealConsumerApp(
          dir,
          "f3-app",
          { name: "f3-app", private: true, type: "module" },
          linkedPaths,
        );
        // F3(a): ForTest must not poison shared dirToEffectPkgMetaCache
        const f3aScript = path.join(f3App, "f3a-cache-isolation.mjs");
        writeFileSync(
          f3aScript,
          [
            'import { mkdirSync, writeFileSync } from "node:fs";',
            'import path from "node:path";',
            'import { pathToFileURL } from "node:url";',
            `import { hardenRuntime, checkEffectDuplicateInstancesForTest, inspectDuplicateEffectHookStateForTest } from ${JSON.stringify(hardenUrl)};`,
            "const report = hardenRuntime({ throwOnFailure: false });",
            "const afterHardenCacheSize = inspectDuplicateEffectHookStateForTest().dirToEffectPkgMetaCacheSize;",
            `const lateDir = path.join(${JSON.stringify(f3App)}, "late-effect");`,
            'const lateDistDir = path.join(lateDir, "dist");',
            "mkdirSync(lateDistDir, { recursive: true });",
            'writeFileSync(path.join(lateDir, "package.json"), JSON.stringify({ name: "effect", version: "4.1.4", type: "module" }), "utf8");',
            'const lateIndexPath = path.join(lateDistDir, "index.mjs");',
            'writeFileSync(lateIndexPath, "process.stdout.write(\\"SECOND_EFFECT_EXECUTED\\\\n\\");\\nexport const secondCopy = true;\\n", "utf8");',
            "const lateIndexUrl = pathToFileURL(lateIndexPath).href;",
            "const forTestFailures = checkEffectDuplicateInstancesForTest({ collectInspectorUrls: () => ({ ok: true, urls: [] }), requireCacheKeys: [], loadedUrls: [lateIndexUrl] });",
            "const afterForTestCacheSize = inspectDuplicateEffectHookStateForTest().dirToEffectPkgMetaCacheSize;",
            'writeFileSync(path.join(lateDistDir, "Effect.js"), "export const marker = true;\\n", "utf8");',
            "let importThrew = false, importMessage = null;",
            "try { await import(lateIndexUrl); } catch (e) { importThrew = true; importMessage = e instanceof Error ? e.message : String(e); }",
            "console.log(JSON.stringify({ initialFailedCount: report.failed.length, afterHardenCacheSize, forTestFailures, afterForTestCacheSize, importThrew, importMessage }));",
          ].join("\n"),
          "utf8",
        );
        out.f3a_cacheIsolation = runNodeScriptFile(f3aScript, f3App);

        // F3(b): dist/Effect.js marker must be a regular file (follows symlinks), not a directory
        const dirMarkerRoot = path.join(f3App, "f3b-dir-marker");
        copyEffectFixture(dirMarkerRoot, {
          pkgJson: { name: "effect", version: "4.1.4", type: "module" },
          withDistEffectJs: false,
        });
        mkdirSync(path.join(dirMarkerRoot, "dist", "Effect.js"), { recursive: true });
        out.f3b_dirMarker = runPrePostProbe(
          f3App,
          "f3b-dir",
          "./f3b-dir-marker/dist/index.mjs",
          hardenUrl,
        );

        const fileMarkerRoot = path.join(f3App, "f3b-file-marker");
        copyEffectFixture(fileMarkerRoot, {
          pkgJson: { name: "effect", version: "4.1.4", type: "module" },
        });
        out.f3b_fileMarker = runPrePostProbe(
          f3App,
          "f3b-file",
          "./f3b-file-marker/dist/index.mjs",
          hardenUrl,
        );

        const realDistDir = path.join(f3App, "f3b-real-dist");
        mkdirSync(realDistDir, { recursive: true });
        writeFileSync(path.join(realDistDir, "Effect.js"), "export const marker = true;\n", "utf8");
        const symMarkerRoot = path.join(f3App, "f3b-symlink-marker");
        const symDistDir = path.join(symMarkerRoot, "dist");
        mkdirSync(symDistDir, { recursive: true });
        writeFileSync(
          path.join(symMarkerRoot, "package.json"),
          JSON.stringify({ name: "effect", version: "4.1.4", type: "module" }),
          "utf8",
        );
        writeFileSync(
          path.join(symMarkerRoot, "index.mjs"),
          'process.stdout.write("SECOND_EFFECT_EXECUTED\\n");\nexport const secondCopy = true;\n',
          "utf8",
        );
        const symEffectJs = path.join(symDistDir, "Effect.js");
        try {
          symlinkSync(path.join(realDistDir, "Effect.js"), symEffectJs, "file");
          linkedPaths.push(symEffectJs);
          out.f3b_symlinkMode = "file-symlink";
        } catch (err) {
          if (
            process.platform === "win32" &&
            err !== null &&
            typeof err === "object" &&
            "code" in err &&
            err.code === "EPERM"
          ) {
            rmSync(symDistDir, { recursive: true, force: true });
            symlinkSync(realDistDir, symDistDir, "junction");
            linkedPaths.push(symDistDir);
            out.f3b_symlinkMode = "win32-dist-junction";
          } else {
            throw err;
          }
        }
        out.f3b_symlinkMarker = runPrePostProbe(
          f3App,
          "f3b-sym",
          "./f3b-symlink-marker/index.mjs",
          hardenUrl,
        );
      }

      return out;
    } finally {
      for (const linked of linkedPaths) {
        try {
          unlinkSync(linked);
        } catch {
          // already removed
        }
      }
    }
  });
