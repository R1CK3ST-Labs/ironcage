import { spawn, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import {
  existsSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ESLint } from "eslint";
import ts from "typescript";
import tseslint from "typescript-eslint";
const rawAiGuard = createRequire(import.meta.url)("eslint-plugin-ai-guard");
const aiGuard = rawAiGuard?.default ?? rawAiGuard;
import {
  AGENT_GLOBAL_NAMES,
  ALLOWED_CAPABILITY_HOST_MODULES,
  ALLOWED_SRC_PACKAGE_IMPORTS,
  ALLOWED_SRC_PACKAGES,
  AUDITED_TEST_HARNESS_FILES,
  AUDITED_TYPE_GUARD_FILES,
  BUILTIN_GLOBAL_NAMES,
  BUILTIN_HOST_GLOBAL_NAMES,
  CAPABILITY_RUNNER_RESTRICTIONS,
  CLASSIFIED_PROPERTY,
  CONSTRUCTOR_PROPERTY,
  FORBIDDEN_EFFECT_IMPORTS,
  HTTP_TRANSPORT_WIRING_FILES,
  hostImportGroups,
  isAllowedSrcPackageSpecifier,
  LEGACY_OBJECT_ACCESSOR_PROPERTIES,
  NODE_BUILTIN_DEFAULT_DENY,
  PROTO_PROPERTY,
  REQUIRED_SRC_SYNTAX_SELECTORS,
  REQUIRED_SYNTAX_SELECTORS,
  SECRET_EXEC_ONLY_HOST_MODULES,
  SYNTAX_AMBIENT_DECLARATIONS,
  SYNTAX_SRC_JAVASCRIPT,
  SYNTAX_TYPE_GUARD_EXEMPT_SELECTORS,
  SYNTAX_TYPE_PREDICATE,
  TS_INDEX_KIND_NUMBER,
  TS_SYMBOL_FLAGS,
  TS_TYPE_FLAGS,
} from "./fence-policy.mjs";
import {
  ALLOWED_SRC_EFFECT_IMPORTS,
  EXPLICIT_INTRINSIC_NAMES,
  LOCKED_GLOBAL_CROWN_JEWELS,
  LOCKED_GLOBAL_DENYLIST,
  LOCKED_HOST_GLOBAL_NAMES,
  UNLOCK_ELIGIBLE_HOST_GLOBALS,
  UNLOCKED_GLOBAL_BINDING_ALLOWLIST,
  VALUE_FREEZE_EXEMPT_GLOBALS,
} from "./fence-constants.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const LOCK_FILES = [
  ".github/CODEOWNERS",
  ".github/dependabot.yml",
  ".github/workflows/ci.yml",
  ".github/workflows/review.yml",
  ".gitleaks.toml",
  ".npmrc",
  "eslint.config.mjs",
  "package.json",
  "package-lock.json",
  "scripts/bootstrap-harden.mjs",
  "scripts/harden-intrinsics.d.mts",
  "scripts/harden-intrinsics.mjs",
  "tests/fence/harden-preload.mjs",
  "scripts/bootstrap-codegen.mjs",
  "scripts/cli-gate.mjs",
  "scripts/cli-init.mjs",
  "scripts/cli-review.mjs",
  "scripts/cli-runtime.d.mts",
  "scripts/cli-runtime.mjs",
  "scripts/effect-containment.d.mts",
  "scripts/effect-containment.mjs",
  "scripts/eslint-worker.mjs",
  "scripts/fence-constants.d.mts",
  "scripts/fence-constants.mjs",
  "scripts/fence-invariants.mjs",
  "scripts/fence-policy.mjs",
  "scripts/ironcage-cli-main.mjs",
  "scripts/ironcage.mjs",
  "scripts/load-checklist.mjs",
  "scripts/verify-fence.mjs",
  "src/security/pii.ts",
  "src/shared/type-guards.ts",
  "tests/fence/dist-eval-preload.mjs",
  "tests/fence/singleton-hostile-probe.mjs",
  "tests/review/cli-harness.d.mts",
  "tests/review/cli-harness.mjs",
  "tsconfig.build.json",
  "tsconfig.json",
  "vitest.config.mjs",
  "scripts/bootstrap-codegen.d.mts",
  "scripts/bootstrap-harden.d.mts",
  "scripts/cli-gate.d.mts",
  "scripts/cli-review.d.mts",
  "scripts/fence-invariants.d.mts",
  "scripts/fence-policy.d.mts",
  "scripts/load-checklist.d.mts",
  "src/capabilities/llm-http.ts",
  "src/capabilities/logger.ts",
  "src/capabilities/reachability.ts",
  "src/capabilities/secret-exec.ts",
  "src/decision/provider.ts",
  "src/review/llm-provider.ts",
  "src/security/audit.ts",
  "src/security/redact.ts",
];

const TOOLCHAIN_LOCK_PACKAGES = [
  "node_modules/eslint",
  "node_modules/typescript-eslint",
  "node_modules/eslint-plugin-ai-guard",
  "node_modules/typescript",
  "node_modules/@eslint/js",
];

const lockFilePath = (repoRoot = root) => path.join(repoRoot, "fence.lock.json");

const hashFile = (relativePath, repoRoot = root) => {
  const content = readFileSync(path.join(repoRoot, relativePath), "utf8").replace(/\r\n/g, "\n");
  return createHash("sha256").update(content, "utf8").digest("hex");
};

export const currentHashes = (repoRoot = root) => {
  const files = {};
  for (const relativePath of LOCK_FILES) {
    files[relativePath] = hashFile(relativePath, repoRoot);
  }
  return files;
};

export const writeLock = (repoRoot = root) => {
  const payload = { algorithm: "sha256", files: currentHashes(repoRoot) };
  writeFileSync(lockFilePath(repoRoot), `${JSON.stringify(payload, null, 2)}\n`);
};

const packageLockProblems = (repoRoot, problems) => {
  let lockJson;
  try {
    lockJson = JSON.parse(readFileSync(path.join(repoRoot, "package-lock.json"), "utf8"));
  } catch {
    problems.push("package-lock.json could not be parsed");
    return;
  }
  const pkgs = lockJson?.packages;
  if (pkgs === null || typeof pkgs !== "object" || Array.isArray(pkgs)) {
    problems.push("package-lock.json packages map is missing");
    return;
  }
  for (const pkgPath of TOOLCHAIN_LOCK_PACKAGES) {
    const entry = pkgs[pkgPath];
    if (entry === null || typeof entry !== "object") {
      problems.push(`package-lock.json is missing toolchain entry ${pkgPath}`);
      continue;
    }
    if (entry.link === true) {
      problems.push(`package-lock.json toolchain entry ${pkgPath} must not be a symlink`);
    }
    if (typeof entry.resolved !== "string" || !entry.resolved.startsWith("https://registry.npmjs.org/")) {
      problems.push(`package-lock.json toolchain entry ${pkgPath} must resolve to registry.npmjs.org`);
    }
    if (typeof entry.integrity !== "string" || !entry.integrity.startsWith("sha512-")) {
      problems.push(`package-lock.json toolchain entry ${pkgPath} must include sha512 integrity`);
    }
  }
};

export const lockProblems = (repoRoot = root) => {
  let raw;
  try {
    raw = readFileSync(lockFilePath(repoRoot), "utf8");
  } catch {
    return ["fence.lock.json is missing"];
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return ["fence.lock.json is not valid JSON"];
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return ["fence.lock.json must be an object"];
  }
  const problems = [];
  if (parsed.algorithm !== "sha256") {
    problems.push("fence.lock.json algorithm must be sha256");
  }
  const recorded = parsed.files;
  if (recorded === null || typeof recorded !== "object" || Array.isArray(recorded)) {
    return [...problems, "fence.lock.json files must be an object"];
  }
  const expected = currentHashes(repoRoot);
  for (const relativePath of LOCK_FILES) {
    if (recorded[relativePath] !== expected[relativePath]) {
      problems.push(`fence lock mismatch for ${relativePath}`);
    }
  }
  for (const key of Object.keys(recorded)) {
    if (!LOCK_FILES.includes(key)) {
      problems.push(`fence.lock.json has unexpected file ${key}`);
    }
  }
  packageLockProblems(repoRoot, problems);
  return problems;
};

let eslintInstance;
let snippetEslintInstance;
const dirtySnippetTargets = new Set();
const newEslint = () =>
  new ESLint({ cwd: root, overrideConfigFile: path.join(root, "eslint.config.mjs"), errorOnUnmatchedPattern: true });
const makeEslint = () => (eslintInstance ??= newEslint());
const makeSnippetEslint = () => (snippetEslintInstance ??= newEslint());

const restoreDirtySnippetTargets = async (skipPath = null) => {
  if (dirtySnippetTargets.size === 0) {
    return;
  }
  const eslint = makeSnippetEslint();
  for (const targetPath of [...dirtySnippetTargets]) {
    if (targetPath === skipPath) {
      continue;
    }
    dirtySnippetTargets.delete(targetPath);
    if (existsSync(targetPath)) {
      await eslint.lintText(readFileSync(targetPath, "utf8"), { filePath: targetPath });
    }
  }
};
const configCache = new Map();
const CODEGEN_FLAG = "--disallow-code-generation-from-strings";
const NEGATED_CODEGEN_FLAG_RE =
  /^--(?:no[-_]?disallow[-_]code[-_]generation[-_]from[-_]strings|disallow[-_]code[-_]generation[-_]from[-_]strings=(?:false|0))$/i;

const isCodegenBlockedByBehavior = () => {
  try {
    const fnCtor = (() => {}).constructor;
    fnCtor("return 1");
    return false;
  } catch (error) {
    return error instanceof EvalError;
  }
};

const hasDisallowedCodegenFlag = () =>
  !NODE_OPTIONS_NEGATED_CHECK() &&
  !process.execArgv.some((arg) => NEGATED_CODEGEN_FLAG_RE.test(arg)) &&
  isCodegenBlockedByBehavior();

function NODE_OPTIONS_NEGATED_CHECK() {
  const opts = process.env.NODE_OPTIONS;
  if (typeof opts !== "string" || opts.trim().length === 0) {
    return false;
  }
  return opts
    .trim()
    .split(/\s+/)
    .some((tok) => NEGATED_CODEGEN_FLAG_RE.test(tok.replace(/^["']|["']$/g, "")));
}

const serializeConfig = (cfg) =>
  cfg === undefined || cfg === null
    ? undefined
    : {
        linterOptions:
          cfg.linterOptions === undefined
            ? undefined
            : {
                noInlineConfig: cfg.linterOptions.noInlineConfig,
                reportUnusedDisableDirectives: cfg.linterOptions.reportUnusedDisableDirectives,
              },
        rules: cfg.rules ?? {},
      };

let workerState = null;
let nextRpcId = 1;

const getEslintWorker = () => {
  if (workerState !== null) {
    return workerState;
  }
  const workerPath = path.join(root, "scripts", "eslint-worker.mjs");
  const child = spawn(process.execPath, [workerPath], {
    cwd: root,
    stdio: ["pipe", "pipe", "inherit"],
    shell: false,
  });
  const pending = new Map();
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  const settleAll = (err) => {
    for (const { reject } of pending.values()) {
      reject(err);
    }
    pending.clear();
    workerState = null;
  };
  rl.on("line", (line) => {
    if (line.length === 0) return;
    const msg = JSON.parse(line);
    const entry = pending.get(msg.id);
    if (entry === undefined) return;
    pending.delete(msg.id);
    if (pending.size === 0) {
      child.stdout.unref();
      child.unref();
    }
    if (msg.ok) {
      entry.resolve(msg.value);
    } else {
      entry.reject(new Error(msg.error));
    }
  });
  child.on("error", (err) => settleAll(err));
  child.on("exit", (code) =>
    settleAll(new Error(`eslint-worker exited with code ${String(code)}`)),
  );
  process.once("exit", () => {
    child.kill();
  });
  child.stdout.unref();
  child.unref();
  workerState = { child, pending };
  return workerState;
};

const callEslintWorker = (op, args = []) =>
  new Promise((resolve, reject) => {
    const state = getEslintWorker();
    const id = nextRpcId++;
    state.pending.set(id, { resolve, reject });
    state.child.ref();
    state.child.stdout.ref();
    state.child.stdin.write(`${JSON.stringify({ id, op, args })}\n`);
  });

const cachedConfig = async (filename) => {
  const absolute = path.resolve(root, filename);
  const cached = configCache.get(absolute);
  if (cached !== undefined) {
    return cached;
  }
  const config = hasDisallowedCodegenFlag()
    ? await callEslintWorker("calculateFileConfig", [filename])
    : serializeConfig(await makeEslint().calculateConfigForFile(absolute));
  if (config !== undefined) {
    configCache.set(absolute, config);
  }
  return config;
};

export const calculateFileConfig = async (filename) => cachedConfig(filename);

const severityOf = (ruleValue) => {
  if (ruleValue === undefined || ruleValue === 0 || ruleValue === "off") return "off";
  const level = Array.isArray(ruleValue) ? ruleValue[0] : ruleValue;
  if (level === 2 || level === "error") return "error";
  if (level === 1 || level === "warn") return "warn";
  return "off";
};

const ruleOptions = (ruleValue) => (Array.isArray(ruleValue) ? ruleValue.slice(1) : []);

const namedOptions = (ruleValue, field) => {
  const names = [];
  for (const option of ruleOptions(ruleValue)) {
    if (option !== null && typeof option === "object" && typeof option[field] === "string") {
      names.push(option[field]);
    }
  }
  return names;
};

const walkSourceTree = (dir, repoRoot, problems) => {
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    const relativePath = path.relative(repoRoot, fullPath).replaceAll("\\", "/");
    if (entry.isSymbolicLink()) {
      problems.push(`src/ may not contain symbolic links: ${relativePath}`);
      continue;
    }
    if (entry.isDirectory()) {
      walkSourceTree(fullPath, repoRoot, problems);
      continue;
    }
    const allowed =
      entry.isFile() &&
      (entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) &&
      !/\.d\./i.test(entry.name);
    if (!allowed) {
      problems.push(`src/ may contain only .ts and .tsx source files: ${relativePath}`);
    }
  }
};

const EXACT_CAPABILITY_FILES = ["llm-http.ts", "logger.ts", "reachability.ts", "secret-exec.ts"];
const SKIP_WALK_DIRS = new Set([".git", "node_modules", "dist", "coverage"]);

const walkRepoTree = (dir, repoRoot, problems) => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const fullPath = path.join(dir, entry.name);
    const rel = path.relative(repoRoot, fullPath).replaceAll("\\", "/");
    if (entry.isDirectory()) {
      if (!SKIP_WALK_DIRS.has(entry.name)) walkRepoTree(fullPath, repoRoot, problems);
    } else if (entry.isFile()) {
      if (/^eslint\.config\./i.test(entry.name) && rel !== "eslint.config.mjs") {
        problems.push(`stray ESLint config outside root eslint.config.mjs: ${rel}`);
      }
      if ((rel.startsWith("scripts/") || rel.startsWith("tests/")) && /\.d\.[cm]?ts$/i.test(entry.name) && !LOCK_FILES.includes(rel)) {
        problems.push(`unlisted declaration file outside LOCK_FILES: ${rel}`);
      }
    }
  }
};

export const sourceTreeProblems = (repoRoot = root) => {
  const srcDir = path.join(repoRoot, "src");
  if (!existsSync(srcDir)) return ["src/ directory is missing"];
  const problems = [];
  walkSourceTree(srcDir, repoRoot, problems);
  walkRepoTree(repoRoot, repoRoot, problems);
  const capsDir = path.join(srcDir, "capabilities");
  if (existsSync(capsDir)) {
    const seen = new Set();
    for (const entry of readdirSync(capsDir, { withFileTypes: true })) {
      if (entry.isSymbolicLink() || !entry.isFile() || !EXACT_CAPABILITY_FILES.includes(entry.name)) {
        problems.push(`src/capabilities/ contains unlisted entry: src/capabilities/${entry.name}`);
      } else seen.add(entry.name);
    }
    for (const req of EXACT_CAPABILITY_FILES) {
      if (!seen.has(req)) problems.push(`src/capabilities/ is missing required file: src/capabilities/${req}`);
    }
  } else if (repoRoot === root) problems.push("src/capabilities/ directory is missing");
  const wfDir = path.join(repoRoot, ".github", "workflows");
  if (existsSync(wfDir)) {
    for (const entry of readdirSync(wfDir, { withFileTypes: true })) {
      const rel = `.github/workflows/${entry.name}`;
      if (entry.isSymbolicLink() || !entry.isFile() || !LOCK_FILES.includes(rel)) {
        problems.push(`.github/workflows/ contains unlisted entry: ${rel}`);
      }
    }
  } else if (repoRoot === root) problems.push(".github/workflows/ directory is missing");
  return problems;
};

const toHits = (messages) =>
  messages.map((message) => ({ ruleId: message.ruleId ?? null, message: message.message }));

const requireConfig = async (relativePath) => (await cachedConfig(relativePath)) ?? undefined;

const uniqueProbeRelative = (normalized) => {
  const id = randomUUID();
  const declMatch = /(\.d\.[^/]+)$/i.exec(normalized);
  if (declMatch !== null) {
    const idx = declMatch.index;
    return `${normalized.slice(0, idx)}-${id}${normalized.slice(idx)}`;
  }
  const ext = path.posix.extname(normalized);
  const stem = ext.length > 0 ? normalized.slice(0, -ext.length) : normalized;
  return `${stem}-${id}${ext}`;
};

const isThenable = (value) =>
  value !== null &&
  (typeof value === "object" || typeof value === "function") &&
  typeof value.then === "function";

const prepareTemporaryTarget = (filename, options = {}) => {
  const baseRoot = options.rootDir ?? root;
  const unique = options.unique ?? true;
  const requestedAbsolute = path.resolve(baseRoot, filename);
  const requestedRelative = path.relative(baseRoot, requestedAbsolute);
  if (requestedRelative.startsWith("..") || path.isAbsolute(requestedRelative)) {
    throw new Error(`probe path escapes the repository: ${filename}`);
  }
  if (existsSync(requestedAbsolute)) {
    throw new Error(`refusing to overwrite existing file: ${filename}`);
  }
  const normalized = requestedRelative.replaceAll("\\", "/");
  const createdRelative = unique ? uniqueProbeRelative(normalized) : normalized;
  const targetAbsolute = path.resolve(baseRoot, createdRelative);
  return { createdRelative, targetAbsolute };
};

export const withTemporarySourceFile = (filename, code, fn, options = {}) => {
  const { createdRelative, targetAbsolute } = prepareTemporaryTarget(filename, options);
  writeFileSync(targetAbsolute, code, { flag: "wx" });
  try {
    const result = fn(createdRelative);
    if (isThenable(result)) {
      throw new Error(
        "withTemporarySourceFile callback returned a Promise; use withTemporarySourceFileAsync",
      );
    }
    return result;
  } finally {
    unlinkSync(targetAbsolute);
  }
};

export const withTemporarySourceFileAsync = async (filename, code, fn, options = {}) => {
  const { createdRelative, targetAbsolute } = prepareTemporaryTarget(filename, options);
  writeFileSync(targetAbsolute, code, { flag: "wx" });
  try {
    return await fn(createdRelative);
  } finally {
    unlinkSync(targetAbsolute);
  }
};

const lintOnDisk = async (filename, code, eslint = makeEslint()) => {
  const absolute = path.resolve(root, filename);
  const relative = path.relative(root, absolute);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return [{ ruleId: null, message: `probe path escapes the repository: ${filename}` }];
  }
  if (/\.[cm]?jsx?$/i.test(filename)) {
    const results = await eslint.lintText(code, { filePath: absolute });
    return results.flatMap((result) => toHits(result.messages));
  }
  return withTemporarySourceFileAsync(filename, code, async (createdRelPath) => {
    const results = await eslint.lintFiles([path.resolve(root, createdRelPath)]);
    return results.flatMap((result) => toHits(result.messages));
  });
};

const SPECIAL_SRC_FILES = new Set([
  "logger.ts",
  "llm-http.ts",
  "secret-exec.ts",
  "type-guards.ts",
  "provider.ts",
  "llm-provider.ts",
]);

const findDirTsTarget = (dir, normalized) => {
  if (!existsSync(dir)) return undefined;
  const skipLogger = normalized.startsWith("src/capabilities/");
  const match = readdirSync(dir, { withFileTypes: true })
    .filter(
      (d) =>
        d.isFile() &&
        d.name.endsWith(".ts") &&
        !d.name.endsWith(".d.ts") &&
        !(SPECIAL_SRC_FILES.has(d.name) && (d.name !== "logger.ts" || skipLogger)),
    )
    .map((d) => d.name)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))[0];
  return match === undefined ? undefined : path.join(dir, match);
};

const resolveLintTextTarget = (absolute, normalized) => {
  if (existsSync(absolute)) return absolute;
  if (/\.[cm]?jsx?$/i.test(normalized)) return absolute;
  if (!normalized.endsWith(".ts")) return absolute;
  if (!normalized.startsWith("src/") && !normalized.startsWith("tests/")) return absolute;
  const sibling = findDirTsTarget(path.dirname(absolute), normalized);
  if (sibling !== undefined) return sibling;
  if (normalized.startsWith("src/capabilities/")) return path.resolve(root, "src/capabilities/reachability.ts");
  if (normalized.startsWith("tests/")) return path.resolve(root, "tests/fence/rules.test.ts");
  return path.resolve(root, "src/example.ts");
};

export const lintSnippet = async (filename, code) => {
  if (hasDisallowedCodegenFlag()) {
    return callEslintWorker("lintSnippet", [filename, code]);
  }
  const absolute = path.resolve(root, filename);
  const relative = path.relative(root, absolute);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return [{ ruleId: null, message: `probe path escapes the repository: ${filename}` }];
  }
  const normalized = relative.replaceAll("\\", "/");
  if (!existsSync(absolute) && normalized.startsWith("src/") && normalized.endsWith(".tsx")) {
    return lintOnDisk(filename, code, makeSnippetEslint());
  }
  const targetPath = resolveLintTextTarget(absolute, normalized);
  await restoreDirtySnippetTargets(targetPath);
  const results = await makeSnippetEslint().lintText(code, { filePath: targetPath });
  if (existsSync(targetPath) && TS_SOURCE_EXT_RE.test(targetPath)) {
    dirtySnippetTargets.add(targetPath);
  }
  return results.flatMap((result) => toHits(result.messages));
};

export const lintTemporarySource = async (filename, code) => {
  if (hasDisallowedCodegenFlag()) {
    return callEslintWorker("lintTemporarySource", [filename, code]);
  }
  await restoreDirtySnippetTargets();
  return lintOnDisk(filename, code);
};

export const lintExisting = async (filename) => {
  if (hasDisallowedCodegenFlag()) {
    return callEslintWorker("lintExisting", [filename]);
  }
  await restoreDirtySnippetTargets();
  const absolute = path.resolve(root, filename);
  const relative = path.relative(root, absolute);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return [{ ruleId: null, message: `path escapes the repository: ${filename}` }];
  }
  const results = await makeEslint().lintFiles([absolute]);
  return results.flatMap((result) => toHits(result.messages));
};

export const lintProject = async () => {
  if (hasDisallowedCodegenFlag()) {
    return callEslintWorker("lintProject", []);
  }
  await restoreDirtySnippetTargets();
  const eslint = makeEslint();
  const results = await eslint.lintFiles([
    "src/**/*.{ts,tsx,mts,cts,js,mjs,cjs,jsx}",
    "tests/**/*.{ts,tsx,mts,cts,js,mjs,cjs,jsx}",
    "eslint.config.mjs",
    "scripts/**/*.mjs",
    "vitest.config.mjs",
  ]);
  return results.map((result) => ({
    filePath: result.filePath,
    errorCount: result.errorCount,
    warningCount: result.warningCount,
    messages: toHits(result.messages),
  }));
};

const RUNNER_NAME_RE = /(?:Live$|^make[A-Z].*Live$|^(?:execute|run|probe)(?:[A-Z_]|$))/;

const readValueExports = (filePath) => {
  const source = readFileSync(filePath, "utf8");
  const { ast } = tseslint.parser.parseForESLint(source, { sourceType: "module" });
  const exportsSet = new Set();
  for (const stmt of ast.body) {
    if (stmt.type !== "ExportNamedDeclaration" || stmt.exportKind === "type") {
      continue;
    }
    const decl = stmt.declaration;
    if (decl?.type === "VariableDeclaration") {
      for (const item of decl.declarations) {
        if (item.id?.type === "Identifier") exportsSet.add(item.id.name);
      }
    } else if (
      (decl?.type === "FunctionDeclaration" || decl?.type === "ClassDeclaration" || decl?.type === "TSEnumDeclaration") &&
      decl.id?.name
    ) {
      exportsSet.add(decl.id.name);
    }
    for (const spec of stmt.specifiers ?? []) {
      if (spec.exportKind !== "type" && spec.exported?.type === "Identifier") {
        exportsSet.add(spec.exported.name);
      }
    }
  }
  return exportsSet;
};

export const capabilityExportProblems = (
  restrictions = CAPABILITY_RUNNER_RESTRICTIONS,
  repoRoot = root,
) => {
  const problems = [];
  for (const entry of restrictions) {
    const filePath = path.join(repoRoot, `${entry.modulePath}.ts`);
    if (!existsSync(filePath)) {
      problems.push(`capability module missing for ${entry.modulePath}.ts`);
      continue;
    }
    const valueExports = readValueExports(filePath);
    const facade = Array.isArray(entry.auditedFacadeExports) ? entry.auditedFacadeExports : [];
    const expectedFacade =
      entry.modulePath === "src/capabilities/llm-http"
        ? ["executeAuthorizedHttp"]
        : entry.modulePath === "src/review/llm-provider"
          ? ["completeReview"]
          : entry.modulePath === "src/decision/provider"
            ? ["executeDecision"]
            : [];
    if (facade.length !== expectedFacade.length || !expectedFacade.every((n) => facade.includes(n))) {
      problems.push(`${entry.modulePath} auditedFacadeExports widened beyond ${expectedFacade.join(", ")}`);
    }
    for (const banned of [...entry.importNames, ...facade]) {
      if (!valueExports.has(banned)) {
        problems.push(`${entry.modulePath}.ts does not export ${banned} listed in CAPABILITY_RUNNER_RESTRICTIONS`);
      }
    }
    for (const exported of valueExports) {
      if (RUNNER_NAME_RE.test(exported) && !entry.importNames.includes(exported) && !facade.includes(exported)) {
        problems.push(`${entry.modulePath}.ts exports unlisted runner ${exported}`);
      }
    }
  }
  return problems;
};

const pushMissing = (problems, label, actual, required) => {
  for (const item of required) {
    if (!actual.includes(item)) {
      problems.push(`${label} is missing ${item}`);
    }
  }
};

const checkNamedImportsOption = (label, mb, problems) => {
  const pkgImports = mb?.allowedPackageImports;
  const eff = Array.isArray(pkgImports?.effect) ? pkgImports.effect : [];
  const zodList = Array.isArray(pkgImports?.zod) ? pkgImports.zod : [];
  const reqEff = ALLOWED_SRC_PACKAGE_IMPORTS.effect;
  const reqZod = ALLOWED_SRC_PACKAGE_IMPORTS.zod;
  if (
    eff.length !== reqEff.length ||
    !reqEff.every((n) => eff.includes(n)) ||
    zodList.length !== reqZod.length ||
    !reqZod.every((n) => zodList.includes(n))
  ) {
    problems.push(`${label} fence/module-boundary allowedPackageImports are invalid or widened`);
  }
};

const checkImportPolicy = (label, rules, allowedImports, expectedAllowHttpLive, problems) => {
  const importPatterns = ruleOptions(rules["no-restricted-imports"]).flatMap((opt) =>
    opt !== null && typeof opt === "object" && Array.isArray(opt.patterns) ? opt.patterns : [],
  );
  const importGroups = new Set();
  for (const pattern of importPatterns) {
    if (pattern !== null && typeof pattern === "object" && Array.isArray(pattern.group)) {
      for (const entry of pattern.group) {
        if (typeof entry === "string") importGroups.add(entry);
      }
    }
  }
  for (const group of [...hostImportGroups, ...NODE_BUILTIN_DEFAULT_DENY]) {
    if (!importGroups.has(group)) problems.push(`${label} host import ban is missing ${group}`);
  }
  for (const restriction of CAPABILITY_RUNNER_RESTRICTIONS) {
    const expectedRestricted = restriction.importNames.filter((name) => !allowedImports.includes(name));
    if (expectedRestricted.length === 0) {
      continue;
    }
    const match = importPatterns.find((p) => p !== null && typeof p === "object" && p.regex === restriction.regex);
    if (match === undefined) {
      problems.push(`${label} capability import ban is missing pattern ${restriction.regex}`);
      continue;
    }
    const restricted = Array.isArray(match.importNames) ? match.importNames : [];
    for (const name of expectedRestricted) {
      if (!restricted.includes(name)) {
        problems.push(`${label} capability import ban for ${restriction.regex} is missing ${name}`);
      }
    }
  }
  if (!allowedImports.includes("makeDecisionLayer")) {
    const decisionBarrel = importPatterns.find(
      (p) => p !== null && typeof p === "object" && p.regex === "(^|/)decision(/index)?(\\.[cm]?[jt]sx?)?$",
    );
    if (
      decisionBarrel === undefined ||
      !Array.isArray(decisionBarrel.importNames) ||
      !decisionBarrel.importNames.includes("makeDecisionLayer")
    ) {
      problems.push(`${label} capability import ban is missing makeDecisionLayer barrel restriction`);
    }
  }
  if (severityOf(rules["fence/module-boundary"]) !== "error") {
    problems.push(`${label} must enable fence/module-boundary allowlist`);
    return;
  }
  const mb = ruleOptions(rules["fence/module-boundary"])[0];
  const pkgs = Array.isArray(mb?.allowedPackages) ? mb.allowedPackages : [];
  if (
    mb?.mode !== "src-allowlist" ||
    pkgs.length !== ALLOWED_SRC_PACKAGES.length ||
    !ALLOWED_SRC_PACKAGES.every((p) => pkgs.includes(p)) ||
    !pkgs.every((p) => ALLOWED_SRC_PACKAGES.includes(p)) ||
    Boolean(mb?.allowHttpTransportLiveImport) !== expectedAllowHttpLive ||
    mb?.forbidHttpTransportLiveReexport !== true
  ) {
    problems.push(`${label} fence/module-boundary allowlist options are invalid or widened`);
  }
  checkNamedImportsOption(label, mb, problems);
};

const checkTsAgentRules = (label, config, { allowPredicate = false, allowHttpLive = false, allowDecisionLayer = false } = {}, problems) => {
  if (config.linterOptions?.noInlineConfig !== true) problems.push(`${label} must set linterOptions.noInlineConfig`);
  const unused = config.linterOptions?.reportUnusedDisableDirectives;
  if (unused !== "error" && unused !== 2) problems.push(`${label} must report unused disable directives as errors`);
  const rules = config.rules ?? {};
  const required = [
    "no-console", "no-eval", "no-new-func",
    "@typescript-eslint/no-explicit-any", "@typescript-eslint/no-unsafe-argument",
    "@typescript-eslint/no-unsafe-assignment", "@typescript-eslint/no-unsafe-call",
    "@typescript-eslint/no-unsafe-member-access", "@typescript-eslint/no-unsafe-return",
    "@typescript-eslint/consistent-type-assertions", "@typescript-eslint/ban-ts-comment",
    "@typescript-eslint/no-require-imports", "@typescript-eslint/no-implied-eval",
    "@typescript-eslint/restrict-template-expressions", "@typescript-eslint/method-signature-style",
    "no-restricted-syntax", "no-restricted-globals", "no-restricted-imports",
    "no-restricted-properties", "no-warning-comments",
    ...Object.keys(aiGuard.configs.strict.rules),
  ];
  for (const id of required) {
    if (severityOf(rules[id]) !== "error") problems.push(`${label} must error on ${id}`);
  }
  const bansAssertions = ruleOptions(rules["@typescript-eslint/consistent-type-assertions"]).some(
    (o) => o !== null && typeof o === "object" && o.assertionStyle === "never",
  );
  if (!bansAssertions) problems.push(`${label} must set consistent-type-assertions to never`);
  if (!ruleOptions(rules["@typescript-eslint/method-signature-style"]).includes("property")) {
    problems.push(`${label} must set @typescript-eslint/method-signature-style to property`);
  }
  pushMissing(problems, `${label} restricted globals`, namedOptions(rules["no-restricted-globals"], "name"), [...AGENT_GLOBAL_NAMES, "Buffer"]);
  const expectedSelectors = allowPredicate
    ? REQUIRED_SRC_SYNTAX_SELECTORS.filter((s) => !SYNTAX_TYPE_GUARD_EXEMPT_SELECTORS.includes(s))
    : REQUIRED_SRC_SYNTAX_SELECTORS;
  pushMissing(problems, `${label} syntax selectors`, namedOptions(rules["no-restricted-syntax"], "selector"), expectedSelectors);
  const props = namedOptions(rules["no-restricted-properties"], "property");
  pushMissing(problems, `${label} restricted properties`, props, [
    CLASSIFIED_PROPERTY,
    CONSTRUCTOR_PROPERTY,
    PROTO_PROPERTY,
    ...LEGACY_OBJECT_ACCESSOR_PROPERTIES,
  ]);
  if (severityOf(rules["fence/no-dynamic-computed-key"]) !== "error") {
    problems.push(`${label} must error on fence/no-dynamic-computed-key`);
  }
  if (severityOf(rules["fence/no-builtin-mutation"]) !== "error") {
    problems.push(`${label} must error on fence/no-builtin-mutation`);
  }
  if (severityOf(rules["fence/no-effect-escape"]) !== "error") {
    problems.push(`${label} must error on fence/no-effect-escape`);
  }
  if (severityOf(rules["fence/no-imported-member-mutation"]) !== "error") {
    problems.push(`${label} must error on fence/no-imported-member-mutation`);
  }
  if (severityOf(rules["fence/no-regexp-legacy-statics"]) !== "error") {
    problems.push(`${label} must error on fence/no-regexp-legacy-statics`);
  }
  const allowedImports = [
    ...(allowHttpLive ? ["HttpTransportLive"] : []),
    ...(allowDecisionLayer ? ["makeDecisionLayer"] : []),
  ];
  checkImportPolicy(label, rules, allowedImports, allowHttpLive, problems);
};

const checkLoggerConfig = (logger, problems) => {
  const rules = logger.rules ?? {};
  if (severityOf(rules["no-console"]) !== "off") problems.push("logger.ts must stay exempt from no-console");
  const globals = namedOptions(rules["no-restricted-globals"], "name");
  if (globals.includes("console")) problems.push("logger.ts must not ban console");
  if (!globals.includes("process") || !globals.includes("globalThis")) problems.push("logger.ts must still ban process and globalThis");
  pushMissing(problems, "logger syntax selectors", namedOptions(rules["no-restricted-syntax"], "selector"), SYNTAX_AMBIENT_DECLARATIONS);
  if (severityOf(rules["no-restricted-imports"]) !== "off") problems.push("src/capabilities/ must stay exempt from host import ban");
};

const checkCapabilityConfig = (cap, problems) => {
  const rules = cap.rules ?? {};
  if (severityOf(rules["no-console"]) !== "error") problems.push("capabilities other than logger.ts must ban console");
  const globals = namedOptions(rules["no-restricted-globals"], "name");
  if (!globals.includes("console") || !globals.includes("process") || !globals.includes("globalThis")) {
    problems.push("capabilities other than logger.ts must ban console, process, and globalThis");
  }
  if (globals.includes("Buffer")) {
    problems.push("src/capabilities/ must not ban Buffer");
  }
  pushMissing(problems, "capability syntax selectors", namedOptions(rules["no-restricted-syntax"], "selector"), REQUIRED_SRC_SYNTAX_SELECTORS);
  if (severityOf(rules["no-restricted-imports"]) !== "off") problems.push("src/capabilities/ must stay exempt from host import ban");
  if (severityOf(rules["fence/no-dynamic-computed-key"]) !== "error") {
    problems.push("src/capabilities/ must error on fence/no-dynamic-computed-key");
  }
  if (severityOf(rules["fence/no-builtin-mutation"]) !== "error") {
    problems.push("src/capabilities/ must error on fence/no-builtin-mutation");
  }
  if (severityOf(rules["fence/no-effect-escape"]) !== "error") {
    problems.push("src/capabilities/ must error on fence/no-effect-escape");
  }
  if (severityOf(rules["fence/no-imported-member-mutation"]) !== "error") {
    problems.push("src/capabilities/ must error on fence/no-imported-member-mutation");
  }
  if (severityOf(rules["fence/no-regexp-legacy-statics"]) !== "error") {
    problems.push("src/capabilities/ must error on fence/no-regexp-legacy-statics");
  }
  if (severityOf(rules["fence/module-boundary"]) !== "error") {
    problems.push("src/capabilities/ must enable fence/module-boundary");
  } else {
    const mb = ruleOptions(rules["fence/module-boundary"])[0];
    if (mb?.mode !== "capabilities-allowlist") {
      problems.push("src/capabilities/ fence/module-boundary mode must be capabilities-allowlist");
    }
    checkNamedImportsOption("src/capabilities/other.ts", mb, problems);
  }
};

const checkPiiConfig = (pii, problems) => {
  const rules = pii.rules ?? {};
  if (severityOf(rules["no-restricted-properties"]) !== "error") problems.push("pii.ts must enforce no-restricted-properties");
  pushMissing(
    problems,
    "pii.ts restricted properties",
    namedOptions(rules["no-restricted-properties"], "property"),
    [CLASSIFIED_PROPERTY, CONSTRUCTOR_PROPERTY, PROTO_PROPERTY, ...LEGACY_OBJECT_ACCESSOR_PROPERTIES],
  );
  if (severityOf(rules["fence/no-dynamic-computed-key"]) !== "error") {
    problems.push("pii.ts must error on fence/no-dynamic-computed-key");
  }
  if (severityOf(rules["fence/no-builtin-mutation"]) !== "error") {
    problems.push("pii.ts must error on fence/no-builtin-mutation");
  }
  if (severityOf(rules["fence/no-effect-escape"]) !== "error") {
    problems.push("pii.ts must error on fence/no-effect-escape");
  }
  if (severityOf(rules["fence/no-imported-member-mutation"]) !== "error") {
    problems.push("pii.ts must error on fence/no-imported-member-mutation");
  }
  if (severityOf(rules["fence/no-regexp-legacy-statics"]) !== "error") {
    problems.push("pii.ts must error on fence/no-regexp-legacy-statics");
  }
};

const checkConfigFile = (cfg, problems) => {
  const rules = cfg.rules ?? {};
  if (severityOf(rules["no-eval"]) !== "error" || severityOf(rules["no-console"]) !== "error") {
    problems.push("eslint.config.mjs must ban eval and console");
  }
  if (!namedOptions(rules["no-restricted-syntax"], "selector").includes("ImportExpression")) {
    problems.push("eslint.config.mjs must ban dynamic import()");
  }
  if (cfg.linterOptions?.noInlineConfig !== true) problems.push("eslint.config.mjs must disable inline config");
};

const checkSrcJsConfig = (srcJs, problems) => {
  const rules = srcJs.rules ?? {};
  if (srcJs.linterOptions?.noInlineConfig !== true) problems.push("src/__fence_probe__.mjs must set linterOptions.noInlineConfig");
  for (const id of ["no-console", "no-eval", "no-new-func", "no-implied-eval", "no-restricted-syntax", "no-restricted-globals", "no-restricted-imports", "no-restricted-properties"]) {
    if (severityOf(rules[id]) !== "error") problems.push(`src/__fence_probe__.mjs must error on ${id}`);
  }
  pushMissing(problems, "src/__fence_probe__.mjs globals", namedOptions(rules["no-restricted-globals"], "name"), [...AGENT_GLOBAL_NAMES, "Buffer"]);
  pushMissing(
    problems,
    "src/__fence_probe__.mjs syntax selectors",
    namedOptions(rules["no-restricted-syntax"], "selector"),
    [SYNTAX_SRC_JAVASCRIPT, ...REQUIRED_SRC_SYNTAX_SELECTORS.filter((s) => s !== SYNTAX_TYPE_PREDICATE)],
  );
  pushMissing(
    problems,
    "src/__fence_probe__.mjs properties",
    namedOptions(rules["no-restricted-properties"], "property"),
    [CLASSIFIED_PROPERTY, CONSTRUCTOR_PROPERTY, PROTO_PROPERTY, ...LEGACY_OBJECT_ACCESSOR_PROPERTIES],
  );
  if (severityOf(rules["fence/no-dynamic-computed-key"]) !== "error") {
    problems.push("src/__fence_probe__.mjs must error on fence/no-dynamic-computed-key");
  }
  if (severityOf(rules["fence/no-builtin-mutation"]) !== "error") {
    problems.push("src/__fence_probe__.mjs must error on fence/no-builtin-mutation");
  }
  if (severityOf(rules["fence/no-effect-escape"]) !== "error") {
    problems.push("src/__fence_probe__.mjs must error on fence/no-effect-escape");
  }
  if (severityOf(rules["fence/no-imported-member-mutation"]) !== "error") {
    problems.push("src/__fence_probe__.mjs must error on fence/no-imported-member-mutation");
  }
  if (severityOf(rules["fence/no-regexp-legacy-statics"]) !== "error") {
    problems.push("src/__fence_probe__.mjs must error on fence/no-regexp-legacy-statics");
  }
  checkImportPolicy("src/__fence_probe__.mjs", rules, [], false, problems);
};

const checkTestProbeConfig = (label, cfg, problems) => {
  const rules = cfg.rules ?? {};
  for (const id of ["no-eval", "no-new-func", "no-console", "no-restricted-globals", "no-restricted-properties", "no-restricted-syntax", "no-restricted-imports"]) {
    if (severityOf(rules[id]) !== "error") problems.push(`${label} must error on ${id}`);
  }
  pushMissing(problems, `${label} syntax selectors`, namedOptions(rules["no-restricted-syntax"], "selector"), REQUIRED_SYNTAX_SELECTORS);
  pushMissing(
    problems,
    `${label} properties`,
    namedOptions(rules["no-restricted-properties"], "property"),
    [CLASSIFIED_PROPERTY, CONSTRUCTOR_PROPERTY, PROTO_PROPERTY, ...LEGACY_OBJECT_ACCESSOR_PROPERTIES],
  );
  const groups = new Set(
    ruleOptions(rules["no-restricted-imports"]).flatMap((opt) =>
      (Array.isArray(opt?.patterns) ? opt.patterns : []).flatMap((p) => (Array.isArray(p?.group) ? p.group : [])),
    ),
  );
  for (const g of hostImportGroups) {
    if (!groups.has(g)) problems.push(`${label} host import ban is missing ${g}`);
  }
};

const EXACT_WIRING = ["src/decision/provider.ts", "src/review/llm-provider.ts"];
const EXACT_TYPE_GUARDS = ["src/shared/type-guards.ts"];
const EXACT_TEST_HARNESS = ["tests/review/cli-harness.mjs"];
const EXACT_REVIEWED_PACKAGES = ["effect", "zod"];
const EXACT_CAPABILITY_HOST_MODULES = ["node:dns", "node:http", "node:https", "node:net"];
const EXACT_SECRET_EXEC_ONLY_HOST_MODULES = ["node:child_process"];
const EXACT_EFFECT_ALLOWLIST = ["Cause", "Context", "Data", "Effect", "Layer", "Option", "Schema", "SchemaGetter"];

const literalString = (node) =>
  node !== null && node !== undefined && node.type === "Literal" && typeof node.value === "string"
    ? node.value
    : null;

const walkAstNodes = (node, visit) => {
  if (node === null || node === undefined || typeof node !== "object") {
    return;
  }
  visit(node);
  for (const [key, value] of Object.entries(node)) {
    if (key === "parent") continue;
    if (Array.isArray(value)) {
      for (const child of value) walkAstNodes(child, visit);
    } else if (value !== null && typeof value === "object") {
      walkAstNodes(value, visit);
    }
  }
};

const TS_SOURCE_EXT_RE = /\.(?:ts|tsx|mts|cts)$/i;

const walkTsFiles = (dir, out, problems = [], repoRoot = root) => {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      const rel = path.relative(repoRoot, full).replaceAll("\\", "/");
      problems.push(`src/ may not contain symbolic links: ${rel}`);
      continue;
    }
    if (entry.isDirectory()) {
      walkTsFiles(full, out, problems, repoRoot);
    } else if (entry.isFile() && TS_SOURCE_EXT_RE.test(entry.name)) {
      out.push(full);
    }
  }
};

const inspectSrcPackageUsage = (filePath, rel, allowedPackages, isCapabilities, problems) => {
  const source = readFileSync(filePath, "utf8");
  const { ast } = tseslint.parser.parseForESLint(source, { filePath, sourceType: "module" });
  const allowEnvProfile =
    rel === "src/capabilities/secret-exec.ts" || rel === "src/review/credentials.ts";
  walkAstNodes(ast, (node) => {
    if (
      !allowEnvProfile &&
      ((node.type === "Identifier" && node.name === "envProfile") ||
        (node.type === "Literal" && node.value === "envProfile") ||
        (node.type === "TemplateLiteral" &&
          node.expressions.length === 0 &&
          node.quasis?.[0]?.value?.cooked === "envProfile"))
    ) {
      problems.push(
        `${rel} references restricted envProfile outside src/capabilities/secret-exec.ts and src/review/credentials.ts`,
      );
    }
    if (node.type === "TSImportEqualsDeclaration") {
      if (node.moduleReference?.type === "TSExternalModuleReference") {
        const extSpec = literalString(node.moduleReference.expression);
        problems.push(`${rel} uses import = require('${extSpec ?? "<dynamic>"}')`);
      } else {
        problems.push(`${rel} uses TypeScript import-equals alias`);
      }
      return;
    }
    let spec = null;
    if (
      (node.type === "ImportDeclaration" ||
        node.type === "ExportNamedDeclaration" ||
        node.type === "ExportAllDeclaration" ||
        node.type === "ImportExpression") &&
      node.source !== null &&
      node.source !== undefined
    ) {
      spec = literalString(node.source);
    } else if (node.type === "TSImportType") {
      const target = node.source ?? node.argument;
      spec =
        target?.type === "TSLiteralType"
          ? literalString(target.literal)
          : literalString(target);
    }
    if (spec === null || spec.includes("\\")) {
      return;
    }
    if (spec.startsWith(".")) {
      if (rel !== "src/security/pii.ts") {
        const resolved = path.posix
          .normalize(path.posix.join(path.posix.dirname(rel), spec))
          .replace(/\.[cm]?[jt]sx?$/i, "");
        if (resolved === "src/shared/type-guards") {
          if (node.type === "ExportAllDeclaration") {
            problems.push(
              `${rel} may not re-export registerClassifiedBrandCheck via export * from src/shared/type-guards`,
            );
          } else if (node.type === "ImportDeclaration") {
            for (const item of node.specifiers ?? []) {
              if (item.type === "ImportNamespaceSpecifier") {
                problems.push(
                  `${rel} may not namespace-import src/shared/type-guards (exposes registerClassifiedBrandCheck)`,
                );
              } else if (
                item.type === "ImportSpecifier" &&
                (item.imported?.type === "Identifier"
                  ? item.imported.name
                  : literalString(item.imported)) === "registerClassifiedBrandCheck"
              ) {
                problems.push(
                  `${rel} may not import registerClassifiedBrandCheck outside src/security/pii.ts`,
                );
              }
            }
          } else if (node.type === "ExportNamedDeclaration") {
            for (const item of node.specifiers ?? []) {
              const localName =
                item.local?.type === "Identifier" ? item.local.name : literalString(item.local);
              if (localName === "registerClassifiedBrandCheck") {
                problems.push(
                  `${rel} may not re-export registerClassifiedBrandCheck outside src/security/pii.ts`,
                );
              }
            }
          }
        }
      }
      return;
    }
    if (isCapabilities) {
      const isReviewedPkg =
        isAllowedSrcPackageSpecifier(spec, allowedPackages) &&
        EXACT_REVIEWED_PACKAGES.includes(spec);
      if (!isReviewedPkg) {
        if (
          !spec.startsWith("node:") ||
          spec.includes("/") ||
          spec.includes("\\") ||
          spec.includes("..")
        ) {
          problems.push(`${rel} imports disallowed capability host/package specifier '${spec}'`);
          return;
        }
        const allowedHost =
          EXACT_CAPABILITY_HOST_MODULES.includes(spec) ||
          (EXACT_SECRET_EXEC_ONLY_HOST_MODULES.includes(spec) &&
            rel === "src/capabilities/secret-exec.ts");
        if (!allowedHost) {
          problems.push(`${rel} imports unallowlisted Node host module '${spec}'`);
          return;
        }
        if (node.type !== "ImportDeclaration") {
          problems.push(`${rel} must import host module '${spec}' via a static ImportDeclaration`);
          return;
        }
        const specifiers = node.specifiers ?? [];
        if (specifiers.length === 0) {
          problems.push(`${rel} side-effect imports host module '${spec}'`);
          return;
        }
        for (const item of specifiers) {
          if (item.type !== "ImportSpecifier") {
            problems.push(`${rel} uses namespace or default import of host module '${spec}'`);
          }
        }
        if (spec === "node:http") {
          const isTypeOnly =
            node.importKind === "type" ||
            specifiers.every((item) => item.type === "ImportSpecifier" && item.importKind === "type");
          if (!isTypeOnly) {
            problems.push(`${rel} imports value binding from 'node:http' (must be type-only)`);
          }
        }
        return;
      }
    } else if (!isAllowedSrcPackageSpecifier(spec, allowedPackages) || !EXACT_REVIEWED_PACKAGES.includes(spec)) {
      problems.push(`${rel} imports unreviewed package specifier '${spec}'`);
      return;
    }

    const allowedNamed = ALLOWED_SRC_PACKAGE_IMPORTS[spec];
    if (!Array.isArray(allowedNamed)) {
      return;
    }
    if (node.type === "ExportAllDeclaration") {
      problems.push(`${rel} re-exports '${spec}' via export *`);
      return;
    }
    if (node.type === "ExportNamedDeclaration") {
      problems.push(`${rel} re-exports '${spec}'`);
      return;
    }
    if (node.type === "ImportExpression") {
      problems.push(`${rel} dynamically imports '${spec}'`);
      return;
    }
    if (node.type === "TSImportType") {
      problems.push(`${rel} uses inline type import('${spec}')`);
      return;
    }
    if (node.type === "ImportDeclaration") {
      const specifiers = node.specifiers ?? [];
      if (specifiers.length === 0) {
        problems.push(`${rel} side-effect imports '${spec}'`);
        return;
      }
      for (const item of specifiers) {
        if (item.type === "ImportNamespaceSpecifier" || item.type === "ImportDefaultSpecifier") {
          problems.push(`${rel} uses namespace or default import of '${spec}'`);
          continue;
        }
        if (item.type === "ImportSpecifier") {
          const importedName =
            item.imported?.type === "Identifier" ? item.imported.name : literalString(item.imported);
          if (importedName !== null && !allowedNamed.includes(importedName)) {
            problems.push(`${rel} imports unallowlisted member '${importedName}' from '${spec}'`);
          }
        }
      }
    }
  });
};

const FORBIDDEN_COMPUTED_KEYS = new Set([
  "constructor",
  "__proto__",
  "prototype",
  ...LEGACY_OBJECT_ACCESSOR_PROPERTIES,
]);

const noSubTemplateString = (node) =>
  node !== null &&
  node !== undefined &&
  node.type === "TemplateLiteral" &&
  node.expressions.length === 0 &&
  node.quasis.length === 1
    ? (node.quasis[0]?.value?.cooked ?? null)
    : null;

const isAllowedComputedAstKeyInRepo = (keyNode, srcDeclaredEnums) => {
  if (keyNode === null || keyNode === undefined) {
    return false;
  }
  if (keyNode.type === "Literal") {
    if (typeof keyNode.value === "string") {
      return !FORBIDDEN_COMPUTED_KEYS.has(keyNode.value);
    }
    return typeof keyNode.value === "number";
  }
  const tplStr = noSubTemplateString(keyNode);
  if (tplStr !== null) {
    return !FORBIDDEN_COMPUTED_KEYS.has(tplStr);
  }
  if (
    keyNode.type === "MemberExpression" &&
    !keyNode.computed &&
    keyNode.object.type === "Identifier" &&
    keyNode.property.type === "Identifier"
  ) {
    return srcDeclaredEnums.get(keyNode.object.name)?.has(keyNode.property.name) === true;
  }
  return false;
};

const inspectSrcComputedKeysAndOverloads = (ast, rel, srcDeclaredEnums, problems) => {
  walkAstNodes(ast, (node) => {
    if (node.type === "TSDeclareFunction" && node.declare !== true) {
      problems.push(`${rel} declares a TypeScript function overload signature`);
      return;
    }
    if (node.type === "TSEmptyBodyFunctionExpression" || node.type === "TSDeclareMethod") {
      problems.push(`${rel} declares a TypeScript method overload signature`);
      return;
    }
    if (node.type === "BinaryExpression" && node.operator === "in") {
      const left = node.left;
      const isAllowedLeft =
        left.type === "PrivateIdentifier" ||
        (left.type === "Literal" &&
          (typeof left.value === "number" ||
            (typeof left.value === "string" && !FORBIDDEN_COMPUTED_KEYS.has(left.value)))) ||
        (noSubTemplateString(left) !== null &&
          !FORBIDDEN_COMPUTED_KEYS.has(noSubTemplateString(left)));
      if (!isAllowedLeft) {
        problems.push(`${rel} uses 'in' operator with non-literal left operand`);
      }
      return;
    }
    let keyNode = null;
    if (node.type === "MemberExpression" && node.computed) {
      keyNode = node.property;
    } else if (
      (node.type === "Property" ||
        node.type === "MethodDefinition" ||
        node.type === "PropertyDefinition" ||
        node.type === "AccessorProperty" ||
        node.type === "TSAbstractMethodDefinition" ||
        node.type === "TSAbstractPropertyDefinition" ||
        node.type === "TSPropertySignature" ||
        node.type === "TSMethodSignature") &&
      node.computed
    ) {
      keyNode = node.key;
    }
    if (keyNode !== null && !isAllowedComputedAstKeyInRepo(keyNode, srcDeclaredEnums)) {
      problems.push(`${rel} uses dynamic or forbidden computed key`);
    }
  });
};

export const packageAllowlistProblems = (
  allowedPackages = ALLOWED_SRC_PACKAGES,
  repoRoot = root,
  allowedPackageImports = ALLOWED_SRC_PACKAGE_IMPORTS,
) => {
  const problems = [];
  const effectImports = Array.isArray(allowedPackageImports?.effect)
    ? allowedPackageImports.effect
    : [];
  const zodImports = Array.isArray(allowedPackageImports?.zod)
    ? allowedPackageImports.zod
    : [];
  const forbiddenSet = new Set(FORBIDDEN_EFFECT_IMPORTS);
  for (const forbidden of FORBIDDEN_EFFECT_IMPORTS) {
    if (effectImports.includes(forbidden)) {
      problems.push(`ALLOWED_SRC_PACKAGE_IMPORTS.effect must never allow ambient/unsafe export '${forbidden}'`);
    }
  }
  const nonForbiddenEffectImports = effectImports.filter((name) => !forbiddenSet.has(name));
  if (
    nonForbiddenEffectImports.length !== EXACT_EFFECT_ALLOWLIST.length ||
    !EXACT_EFFECT_ALLOWLIST.every((n) => nonForbiddenEffectImports.includes(n)) ||
    !nonForbiddenEffectImports.every((n) => EXACT_EFFECT_ALLOWLIST.includes(n))
  ) {
    problems.push(`ALLOWED_SRC_PACKAGE_IMPORTS.effect must stay limited to ${EXACT_EFFECT_ALLOWLIST.join(", ")}`);
  }
  if (
    zodImports.length !== 1 ||
    zodImports[0] !== "z"
  ) {
    problems.push("ALLOWED_SRC_PACKAGE_IMPORTS.zod must stay limited to z");
  }
  const unexpectedPackages = allowedPackages.filter((p) => !EXACT_REVIEWED_PACKAGES.includes(p));
  const missingPackages = EXACT_REVIEWED_PACKAGES.filter((p) => !allowedPackages.includes(p));
  if (unexpectedPackages.length > 0 || missingPackages.length > 0) {
    problems.push(
      `ALLOWED_SRC_PACKAGES must stay limited to ${EXACT_REVIEWED_PACKAGES.join(", ")} (got: ${allowedPackages.join(", ")})`,
    );
  }
  if (
    ALLOWED_CAPABILITY_HOST_MODULES.length !== EXACT_CAPABILITY_HOST_MODULES.length ||
    !EXACT_CAPABILITY_HOST_MODULES.every((m) => ALLOWED_CAPABILITY_HOST_MODULES.includes(m)) ||
    !ALLOWED_CAPABILITY_HOST_MODULES.every((m) => EXACT_CAPABILITY_HOST_MODULES.includes(m))
  ) {
    problems.push(
      `ALLOWED_CAPABILITY_HOST_MODULES must stay limited to ${EXACT_CAPABILITY_HOST_MODULES.join(", ")}`,
    );
  }
  if (
    SECRET_EXEC_ONLY_HOST_MODULES.length !== EXACT_SECRET_EXEC_ONLY_HOST_MODULES.length ||
    !EXACT_SECRET_EXEC_ONLY_HOST_MODULES.every((m) => SECRET_EXEC_ONLY_HOST_MODULES.includes(m)) ||
    !SECRET_EXEC_ONLY_HOST_MODULES.every((m) => EXACT_SECRET_EXEC_ONLY_HOST_MODULES.includes(m))
  ) {
    problems.push(
      `SECRET_EXEC_ONLY_HOST_MODULES must stay limited to ${EXACT_SECRET_EXEC_ONLY_HOST_MODULES.join(", ")}`,
    );
  }
  const srcFiles = [];
  walkTsFiles(path.join(repoRoot, "src"), srcFiles, problems, repoRoot);
  const parsedSrcFiles = [];
  const srcDeclaredEnums = new Map();
  for (const filePath of srcFiles) {
    const source = readFileSync(filePath, "utf8");
    const { ast } = tseslint.parser.parseForESLint(source, { sourceType: "module" });
    walkAstNodes(ast, (node) => {
      if (node.type === "TSEnumDeclaration" && node.id?.type === "Identifier") {
        const members = node.body?.members ?? node.members ?? [];
        const names = new Set();
        for (const member of members) {
          if (member.id?.type === "Identifier") {
            names.add(member.id.name);
          } else if (member.id?.type === "Literal" && typeof member.id.value === "string") {
            names.add(member.id.value);
          }
        }
        srcDeclaredEnums.set(node.id.name, names);
      }
    });
    parsedSrcFiles.push({ filePath, ast });
  }
  const capsPrefix = `${path.join(repoRoot, "src", "capabilities")}${path.sep}`;
  for (const { filePath, ast } of parsedSrcFiles) {
    const isCapabilities = filePath.startsWith(capsPrefix);
    const rel = path.relative(repoRoot, filePath).replaceAll("\\", "/");
    inspectSrcPackageUsage(filePath, rel, allowedPackages, isCapabilities, problems);
    inspectSrcComputedKeysAndOverloads(ast, rel, srcDeclaredEnums, problems);
  }
  return problems;
};

const tokenizeCommandSegment = (segment) =>
  segment
    .trim()
    .split(/\s+/)
    .filter((token) => token.length > 0);

const hasRequiredCodegenTokenSequence = (tokens, targetScript) => {
  const nodeIdx = tokens.findIndex((t) => t === "node" || t.endsWith("/node"));
  const scriptIdx = tokens.indexOf(targetScript);
  if (nodeIdx === -1 || scriptIdx === -1 || scriptIdx <= nodeIdx) {
    return false;
  }
  const nodeArgs = tokens.slice(nodeIdx + 1, scriptIdx);
  if (nodeArgs.some((arg) => NEGATED_CODEGEN_FLAG_RE.test(arg))) {
    return false;
  }
  const flagIdx = nodeArgs.lastIndexOf(CODEGEN_FLAG);
  return flagIdx !== -1 && flagIdx === nodeArgs.length - 1;
};

const extractYamlRunLines = (ymlText) => {
  const lines = ymlText.split(/\r?\n/);
  const runLines = [];
  let inBlock = false;
  let blockIndent = -1;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    const indent = rawLine.search(/\S/);
    if (inBlock) {
      if (trimmed.length === 0) {
        continue;
      }
      if (indent <= blockIndent) {
        inBlock = false;
      } else {
        if (!trimmed.startsWith("#")) {
          runLines.push(trimmed);
        }
        continue;
      }
    }
    const runMatch = /^(\s*)(?:-\s+)?run:\s*(.*)$/.exec(rawLine);
    if (runMatch !== null) {
      const rest = (runMatch[2] ?? "").trim();
      if (rest === "|" || rest === "|-" || rest === ">" || rest === ">-") {
        inBlock = true;
        blockIndent = (runMatch[1] ?? "").length;
      } else if (rest.length > 0 && !rest.startsWith("#")) {
        runLines.push(rest);
      }
    }
  }
  return runLines;
};

const propKeyName = (prop) => {
  if (prop?.type !== "Property") return null;
  if (!prop.computed && prop.key?.type === "Identifier") return prop.key.name;
  return literalString(prop.key);
};

export const codegenFlagProblems = (repoRoot = root) => {
  const problems = [];
  const readTextSafe = (relPath) => {
    const full = path.join(repoRoot, relPath);
    if (!existsSync(full)) {
      problems.push(`missing file for codegen flag check: ${relPath}`);
      return null;
    }
    return readFileSync(full, "utf8");
  };

  const pkgText = readTextSafe("package.json");
  if (pkgText !== null) {
    let parsedPkg = null;
    try {
      parsedPkg = JSON.parse(pkgText);
    } catch {
      problems.push("package.json is not valid JSON");
    }
    const scripts = parsedPkg?.scripts;
    if (typeof scripts?.lint !== "string" || !scripts.lint.includes("--config eslint.config.mjs")) {
      problems.push("package.json scripts.lint must pass --config eslint.config.mjs");
    }
    for (const name of ["review", "gate", "doctor"]) {
      const cmd = scripts?.[name];
      if (typeof cmd !== "string") {
        problems.push(
          `package.json scripts.${name} must invoke node ${CODEGEN_FLAG} scripts/ironcage.mjs`,
        );
        continue;
      }
      const segments = cmd.split(/&&|;/);
      const invokesOk = segments.some((seg) =>
        hasRequiredCodegenTokenSequence(tokenizeCommandSegment(seg), "scripts/ironcage.mjs"),
      );
      if (!invokesOk || cmd.includes("scripts/ironcage-cli.mjs")) {
        problems.push(
          `package.json scripts.${name} must invoke node ${CODEGEN_FLAG} scripts/ironcage.mjs`,
        );
      }
    }
    const publishedFiles = Array.isArray(parsedPkg?.files) ? parsedPkg.files : [];
    for (const requiredFile of [
      "scripts/ironcage.mjs",
      "scripts/bootstrap-codegen.mjs",
      "scripts/bootstrap-harden.mjs",
      "scripts/harden-intrinsics.mjs",
      "scripts/harden-intrinsics.d.mts",
      "scripts/fence-constants.mjs",
      "scripts/fence-constants.d.mts",
      "scripts/effect-containment.mjs",
      "scripts/effect-containment.d.mts",
      "scripts/ironcage-cli-main.mjs",
      "scripts/cli-review.mjs",
      "scripts/cli-runtime.mjs",
      "scripts/cli-runtime.d.mts",
    ]) {
      if (!publishedFiles.includes(requiredFile)) {
        problems.push(`package.json files must include ${requiredFile}`);
      }
    }
  }

  const reviewYml = readTextSafe(".github/workflows/review.yml");
  if (reviewYml !== null) {
    const runLines = extractYamlRunLines(reviewYml);
    let foundIroncageCall = false;
    for (const line of runLines) {
      const strippedComment = line.replace(/\s+#.*$/, "");
      if (
        strippedComment.includes("scripts/ironcage-cli.mjs") ||
        strippedComment.includes("scripts/ironcage-cli-main.mjs")
      ) {
        problems.push(
          ".github/workflows/review.yml must invoke scripts/ironcage.mjs, not scripts/ironcage-cli.mjs or scripts/ironcage-cli-main.mjs",
        );
      }
      if (strippedComment.includes("scripts/ironcage.mjs")) {
        foundIroncageCall = true;
      }
      const tokens = tokenizeCommandSegment(strippedComment);
      if (tokens.some((tok) => NEGATED_CODEGEN_FLAG_RE.test(tok.replace(/^["']|["']$/g, "")))) {
        problems.push(".github/workflows/review.yml must not pass negated codegen flags");
      }
    }
    if (!foundIroncageCall) {
      problems.push(".github/workflows/review.yml must invoke scripts/ironcage.mjs");
    }
  }

  const vitestCfg = readTextSafe("vitest.config.mjs");
  if (vitestCfg !== null) {
    let execArgvOk = false;
    try {
      const { ast } = tseslint.parser.parseForESLint(vitestCfg, { sourceType: "module" });
      for (const stmt of ast.body) {
        if (stmt.type !== "ExportDefaultDeclaration") continue;
        const decl = stmt.declaration;
        const cfgObj =
          decl?.type === "CallExpression" &&
          decl.arguments?.[0]?.type === "ObjectExpression"
            ? decl.arguments[0]
            : decl?.type === "ObjectExpression"
              ? decl
              : null;
        const testProp = cfgObj?.properties?.find((p) => propKeyName(p) === "test");
        const testObj = testProp?.value?.type === "ObjectExpression" ? testProp.value : null;
        const execArgvProp = testObj?.properties?.find((p) => propKeyName(p) === "execArgv");
        const arrExpr = execArgvProp?.value?.type === "ArrayExpression" ? execArgvProp.value : null;
        if (arrExpr !== null) {
          const items = arrExpr.elements.map((el) => literalString(el)).filter((v) => v !== null);
          if (
            items.includes(CODEGEN_FLAG) &&
            !items.some((item) => NEGATED_CODEGEN_FLAG_RE.test(item))
          ) {
            execArgvOk = true;
          }
        }
      }
    } catch {
      execArgvOk = false;
    }
    if (!execArgvOk) {
      problems.push(`vitest.config.mjs must configure execArgv with ${CODEGEN_FLAG}`);
    }
  }

  const hasGatedCliMainBody = (src) => {
    try {
      const { ast } = tseslint.parser.parseForESLint(src, { sourceType: "module" });
      if (ast.body.length !== 2) {
        return false;
      }
      const [s0, s1] = ast.body;
      const codegenSpecs = Array.isArray(s0?.specifiers) ? s0.specifiers : [];
      if (
        s0?.type !== "ImportDeclaration" ||
        literalString(s0.source) !== "./bootstrap-codegen.mjs" ||
        codegenSpecs.length !== 2
      ) {
        return false;
      }
      let reexecLocal = null;
      let entryCheckLocal = null;
      for (const spec of codegenSpecs) {
        if (
          spec?.type !== "ImportSpecifier" ||
          spec.imported?.type !== "Identifier" ||
          spec.local?.type !== "Identifier"
        ) {
          return false;
        }
        if (spec.imported.name === "isReexecChildRunning") {
          reexecLocal = spec.local.name;
        } else if (spec.imported.name === "isAllowedCliEntryArgv1") {
          entryCheckLocal = spec.local.name;
        }
      }
      if (reexecLocal === null || entryCheckLocal === null) {
        return false;
      }
      if (s1?.type !== "IfStatement" || s1.alternate !== null) {
        return false;
      }
      const outerTestOk =
        s1.test?.type === "UnaryExpression" &&
        s1.test.operator === "!" &&
        s1.test.argument?.type === "Identifier" &&
        s1.test.argument.name === reexecLocal;
      if (!outerTestOk) {
        return false;
      }
      const inner =
        s1.consequent?.type === "BlockStatement" && s1.consequent.body.length === 1
          ? s1.consequent.body[0]
          : s1.consequent;
      if (inner?.type !== "IfStatement" || inner.alternate === null) {
        return false;
      }
      const isProcessArgv1 = (arg) =>
        arg?.type === "MemberExpression" &&
        arg.computed === true &&
        arg.property?.type === "Literal" &&
        arg.property.value === 1 &&
        arg.object?.type === "MemberExpression" &&
        !arg.object.computed &&
        arg.object.object?.type === "Identifier" &&
        arg.object.object.name === "process" &&
        arg.object.property?.type === "Identifier" &&
        arg.object.property.name === "argv";
      const innerTestOk =
        inner.test?.type === "UnaryExpression" &&
        inner.test.operator === "!" &&
        inner.test.argument?.type === "CallExpression" &&
        inner.test.argument.callee?.type === "Identifier" &&
        inner.test.argument.callee.name === entryCheckLocal &&
        inner.test.argument.arguments.length === 1 &&
        isProcessArgv1(inner.test.argument.arguments[0]);
      if (!innerTestOk) {
        return false;
      }
      const failBody =
        inner.consequent?.type === "BlockStatement" ? inner.consequent.body : [inner.consequent];
      const setsExitCode1 = failBody.some(
        (stmt) =>
          stmt?.type === "ExpressionStatement" &&
          stmt.expression?.type === "AssignmentExpression" &&
          stmt.expression.operator === "=" &&
          stmt.expression.left?.type === "MemberExpression" &&
          !stmt.expression.left.computed &&
          stmt.expression.left.object?.type === "Identifier" &&
          stmt.expression.left.object.name === "process" &&
          stmt.expression.left.property?.type === "Identifier" &&
          stmt.expression.left.property.name === "exitCode" &&
          stmt.expression.right?.type === "Literal" &&
          stmt.expression.right.value === 1,
      );
      const writesStderr = failBody.some(
        (stmt) =>
          stmt?.type === "ExpressionStatement" &&
          stmt.expression?.type === "CallExpression" &&
          stmt.expression.callee?.type === "MemberExpression" &&
          !stmt.expression.callee.computed &&
          stmt.expression.callee.property?.type === "Identifier" &&
          stmt.expression.callee.property.name === "write" &&
          stmt.expression.callee.object?.type === "MemberExpression" &&
          !stmt.expression.callee.object.computed &&
          stmt.expression.callee.object.object?.type === "Identifier" &&
          stmt.expression.callee.object.object.name === "process" &&
          stmt.expression.callee.object.property?.type === "Identifier" &&
          stmt.expression.callee.object.property.name === "stderr",
      );
      if (!setsExitCode1 || !writesStderr) {
        return false;
      }
      if (inner.alternate?.type !== "BlockStatement" || inner.alternate.body.length !== 2) {
        return false;
      }
      const [elseHarden, elseMain] = inner.alternate.body;
      const isDynamicImportStmt = (stmt, expectedSpec) =>
        stmt?.type === "ExpressionStatement" &&
        stmt.expression?.type === "AwaitExpression" &&
        stmt.expression.argument?.type === "ImportExpression" &&
        literalString(stmt.expression.argument.source) === expectedSpec;
      return (
        isDynamicImportStmt(elseHarden, "./bootstrap-harden.mjs") &&
        isDynamicImportStmt(elseMain, "./ironcage-cli-main.mjs")
      );
    } catch {
      return false;
    }
  };

  const hasSelfGatedCliMainBody = (src) => {
    try {
      const { ast } = tseslint.parser.parseForESLint(src, { sourceType: "module" });
      let codegenImportIdx = -1;
      let codegenImportsOk = false;
      let guardLocalName = null;
      let allowedEntryLocalName = null;
      let hasTopLevelGatedHardenAndMain = false;
      let hasDuplicateEntryHelper = false;

      const isProcessArgv1 = (arg) =>
        arg?.type === "MemberExpression" &&
        arg.computed === true &&
        arg.property?.type === "Literal" &&
        arg.property.value === 1 &&
        arg.object?.type === "MemberExpression" &&
        !arg.object.computed &&
        arg.object.object?.type === "Identifier" &&
        arg.object.object.name === "process" &&
        arg.object.property?.type === "Identifier" &&
        arg.object.property.name === "argv";

      walkAstNodes(ast, (node) => {
        if (
          (node.type === "FunctionDeclaration" ||
            node.type === "VariableDeclarator" ||
            node.type === "ClassDeclaration") &&
          node.id?.type === "Identifier" &&
          (node.id.name === "normalizeEntryPath" || node.id.name === "isCliEntrypoint")
        ) {
          hasDuplicateEntryHelper = true;
        }
      });

      for (let i = 0; i < ast.body.length; i += 1) {
        const stmt = ast.body[i];
        if (stmt.type === "ImportDeclaration") {
          const spec = literalString(stmt.source);
          if (spec === null) {
            return false;
          }
          if (
            spec.startsWith("../dist/") ||
            spec === "./cli-gate.mjs" ||
            spec === "./cli-review.mjs" ||
            spec === "./bootstrap-harden.mjs"
          ) {
            return false;
          }
          if (spec === "./bootstrap-codegen.mjs") {
            codegenImportIdx = i;
            const names = new Set();
            for (const item of stmt.specifiers ?? []) {
              if (item.type === "ImportSpecifier" && item.imported?.type === "Identifier") {
                names.add(item.imported.name);
                if (
                  item.imported.name === "isReexecChildRunning" &&
                  item.local?.type === "Identifier"
                ) {
                  guardLocalName = item.local.name;
                }
                if (
                  item.imported.name === "isAllowedCliEntryArgv1" &&
                  item.local?.type === "Identifier"
                ) {
                  allowedEntryLocalName = item.local.name;
                }
              }
            }
            codegenImportsOk =
              names.has("isReexecChildRunning") &&
              names.has("isEvalBlockedByBehavior") &&
              names.has("isAllowedCliEntryArgv1");
          }
        }
        if (
          stmt.type === "IfStatement" &&
          stmt.alternate === null &&
          stmt.test?.type === "LogicalExpression" &&
          stmt.test.operator === "&&" &&
          stmt.test.left?.type === "UnaryExpression" &&
          stmt.test.left.operator === "!" &&
          stmt.test.left.argument?.type === "Identifier" &&
          stmt.test.left.argument.name === guardLocalName &&
          stmt.test.right?.type === "CallExpression" &&
          stmt.test.right.callee?.type === "Identifier" &&
          allowedEntryLocalName !== null &&
          stmt.test.right.callee.name === allowedEntryLocalName &&
          stmt.test.right.arguments.length === 1 &&
          isProcessArgv1(stmt.test.right.arguments[0]) &&
          stmt.consequent?.type === "BlockStatement"
        ) {
          const bodyStmts = stmt.consequent.body;
          const hardenIdx = bodyStmts.findIndex(
            (s) =>
              s?.type === "ExpressionStatement" &&
              s.expression?.type === "AwaitExpression" &&
              s.expression.argument?.type === "ImportExpression" &&
              literalString(s.expression.argument.source) === "./bootstrap-harden.mjs",
          );
          const mainIdx = bodyStmts.findIndex((s) => {
            let foundMain = false;
            walkAstNodes(s, (sub) => {
              if (
                sub.type === "CallExpression" &&
                sub.callee?.type === "Identifier" &&
                sub.callee.name === "main"
              ) {
                foundMain = true;
              }
            });
            return foundMain;
          });
          if (hardenIdx !== -1 && mainIdx !== -1 && hardenIdx < mainIdx) {
            hasTopLevelGatedHardenAndMain = true;
          }
        }
      }

      return (
        codegenImportsOk &&
        codegenImportIdx !== -1 &&
        !hasDuplicateEntryHelper &&
        hasTopLevelGatedHardenAndMain
      );
    } catch {
      return false;
    }
  };

  const entrySrc = readTextSafe("scripts/ironcage.mjs");
  if (entrySrc !== null && !hasGatedCliMainBody(entrySrc)) {
    problems.push(
      "scripts/ironcage.mjs must statically import only ./bootstrap-codegen.mjs, fail closed on !isAllowedCliEntryArgv1(process.argv[1]), and dynamically import ./bootstrap-harden.mjs before ./ironcage-cli-main.mjs behind !isReexecChildRunning",
    );
  }

  const hasFailClosedCliModuleBody = (src) => {
    try {
      const { ast } = tseslint.parser.parseForESLint(src, { sourceType: "module" });
      let evalCheckLocalName = null;
      let hasTopLevelFailClosedGuard = false;
      for (const stmt of ast.body) {
        if (stmt.type === "ImportDeclaration") {
          const spec = literalString(stmt.source);
          if (spec === null || spec.startsWith("../dist/")) {
            return false;
          }
          if (spec === "./bootstrap-codegen.mjs") {
            for (const item of stmt.specifiers ?? []) {
              if (
                item.type === "ImportSpecifier" &&
                item.imported?.type === "Identifier" &&
                item.imported.name === "isEvalBlockedByBehavior" &&
                item.local?.type === "Identifier"
              ) {
                evalCheckLocalName = item.local.name;
              }
            }
          }
        }
        if (
          evalCheckLocalName !== null &&
          stmt.type === "IfStatement" &&
          stmt.alternate === null &&
          stmt.test?.type === "UnaryExpression" &&
          stmt.test.operator === "!" &&
          stmt.test.argument?.type === "CallExpression" &&
          stmt.test.argument.callee?.type === "Identifier" &&
          stmt.test.argument.callee.name === evalCheckLocalName
        ) {
          const bodyStmt =
            stmt.consequent?.type === "BlockStatement" && stmt.consequent.body.length === 1
              ? stmt.consequent.body[0]
              : stmt.consequent;
          if (bodyStmt?.type === "ThrowStatement") {
            hasTopLevelFailClosedGuard = true;
          }
        }
      }
      return evalCheckLocalName !== null && hasTopLevelFailClosedGuard;
    } catch {
      return false;
    }
  };

  const cliMainSrc = readTextSafe("scripts/ironcage-cli-main.mjs");
  if (cliMainSrc !== null && !hasSelfGatedCliMainBody(cliMainSrc)) {
    problems.push(
      "scripts/ironcage-cli-main.mjs must statically import ./bootstrap-codegen.mjs with zero static ../dist/ or ./bootstrap-harden.mjs imports, reuse isAllowedCliEntryArgv1(process.argv[1]) without local normalizeEntryPath/isCliEntrypoint duplicates, and gate ./bootstrap-harden.mjs and main() on !isReexecChildRunning && isAllowedCliEntryArgv1(process.argv[1])",
    );
  }

  for (const modRel of ["scripts/cli-review.mjs", "scripts/cli-gate.mjs"]) {
    const modSrc = readTextSafe(modRel);
    if (modSrc !== null && !hasFailClosedCliModuleBody(modSrc)) {
      problems.push(
        `${modRel} must fail closed on !isEvalBlockedByBehavior() at top level with zero static ../dist/ imports`,
      );
    }
  }

  const bootstrapSrc = readTextSafe("scripts/bootstrap-codegen.mjs");
  if (bootstrapSrc !== null) {
    let bootstrapOk = false;
    try {
      const { ast } = tseslint.parser.parseForESLint(bootstrapSrc, { sourceType: "module" });
      let exportsFlag = false;
      let hasGuardEnv = false;
      let hasExecArgv = false;
      let hasSpawnShellFalse = false;
      let hasEvalErrorTry = false;
      let hasTopLevelCall = false;

      for (const stmt of ast.body) {
        if (
          stmt.type === "IfStatement" &&
          stmt.alternate === null &&
          stmt.test?.type === "CallExpression" &&
          stmt.test.callee?.type === "Identifier" &&
          stmt.test.callee.name === "isAllowedCliEntryArgv1"
        ) {
          const bodyStmt =
            stmt.consequent?.type === "BlockStatement" && stmt.consequent.body.length === 1
              ? stmt.consequent.body[0]
              : stmt.consequent;
          if (
            bodyStmt?.type === "ExpressionStatement" &&
            bodyStmt.expression?.type === "CallExpression" &&
            bodyStmt.expression.callee?.type === "Identifier" &&
            bodyStmt.expression.callee.name === "runCodegenBootstrap"
          ) {
            hasTopLevelCall = true;
          }
        }
      }

      walkAstNodes(ast, (node) => {
        if (
          node.type === "ExportNamedDeclaration" &&
          node.declaration?.type === "VariableDeclaration"
        ) {
          for (const d of node.declaration.declarations) {
            if (d.id?.name === "CODEGEN_FLAG" && literalString(d.init) === CODEGEN_FLAG) {
              exportsFlag = true;
            }
          }
        }
        if (literalString(node) === "IRONCAGE_CODEGEN_REEXEC") {
          hasGuardEnv = true;
        }
        if (
          node.type === "MemberExpression" &&
          !node.computed &&
          node.property?.type === "Identifier" &&
          node.property.name === "execArgv"
        ) {
          hasExecArgv = true;
        }
        if (
          node.type === "CallExpression" &&
          (node.callee?.name === "spawn" || node.callee?.name === "spawnFn")
        ) {
          const opts = node.arguments?.[2];
          if (opts?.type === "ObjectExpression") {
            const shellProp = opts.properties.find((p) => propKeyName(p) === "shell");
            if (shellProp?.value?.type === "Literal" && shellProp.value.value === false) {
              hasSpawnShellFalse = true;
            }
          }
        }
        if (node.type === "TryStatement") {
          let sawEvalError = false;
          walkAstNodes(node, (sub) => {
            if (
              sub.type === "BinaryExpression" &&
              sub.operator === "instanceof" &&
              sub.right?.type === "Identifier" &&
              sub.right.name === "EvalError"
            ) {
              sawEvalError = true;
            }
          });
          if (sawEvalError) {
            hasEvalErrorTry = true;
          }
        }
      });
      bootstrapOk =
        exportsFlag &&
        hasGuardEnv &&
        hasExecArgv &&
        hasSpawnShellFalse &&
        hasEvalErrorTry &&
        hasTopLevelCall;
    } catch {
      bootstrapOk = false;
    }
    if (!bootstrapOk) {
      problems.push(
        `scripts/bootstrap-codegen.mjs must enforce ${CODEGEN_FLAG} via execArgv, spawn (shell: false), EvalError behavioral check, and loop guard`,
      );
    }
  }

  return problems;
};

export const runBootstrapSignalProbe = async (bootstrapFn, policyPath) => {
  const proc = new EventEmitter();
  proc.execPath = process.execPath;
  proc.execArgv = [];
  proc.argv = [process.execPath, path.join(root, "scripts", "ironcage.mjs"), "gate", "--policy", policyPath];
  proc.env = { ...process.env };
  delete proc.env.IRONCAGE_CODEGEN_REEXEC;
  proc.platform = process.platform;
  proc.pid = 999_999;
  const stderrChunks = [];
  proc.stderr = { write: (chunk) => stderrChunks.push(String(chunk)) };
  let recordedExit = null;
  let recordedSignal = null;
  let resolveDone;
  const done = new Promise((resolve) => {
    resolveDone = resolve;
  });
  proc.kill = (_pid, sig) => {
    recordedSignal = sig;
  };
  proc.exit = (code) => {
    recordedExit = code;
    resolveDone();
  };
  const { reexeced, child } = bootstrapFn({ proc, stdio: ["pipe", "pipe", "pipe"] });
  if (!reexeced || child === null || typeof child.pid !== "number") {
    return {
      reexeced,
      childAliveAfterTerm: true,
      recordedExit,
      recordedSignal,
      stderr: stderrChunks.join(""),
    };
  }
  let childAliveAfterTerm = true;
  let timedOut = false;
  let timerId = null;
  try {
    await new Promise((resolve) => {
      setTimeout(resolve, 250);
    });
    proc.emit("SIGTERM");
    await Promise.race([
      done,
      new Promise((resolve) => {
        timerId = setTimeout(() => {
          timedOut = true;
          resolve();
        }, 3000);
      }),
    ]);
    if (!timedOut) {
      try {
        process.kill(child.pid, 0);
      } catch {
        childAliveAfterTerm = false;
      }
    }
  } finally {
    if (timerId !== null) {
      clearTimeout(timerId);
    }
    if (childAliveAfterTerm) {
      try {
        process.kill(child.pid, "SIGKILL");
      } catch {
        // child already exited
      }
    }
    child.stdin?.destroy?.();
    child.stdout?.destroy?.();
    child.stderr?.destroy?.();
  }
  return {
    reexeced,
    childAliveAfterTerm,
    recordedExit,
    recordedSignal,
    stderr: stderrChunks.join(""),
  };
};

const ALLOWED_REEXEC_SCRIPTS = new Map([
  ["scripts/ironcage.mjs", path.join(root, "scripts", "ironcage.mjs")],
  ["scripts/ironcage-cli-main.mjs", path.join(root, "scripts", "ironcage-cli-main.mjs")],
  ["scripts/cli-review.mjs", path.join(root, "scripts", "cli-review.mjs")],
  ["scripts/cli-gate.mjs", path.join(root, "scripts", "cli-gate.mjs")],
]);
const LOCKED_DIST_EVAL_PRELOAD = path.join(root, "tests", "fence", "dist-eval-preload.mjs");

export const probeUnflaggedCliReexec = (
  scriptRel,
  args = [],
  envOverrides = {},
  options = {},
) => {
  const scriptPath = ALLOWED_REEXEC_SCRIPTS.get(scriptRel);
  if (scriptPath === undefined) {
    throw new Error(`probeUnflaggedCliReexec refuses script outside allowlist: ${String(scriptRel)}`);
  }
  const clean = { ...process.env };
  for (const key of Object.keys(clean)) {
    if (key.startsWith("IRONCAGE_") || key === "NODE_OPTIONS") {
      delete clean[key];
    }
  }
  const useDistEvalProbe = options?.distEvalProbe === true;
  const probeDir = useDistEvalProbe
    ? mkdtempSync(path.join(tmpdir(), "ironcage-dist-probe-"))
    : null;
  try {
    const nodeArgs = useDistEvalProbe
      ? ["--import", pathToFileURL(LOCKED_DIST_EVAL_PRELOAD).href, scriptPath, ...args]
      : [scriptPath, ...args];
    const childEnv =
      probeDir !== null
        ? { ...clean, ...envOverrides, IRONCAGE_DIST_EVAL_DIR: probeDir }
        : { ...clean, ...envOverrides };
    const result = spawnSync(process.execPath, nodeArgs, {
      cwd: root,
      env: childEnv,
      encoding: "utf8",
      shell: false,
    });
    const distEvalProcesses =
      probeDir !== null
        ? readdirSync(probeDir)
            .filter((name) => name.startsWith("proc-") && name.endsWith(".json"))
            .sort()
            .map((name) => JSON.parse(readFileSync(path.join(probeDir, name), "utf8")))
        : [];
    return {
      status: result.status ?? 1,
      stdout: result.stdout ?? "",
      stderr: result.stderr ?? "",
      distEvalProcesses,
    };
  } finally {
    if (probeDir !== null) {
      rmSync(probeDir, { recursive: true, force: true });
    }
  }
};

export const probeNonEntryHostImportCliMain = () => {
  const clean = { ...process.env };
  for (const key of Object.keys(clean)) {
    if (key.startsWith("IRONCAGE_") || key === "NODE_OPTIONS") {
      delete clean[key];
    }
  }
  const probeDir = mkdtempSync(path.join(tmpdir(), "ironcage-non-entry-probe-"));
  try {
    const hostScript = path.join(probeDir, "host-app.mjs");
    const cliMainUrl = pathToFileURL(path.join(root, "scripts", "ironcage-cli-main.mjs")).href;
    writeFileSync(
      hostScript,
      [
        `import ${JSON.stringify(cliMainUrl)};`,
        'process.stdout.write(JSON.stringify({ imported: true, objectProtoFrozen: Object.isFrozen(Object.prototype) }) + "\\n");',
      ].join("\n"),
      "utf8",
    );
    const result = spawnSync(
      process.execPath,
      ["--import", pathToFileURL(LOCKED_DIST_EVAL_PRELOAD).href, hostScript],
      {
        cwd: root,
        env: { ...clean, IRONCAGE_DIST_EVAL_DIR: probeDir },
        encoding: "utf8",
        shell: false,
      },
    );
    const distEvalProcesses = readdirSync(probeDir)
      .filter((name) => name.startsWith("proc-") && name.endsWith(".json"))
      .sort()
      .map((name) => JSON.parse(readFileSync(path.join(probeDir, name), "utf8")));
    return {
      status: result.status ?? 1,
      stdout: result.stdout ?? "",
      stderr: result.stderr ?? "",
      distEvalProcesses,
    };
  } finally {
    rmSync(probeDir, { recursive: true, force: true });
  }
};

export const listScriptMjsFiles = (repoRoot = root) => {
  const scriptsDir = path.join(repoRoot, "scripts");
  if (!existsSync(scriptsDir)) {
    return [];
  }
  return readdirSync(scriptsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".mjs"))
    .map((entry) => `scripts/${entry.name}`)
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
};

export const scriptsContainmentProblems = (repoRoot = root) => {
  const problems = [];
  const checked = listScriptMjsFiles(repoRoot);
  for (const rel of checked) {
    if (rel === "scripts/cli-runtime.mjs" || rel === "scripts/effect-containment.mjs") {
      continue;
    }
    const source = readFileSync(path.join(repoRoot, rel), "utf8");
    const { ast } = tseslint.parser.parseForESLint(source, { sourceType: "module" });
    const boundEffectLocals = new Set();
    walkAstNodes(ast, (node) => {
      if (node.type === "ImportDeclaration") {
        const spec = literalString(node.source);
        if (spec === "effect" || (spec !== null && spec.startsWith("effect/"))) {
          for (const item of node.specifiers ?? []) {
            if (item.type === "ImportNamespaceSpecifier") {
              boundEffectLocals.add(item.local.name);
            } else if (item.type === "ImportSpecifier") {
              const imported =
                item.imported?.type === "Identifier"
                  ? item.imported.name
                  : literalString(item.imported);
              if (imported === "Effect") {
                boundEffectLocals.add(item.local.name);
              } else if (imported !== null && /^run/.test(imported)) {
                problems.push(
                  `${rel} imports direct Effect runner '${imported}' outside scripts/cli-runtime.mjs`,
                );
              }
            }
          }
        }
        return;
      }
      if (node.type === "VariableDeclarator" && node.init?.type === "Identifier") {
        if (boundEffectLocals.has(node.init.name) || node.init.name === "Effect") {
          if (node.id.type === "Identifier") {
            boundEffectLocals.add(node.id.name);
          } else if (node.id.type === "ObjectPattern") {
            for (const prop of node.id.properties ?? []) {
              if (prop.type !== "Property") continue;
              const keyName =
                prop.key?.type === "Identifier" ? prop.key.name : literalString(prop.key);
              if (keyName !== null && /^run/.test(keyName)) {
                problems.push(
                  `${rel} destructures Effect.${keyName} outside scripts/cli-runtime.mjs`,
                );
              }
            }
          }
        }
        return;
      }
      if (
        node.type === "MemberExpression" &&
        node.object?.type === "Identifier" &&
        (boundEffectLocals.has(node.object.name) || node.object.name === "Effect")
      ) {
        const propName =
          !node.computed && node.property?.type === "Identifier"
            ? node.property.name
            : literalString(node.property);
        if (propName !== null && /^run/.test(propName)) {
          problems.push(
            `${rel} accesses Effect.${propName} outside scripts/cli-runtime.mjs`,
          );
        }
      }
    });
  }
  return problems;
};

export const npmrcProblems = (repoRoot = root) => {
  const problems = [];
  const npmrcPath = path.join(repoRoot, ".npmrc");
  if (!existsSync(npmrcPath)) {
    problems.push("missing .npmrc");
    return problems;
  }
  const st = lstatSync(npmrcPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    problems.push(".npmrc must be a regular file");
    return problems;
  }
  const raw = readFileSync(npmrcPath, "utf8");
  for (const [idx, rawLine] of raw.split(/[\r\n]+/).entries()) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#") || trimmed.startsWith(";")) {
      continue;
    }
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex === -1) {
      problems.push(`.npmrc line ${idx + 1} must be comment-only; unexpected directive: ${trimmed}`);
      continue;
    }
    const key = trimmed.slice(0, eqIndex).trim().toLowerCase();
    problems.push(`.npmrc line ${idx + 1} must be comment-only; active setting '${key}' is forbidden`);
  }
  return problems;
};

const KNOWN_SERVICE_TAGS = [
  "HttpTransport",
  "SecretExec",
  "AuditLog",
  "Clock",
  "Logger",
  "Reachability",
  "DecisionProvider",
  "ReviewProvider",
];

const KNOWN_TAGGED_ERRORS = [
  "HttpTransportError",
  "SecretExecError",
  "DecisionConfigError",
  "DecisionProviderError",
  "DecisionSchemaError",
  "ValidationError",
  "CredentialSourceError",
  "ChecklistError",
  "DiffError",
  "IndependenceError",
  "ReviewConfigError",
  "ReviewProviderError",
  "FindingsError",
  "JsonParseError",
  "AuthorManifestError",
  "AuditError",
];

const FROZEN_SINGLETON_EXPORTS = [
  { rel: "src/capabilities/llm-http.ts", name: "HttpTransportLive", kind: "value" },
  { rel: "src/capabilities/logger.ts", name: "LoggerLive", kind: "value" },
  { rel: "src/capabilities/reachability.ts", name: "ReachabilityLive", kind: "value" },
  { rel: "src/capabilities/secret-exec.ts", name: "makeSecretExecLive", kind: "factory" },
  { rel: "src/security/audit.ts", name: "ClockLive", kind: "value" },
  { rel: "src/security/audit.ts", name: "AuditLogLive", kind: "value" },
  { rel: "src/security/audit.ts", name: "makeMemoryAuditLog", kind: "factory" },
  { rel: "src/decision/provider.ts", name: "makeDecisionLayer", kind: "factory" },
  { rel: "src/review/llm-provider.ts", name: "makeReviewLayer", kind: "factory" },
  { rel: "src/decision/gate.ts", name: "DEFAULT_NOUL_GATE_POLICY", kind: "value" },
  { rel: "src/decision/gate.ts", name: "DEFAULT_SCORE_GATE_POLICY", kind: "value" },
  { rel: "src/decision/presets.ts", name: "DEFAULT_DIFF_GATE_POLICY", kind: "value" },
];

const isObjectMethodCall = (node, methodName) =>
  node !== null &&
  node !== undefined &&
  node.type === "CallExpression" &&
  node.callee?.type === "MemberExpression" &&
  !node.callee.computed &&
  node.callee.object?.type === "Identifier" &&
  node.callee.object.name === "Object" &&
  node.callee.property?.type === "Identifier" &&
  node.callee.property.name === methodName &&
  Array.isArray(node.arguments) &&
  node.arguments.length >= 1;

const isObjectFreezeCall = (node) => isObjectMethodCall(node, "freeze");

const isPrototypeMemberOf = (node, idName) =>
  node !== null &&
  node !== undefined &&
  node.type === "MemberExpression" &&
  !node.computed &&
  node.object?.type === "Identifier" &&
  node.object.name === idName &&
  node.property?.type === "Identifier" &&
  node.property.name === "prototype";

const isContextServiceSuperClass = (node) => {
  let cur = node;
  for (let depth = 0; depth < 3 && cur?.type === "CallExpression"; depth += 1) {
    cur = cur.callee;
  }
  return (
    cur !== null &&
    cur !== undefined &&
    cur.type === "MemberExpression" &&
    !cur.computed &&
    cur.object?.type === "Identifier" &&
    cur.object.name === "Context" &&
    cur.property?.type === "Identifier" &&
    cur.property.name === "Service"
  );
};

const isDataTaggedErrorSuperClass = (node) => {
  let cur = node;
  for (let depth = 0; depth < 3; depth += 1) {
    if (cur?.type === "TSInstantiationExpression") {
      cur = cur.expression;
      continue;
    }
    if (cur?.type === "CallExpression") {
      cur = cur.callee;
      continue;
    }
    break;
  }
  return (
    cur !== null &&
    cur !== undefined &&
    cur.type === "MemberExpression" &&
    !cur.computed &&
    cur.object?.type === "Identifier" &&
    cur.object.name === "Data" &&
    cur.property?.type === "Identifier" &&
    cur.property.name === "TaggedError"
  );
};

const collectDirectReturnNodes = (node, out) => {
  if (node === null || node === undefined || typeof node !== "object") {
    return;
  }
  if (
    node.type === "FunctionDeclaration" ||
    node.type === "FunctionExpression" ||
    node.type === "ArrowFunctionExpression"
  ) {
    return;
  }
  if (node.type === "ReturnStatement") {
    out.push(node);
    return;
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === "parent") continue;
    if (Array.isArray(value)) {
      for (const child of value) collectDirectReturnNodes(child, out);
    } else if (value !== null && typeof value === "object") {
      collectDirectReturnNodes(value, out);
    }
  }
};

const checkFreezeServiceTagHelper = (repoRoot, problems) => {
  const rel = "src/shared/type-guards.ts";
  const fullPath = path.join(repoRoot, rel);
  if (!existsSync(fullPath)) {
    problems.push(`singletonFreezeProblems: missing ${rel}`);
    return;
  }
  let ast;
  try {
    ({ ast } = tseslint.parser.parseForESLint(readFileSync(fullPath, "utf8"), {
      sourceType: "module",
    }));
  } catch {
    problems.push(`singletonFreezeProblems: failed to parse ${rel}`);
    return;
  }
  let helperFn = null;
  for (const stmt of ast.body) {
    if (stmt.type !== "ExportNamedDeclaration" || stmt.exportKind === "type") {
      continue;
    }
    const decl = stmt.declaration;
    if (decl?.type === "FunctionDeclaration" && decl.id?.name === "freezeServiceTag") {
      helperFn = decl;
      break;
    }
    if (decl?.type === "VariableDeclaration") {
      for (const item of decl.declarations) {
        if (
          item.id?.type === "Identifier" &&
          item.id.name === "freezeServiceTag" &&
          (item.init?.type === "ArrowFunctionExpression" || item.init?.type === "FunctionExpression")
        ) {
          helperFn = item.init;
          break;
        }
      }
    }
  }
  if (helperFn === null) {
    problems.push(`${rel} must define and export freezeServiceTag`);
    return;
  }
  const firstParam = helperFn.params?.[0];
  const paramName =
    firstParam?.type === "Identifier"
      ? firstParam.name
      : firstParam?.type === "AssignmentPattern" && firstParam.left?.type === "Identifier"
        ? firstParam.left.name
        : null;
  if (paramName === null) {
    problems.push(`${rel} freezeServiceTag must accept a named tag parameter`);
    return;
  }
  const parentVars = new Set();
  const parentProtoVars = new Set();
  walkAstNodes(helperFn.body, (node) => {
    if (node.type === "VariableDeclarator" && node.id?.type === "Identifier") {
      if (isObjectMethodCall(node.init, "getPrototypeOf")) {
        const arg = node.init.arguments[0];
        if (arg?.type === "Identifier" && arg.name === paramName) {
          parentVars.add(node.id.name);
        } else if (isPrototypeMemberOf(arg, paramName)) {
          parentProtoVars.add(node.id.name);
        }
      } else if (
        node.init?.type === "MemberExpression" &&
        !node.init.computed &&
        node.init.object?.type === "Identifier" &&
        parentVars.has(node.init.object.name) &&
        node.init.property?.type === "Identifier" &&
        node.init.property.name === "prototype"
      ) {
        parentProtoVars.add(node.id.name);
      }
    }
  });
  let freezesTag = false;
  let freezesTagProto = false;
  let freezesParent = false;
  let freezesParentProto = false;
  walkAstNodes(helperFn.body, (node) => {
    if (!isObjectFreezeCall(node)) {
      return;
    }
    const arg = node.arguments[0];
    if (arg?.type === "Identifier" && arg.name === paramName) {
      freezesTag = true;
    } else if (isPrototypeMemberOf(arg, paramName)) {
      freezesTagProto = true;
    } else if (
      (arg?.type === "Identifier" && parentVars.has(arg.name)) ||
      (isObjectMethodCall(arg, "getPrototypeOf") &&
        arg.arguments[0]?.type === "Identifier" &&
        arg.arguments[0].name === paramName)
    ) {
      freezesParent = true;
    } else if (
      (arg?.type === "Identifier" && parentProtoVars.has(arg.name)) ||
      (isObjectMethodCall(arg, "getPrototypeOf") &&
        isPrototypeMemberOf(arg.arguments[0], paramName)) ||
      (arg?.type === "MemberExpression" &&
        !arg.computed &&
        arg.object?.type === "Identifier" &&
        parentVars.has(arg.object.name) &&
        arg.property?.type === "Identifier" &&
        arg.property.name === "prototype")
    ) {
      freezesParentProto = true;
    }
  });
  if (!freezesTagProto) {
    problems.push(`${rel} freezeServiceTag must call Object.freeze(${paramName}.prototype)`);
  }
  if (!freezesTag) {
    problems.push(`${rel} freezeServiceTag must call Object.freeze(${paramName})`);
  }
  if (!freezesParentProto) {
    problems.push(`${rel} freezeServiceTag must freeze parent prototype (Object.getPrototypeOf(${paramName}.prototype))`);
  }
  if (!freezesParent) {
    problems.push(`${rel} freezeServiceTag must freeze parent KeyClass (Object.getPrototypeOf(${paramName}))`);
  }
};

const checkFreezeErrorClassHelper = (repoRoot, problems) => {
  const rel = "src/shared/type-guards.ts";
  const fullPath = path.join(repoRoot, rel);
  if (!existsSync(fullPath)) {
    problems.push(`singletonFreezeProblems: missing ${rel}`);
    return;
  }
  let ast;
  try {
    ({ ast } = tseslint.parser.parseForESLint(readFileSync(fullPath, "utf8"), {
      sourceType: "module",
    }));
  } catch {
    problems.push(`singletonFreezeProblems: failed to parse ${rel}`);
    return;
  }
  let helperFn = null;
  for (const stmt of ast.body) {
    if (stmt.type !== "ExportNamedDeclaration" || stmt.exportKind === "type") {
      continue;
    }
    const decl = stmt.declaration;
    if (decl?.type === "FunctionDeclaration" && decl.id?.name === "freezeErrorClass") {
      helperFn = decl;
      break;
    }
    if (decl?.type === "VariableDeclaration") {
      for (const item of decl.declarations) {
        if (
          item.id?.type === "Identifier" &&
          item.id.name === "freezeErrorClass" &&
          (item.init?.type === "ArrowFunctionExpression" || item.init?.type === "FunctionExpression")
        ) {
          helperFn = item.init;
          break;
        }
      }
    }
  }
  if (helperFn === null) {
    problems.push(`${rel} must define and export freezeErrorClass`);
    return;
  }
  const firstParam = helperFn.params?.[0];
  const paramName =
    firstParam?.type === "Identifier"
      ? firstParam.name
      : firstParam?.type === "AssignmentPattern" && firstParam.left?.type === "Identifier"
        ? firstParam.left.name
        : null;
  if (paramName === null) {
    problems.push(`${rel} freezeErrorClass must accept a named error class parameter`);
    return;
  }
  const ancestorCtorVars = new Set();
  const ancestorProtoVars = new Set();
  walkAstNodes(helperFn.body, (node) => {
    if (node.type === "VariableDeclarator" && node.id?.type === "Identifier") {
      if (isObjectMethodCall(node.init, "getPrototypeOf")) {
        const arg = node.init.arguments[0];
        if (arg?.type === "Identifier" && arg.name === paramName) {
          ancestorCtorVars.add(node.id.name);
        } else if (isPrototypeMemberOf(arg, paramName)) {
          ancestorProtoVars.add(node.id.name);
        }
      }
    }
  });
  let freezesCtor = false;
  let freezesCtorProto = false;
  let freezesAncestorCtor = false;
  let freezesAncestorProto = false;
  let hasAncestorWalkLoop = false;
  walkAstNodes(helperFn.body, (node) => {
    if (
      node.type === "ForStatement" ||
      node.type === "WhileStatement" ||
      node.type === "DoWhileStatement"
    ) {
      hasAncestorWalkLoop = true;
    }
    if (!isObjectFreezeCall(node)) {
      return;
    }
    const arg = node.arguments[0];
    if (arg?.type === "Identifier" && arg.name === paramName) {
      freezesCtor = true;
    } else if (isPrototypeMemberOf(arg, paramName)) {
      freezesCtorProto = true;
    } else if (
      (arg?.type === "Identifier" && ancestorCtorVars.has(arg.name)) ||
      (isObjectMethodCall(arg, "getPrototypeOf") &&
        arg.arguments[0]?.type === "Identifier" &&
        arg.arguments[0].name === paramName)
    ) {
      freezesAncestorCtor = true;
    } else if (
      (arg?.type === "Identifier" && ancestorProtoVars.has(arg.name)) ||
      (isObjectMethodCall(arg, "getPrototypeOf") &&
        isPrototypeMemberOf(arg.arguments[0], paramName))
    ) {
      freezesAncestorProto = true;
    }
  });
  if (!freezesCtorProto) {
    problems.push(`${rel} freezeErrorClass must call Object.freeze(${paramName}.prototype)`);
  }
  if (!freezesCtor) {
    problems.push(`${rel} freezeErrorClass must call Object.freeze(${paramName})`);
  }
  if (!freezesAncestorProto) {
    problems.push(
      `${rel} freezeErrorClass must freeze 1-hop parent prototype (Object.getPrototypeOf(${paramName}.prototype))`,
    );
  }
  if (!freezesAncestorCtor) {
    problems.push(
      `${rel} freezeErrorClass must freeze 1-hop parent constructor (Object.getPrototypeOf(${paramName}))`,
    );
  }
  if (hasAncestorWalkLoop) {
    problems.push(
      `${rel} freezeErrorClass must stop at 1 hop and must not loop into shared Data.Error / YieldableError bases`,
    );
  }
};

export const singletonFreezeProblems = (repoRoot = root) => {
  const problems = [];
  checkFreezeServiceTagHelper(repoRoot, problems);
  checkFreezeErrorClassHelper(repoRoot, problems);

  const srcDir = path.join(repoRoot, "src");
  const srcFiles = [];
  walkTsFiles(srcDir, srcFiles, problems, repoRoot);

  const astByRel = new Map();
  const discoveredTags = new Set();
  const discoveredTaggedErrors = new Set();

  for (const filePath of srcFiles) {
    const rel = path.relative(repoRoot, filePath).replaceAll("\\", "/");
    if (/\.d\./i.test(path.basename(filePath))) {
      continue;
    }
    let ast;
    try {
      ({ ast } = tseslint.parser.parseForESLint(readFileSync(filePath, "utf8"), {
        sourceType: "module",
      }));
    } catch {
      problems.push(`singletonFreezeProblems: failed to parse ${rel}`);
      continue;
    }
    astByRel.set(rel, ast);

    const topLevelFrozenTags = new Set();
    const topLevelFrozenErrors = new Set();
    for (const stmt of ast.body) {
      if (
        stmt.type === "ExpressionStatement" &&
        stmt.expression?.type === "CallExpression" &&
        stmt.expression.callee?.type === "Identifier" &&
        stmt.expression.arguments.length === 1 &&
        stmt.expression.arguments[0]?.type === "Identifier"
      ) {
        if (stmt.expression.callee.name === "freezeServiceTag") {
          topLevelFrozenTags.add(stmt.expression.arguments[0].name);
        } else if (stmt.expression.callee.name === "freezeErrorClass") {
          topLevelFrozenErrors.add(stmt.expression.arguments[0].name);
        }
      }
    }

    walkAstNodes(ast, (node) => {
      if (node.type === "ClassDeclaration" && isContextServiceSuperClass(node.superClass)) {
        const tagName = node.id?.name ?? "<anonymous>";
        discoveredTags.add(tagName);
        if (!topLevelFrozenTags.has(tagName)) {
          problems.push(
            `${rel} Context.Service tag '${tagName}' must call top-level freezeServiceTag(${tagName})`,
          );
        }
      } else if (
        node.type === "ClassDeclaration" &&
        isDataTaggedErrorSuperClass(node.superClass)
      ) {
        const errName = node.id?.name ?? "<anonymous>";
        discoveredTaggedErrors.add(errName);
        if (!topLevelFrozenErrors.has(errName)) {
          problems.push(
            `${rel} Data.TaggedError class '${errName}' must call top-level freezeErrorClass(${errName})`,
          );
        }
      }
    });
  }

  for (const requiredTag of KNOWN_SERVICE_TAGS) {
    if (!discoveredTags.has(requiredTag)) {
      problems.push(
        `singletonFreezeProblems: expected Context.Service tag '${requiredTag}' was not found in src/`,
      );
    }
  }

  for (const requiredError of KNOWN_TAGGED_ERRORS) {
    if (!discoveredTaggedErrors.has(requiredError)) {
      problems.push(
        `singletonFreezeProblems: expected Data.TaggedError class '${requiredError}' was not found in src/`,
      );
    }
  }

  for (const entry of FROZEN_SINGLETON_EXPORTS) {
    const ast = astByRel.get(entry.rel);
    if (ast === undefined) {
      problems.push(
        `singletonFreezeProblems: missing ${entry.rel} for frozen export '${entry.name}'`,
      );
      continue;
    }
    let exportInit = null;
    let found = false;
    for (const stmt of ast.body) {
      if (stmt.type !== "ExportNamedDeclaration" || stmt.exportKind === "type") {
        continue;
      }
      const decl = stmt.declaration;
      if (decl?.type === "VariableDeclaration") {
        for (const item of decl.declarations) {
          if (item.id?.type === "Identifier" && item.id.name === entry.name) {
            found = true;
            exportInit = item.init;
          }
        }
      } else if (decl?.type === "FunctionDeclaration" && decl.id?.name === entry.name) {
        found = true;
        exportInit = decl;
      }
    }
    if (!found || exportInit === null) {
      problems.push(`${entry.rel} must export ${entry.name}`);
      continue;
    }
    if (entry.kind === "value") {
      if (!isObjectFreezeCall(exportInit)) {
        problems.push(`${entry.rel} export '${entry.name}' must wrap its value in Object.freeze(...)`);
      }
    } else {
      const fn =
        exportInit.type === "ArrowFunctionExpression" ||
        exportInit.type === "FunctionExpression" ||
        exportInit.type === "FunctionDeclaration"
          ? exportInit
          : null;
      if (fn === null) {
        problems.push(`${entry.rel} export '${entry.name}' must be a factory function returning Object.freeze(...)`);
        continue;
      }
      if (fn.body?.type !== "BlockStatement") {
        if (!isObjectFreezeCall(fn.body)) {
          problems.push(
            `${entry.rel} factory '${entry.name}' must wrap its returned value in Object.freeze(...)`,
          );
        }
      } else {
        const returns = [];
        collectDirectReturnNodes(fn.body, returns);
        if (returns.length === 0 || !returns.every((ret) => isObjectFreezeCall(ret.argument))) {
          problems.push(
            `${entry.rel} factory '${entry.name}' must wrap every returned value in Object.freeze(...)`,
          );
        }
      }
    }
  }

  return problems;
};

export const fenceProblems = async (configLoader = requireConfig, repoRoot = root) => {
  const problems = [
    ...sourceTreeProblems(repoRoot),
    ...capabilityExportProblems(CAPABILITY_RUNNER_RESTRICTIONS, repoRoot),
    ...packageAllowlistProblems(ALLOWED_SRC_PACKAGES, repoRoot),
    ...codegenFlagProblems(repoRoot),
    ...scriptsContainmentProblems(repoRoot),
    ...npmrcProblems(repoRoot),
    ...singletonFreezeProblems(repoRoot),
  ];
  for (const requiredLockFile of [
    ".npmrc",
    "scripts/bootstrap-codegen.mjs",
    "scripts/bootstrap-harden.mjs",
    "scripts/cli-review.mjs",
    "scripts/cli-runtime.d.mts",
    "scripts/cli-runtime.mjs",
    "scripts/effect-containment.d.mts",
    "scripts/effect-containment.mjs",
    "scripts/eslint-worker.mjs",
    "scripts/fence-constants.d.mts",
    "scripts/fence-constants.mjs",
    "scripts/harden-intrinsics.d.mts",
    "scripts/harden-intrinsics.mjs",
    "scripts/ironcage-cli-main.mjs",
    "src/security/pii.ts",
    "tests/fence/dist-eval-preload.mjs",
    "tests/fence/harden-preload.mjs",
    "tests/fence/singleton-hostile-probe.mjs",
    "tests/review/cli-harness.d.mts",
  ]) {
    if (!LOCK_FILES.includes(requiredLockFile)) {
      problems.push(`LOCK_FILES must include ${requiredLockFile}`);
    }
  }
  if (HTTP_TRANSPORT_WIRING_FILES.length !== EXACT_WIRING.length || !EXACT_WIRING.every((f) => HTTP_TRANSPORT_WIRING_FILES.includes(f))) {
    problems.push("HTTP_TRANSPORT_WIRING_FILES must stay limited to src/decision/provider.ts and src/review/llm-provider.ts");
  }
  if (AUDITED_TYPE_GUARD_FILES.length !== EXACT_TYPE_GUARDS.length || AUDITED_TYPE_GUARD_FILES[0] !== EXACT_TYPE_GUARDS[0]) {
    problems.push("AUDITED_TYPE_GUARD_FILES must stay limited to src/shared/type-guards.ts");
  }
  if (AUDITED_TEST_HARNESS_FILES.length !== EXACT_TEST_HARNESS.length || AUDITED_TEST_HARNESS_FILES[0] !== EXACT_TEST_HARNESS[0]) {
    problems.push("AUDITED_TEST_HARNESS_FILES must stay limited to tests/review/cli-harness.mjs");
  }
  if (!LOCK_FILES.includes("src/shared/type-guards.ts")) {
    problems.push("LOCK_FILES must include src/shared/type-guards.ts");
  }
  if (!LOCK_FILES.includes("tests/review/cli-harness.mjs")) {
    problems.push("LOCK_FILES must include tests/review/cli-harness.mjs");
  }
  if (
    !Array.isArray(ALLOWED_SRC_EFFECT_IMPORTS) ||
    !Object.isFrozen(ALLOWED_SRC_EFFECT_IMPORTS) ||
    ALLOWED_SRC_EFFECT_IMPORTS.length !== EXACT_EFFECT_ALLOWLIST.length ||
    !EXACT_EFFECT_ALLOWLIST.every((name) => ALLOWED_SRC_EFFECT_IMPORTS.includes(name)) ||
    !ALLOWED_SRC_EFFECT_IMPORTS.every((name) => EXACT_EFFECT_ALLOWLIST.includes(name))
  ) {
    problems.push(
      `ALLOWED_SRC_EFFECT_IMPORTS in scripts/fence-constants.mjs must be frozen and match ${EXACT_EFFECT_ALLOWLIST.join(", ")}`,
    );
  }
  const expectedBuiltinHostGlobals = new Set([
    ...LOCKED_HOST_GLOBAL_NAMES,
    ...UNLOCKED_GLOBAL_BINDING_ALLOWLIST,
  ]);
  const actualBuiltinHostGlobals = new Set(BUILTIN_HOST_GLOBAL_NAMES);
  if (
    actualBuiltinHostGlobals.size !== expectedBuiltinHostGlobals.size ||
    [...expectedBuiltinHostGlobals].some((name) => !actualBuiltinHostGlobals.has(name)) ||
    [...actualBuiltinHostGlobals].some((name) => !expectedBuiltinHostGlobals.has(name))
  ) {
    problems.push(
      "BUILTIN_HOST_GLOBAL_NAMES in scripts/fence-policy.mjs drifted from LOCKED_HOST_GLOBAL_NAMES + UNLOCKED_GLOBAL_BINDING_ALLOWLIST in scripts/harden-intrinsics.mjs",
    );
  }
  const expectedBuiltinGlobals = new Set([
    ...EXPLICIT_INTRINSIC_NAMES,
    ...BUILTIN_HOST_GLOBAL_NAMES,
  ]);
  if (
    BUILTIN_GLOBAL_NAMES.size !== expectedBuiltinGlobals.size ||
    [...expectedBuiltinGlobals].some((name) => !BUILTIN_GLOBAL_NAMES.has(name))
  ) {
    problems.push("BUILTIN_GLOBAL_NAMES in scripts/fence-policy.mjs drifted from EXPLICIT_INTRINSIC_NAMES");
  }
  if (
    !Array.isArray(UNLOCKED_GLOBAL_BINDING_ALLOWLIST) ||
    UNLOCKED_GLOBAL_BINDING_ALLOWLIST.length !== 1 ||
    UNLOCKED_GLOBAL_BINDING_ALLOWLIST[0] !== "process"
  ) {
    problems.push(
      'UNLOCKED_GLOBAL_BINDING_ALLOWLIST in scripts/harden-intrinsics.mjs must equal ["process"] exactly',
    );
  }
  const expectedExemptGlobals = ["process", "console", "globalThis", "global"];
  if (
    !Array.isArray(VALUE_FREEZE_EXEMPT_GLOBALS) ||
    !Object.isFrozen(VALUE_FREEZE_EXEMPT_GLOBALS) ||
    VALUE_FREEZE_EXEMPT_GLOBALS.length !== expectedExemptGlobals.length ||
    expectedExemptGlobals.some((name, index) => VALUE_FREEZE_EXEMPT_GLOBALS[index] !== name)
  ) {
    problems.push(
      'VALUE_FREEZE_EXEMPT_GLOBALS in scripts/harden-intrinsics.mjs must be frozen and equal ["process", "console", "globalThis", "global"]',
    );
  }
  const EXPECTED_UNLOCK_ELIGIBLE_HOST_GLOBALS = [
    "fetch",
    "setTimeout",
    "clearTimeout",
    "setInterval",
    "clearInterval",
  ];
  if (
    !Array.isArray(UNLOCK_ELIGIBLE_HOST_GLOBALS) ||
    !Object.isFrozen(UNLOCK_ELIGIBLE_HOST_GLOBALS) ||
    UNLOCK_ELIGIBLE_HOST_GLOBALS.length !== EXPECTED_UNLOCK_ELIGIBLE_HOST_GLOBALS.length ||
    !EXPECTED_UNLOCK_ELIGIBLE_HOST_GLOBALS.every((name) =>
      UNLOCK_ELIGIBLE_HOST_GLOBALS.includes(name),
    )
  ) {
    problems.push(
      `UNLOCK_ELIGIBLE_HOST_GLOBALS in scripts/harden-intrinsics.mjs must be frozen and equal ${JSON.stringify(EXPECTED_UNLOCK_ELIGIBLE_HOST_GLOBALS)}`,
    );
  }
  const EXPECTED_DENYLIST_BASELINE = [
    // 50 ECMAScript / Node intrinsics (independent committed literal baseline)
    "AggregateError",
    "Array",
    "ArrayBuffer",
    "Atomics",
    "BigInt",
    "BigInt64Array",
    "BigUint64Array",
    "Boolean",
    "Buffer",
    "DataView",
    "Date",
    "Error",
    "EvalError",
    "FinalizationRegistry",
    "Float32Array",
    "Float64Array",
    "Function",
    "Int16Array",
    "Int32Array",
    "Int8Array",
    "Intl",
    "Iterator",
    "JSON",
    "Map",
    "Math",
    "Number",
    "Object",
    "Promise",
    "Proxy",
    "RangeError",
    "ReferenceError",
    "Reflect",
    "RegExp",
    "Set",
    "SharedArrayBuffer",
    "String",
    "Symbol",
    "SyntaxError",
    "TypeError",
    "URIError",
    "URL",
    "URLSearchParams",
    "Uint16Array",
    "Uint32Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "WeakMap",
    "WeakRef",
    "WeakSet",
    "WebAssembly",
    // 47 Web / Node platform intrinsics
    "AbortController",
    "AbortSignal",
    "Blob",
    "BroadcastChannel",
    "ByteLengthQueuingStrategy",
    "CompressionStream",
    "CountQueuingStrategy",
    "Crypto",
    "CryptoKey",
    "CustomEvent",
    "DOMException",
    "DecompressionStream",
    "Event",
    "EventTarget",
    "File",
    "FormData",
    "Headers",
    "MessageChannel",
    "MessageEvent",
    "MessagePort",
    "Navigator",
    "Performance",
    "PerformanceEntry",
    "PerformanceMark",
    "PerformanceMeasure",
    "PerformanceObserver",
    "PerformanceObserverEntryList",
    "PerformanceResourceTiming",
    "ReadableByteStreamController",
    "ReadableStream",
    "ReadableStreamBYOBReader",
    "ReadableStreamBYOBRequest",
    "ReadableStreamDefaultController",
    "ReadableStreamDefaultReader",
    "Request",
    "Response",
    "SubtleCrypto",
    "TextDecoder",
    "TextDecoderStream",
    "TextEncoder",
    "TextEncoderStream",
    "TransformStream",
    "TransformStreamDefaultController",
    "WebSocket",
    "WritableStream",
    "WritableStreamDefaultController",
    "WritableStreamDefaultWriter",
    // 18 crown jewels
    "eval",
    "globalThis",
    "global",
    "process",
    "crypto",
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
    "__zod_globalConfig",
    "__zod_globalRegistry",
    // 8 non-eligible host globals
    "atob",
    "btoa",
    "clearImmediate",
    "console",
    "navigator",
    "performance",
    "queueMicrotask",
    "setImmediate",
  ];
  const fnToStringCheck = Function.prototype.toString;
  const nativeCodeCheckRe = /\{\s*\[native code\]\s*\}\s*$/;
  const provenanceNativeNames = [];
  for (const key of Reflect.ownKeys(globalThis)) {
    if (
      typeof key !== "string" ||
      expectedExemptGlobals.includes(key) ||
      EXPECTED_UNLOCK_ELIGIBLE_HOST_GLOBALS.includes(key)
    ) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, key);
    if (desc === undefined || !("value" in desc)) {
      continue;
    }
    const val = desc.value;
    if (typeof val === "function") {
      try {
        if (nativeCodeCheckRe.test(fnToStringCheck.call(val))) {
          provenanceNativeNames.push(key);
        } else if (
          "prototype" in val &&
          val.prototype !== null &&
          (typeof val.prototype === "object" || typeof val.prototype === "function") &&
          Object.getOwnPropertyDescriptor(val.prototype, Symbol.toStringTag) !== undefined
        ) {
          provenanceNativeNames.push(key);
        }
      } catch {
        // ignore exotic functions
      }
    }
  }
  if (!Array.isArray(LOCKED_GLOBAL_CROWN_JEWELS) || !Object.isFrozen(LOCKED_GLOBAL_CROWN_JEWELS)) {
    problems.push("LOCKED_GLOBAL_CROWN_JEWELS in scripts/harden-intrinsics.mjs must be a frozen array");
  }
  if (!Array.isArray(LOCKED_GLOBAL_DENYLIST) || !Object.isFrozen(LOCKED_GLOBAL_DENYLIST)) {
    problems.push("LOCKED_GLOBAL_DENYLIST in scripts/harden-intrinsics.mjs must be a frozen array");
  } else {
    const denylistSet = new Set(LOCKED_GLOBAL_DENYLIST);
    const requiredDenylistMembers = new Set([
      ...EXPECTED_DENYLIST_BASELINE,
      ...(Array.isArray(LOCKED_GLOBAL_CROWN_JEWELS) ? LOCKED_GLOBAL_CROWN_JEWELS : []),
      ...provenanceNativeNames,
    ]);
    for (const requiredName of requiredDenylistMembers) {
      if (!denylistSet.has(requiredName)) {
        problems.push(
          `LOCKED_GLOBAL_DENYLIST in scripts/harden-intrinsics.mjs is missing required global '${requiredName}'`,
        );
      }
    }
    const unlockableHostGlobals = LOCKED_HOST_GLOBAL_NAMES.filter(
      (name) => !denylistSet.has(name),
    );
    const eligibleSet = new Set(UNLOCK_ELIGIBLE_HOST_GLOBALS);
    const unlockableSet = new Set(unlockableHostGlobals);
    if (
      unlockableSet.size !== eligibleSet.size ||
      [...eligibleSet].some((name) => !unlockableSet.has(name)) ||
      [...unlockableSet].some((name) => !eligibleSet.has(name))
    ) {
      problems.push(
        `Non-denylisted LOCKED_HOST_GLOBAL_NAMES (${JSON.stringify([...unlockableSet].sort())}) must equal UNLOCK_ELIGIBLE_HOST_GLOBALS (${JSON.stringify([...eligibleSet].sort())})`,
      );
    }
  }
  const lockedGlobalCoverage = new Set([
    ...EXPLICIT_INTRINSIC_NAMES,
    ...LOCKED_HOST_GLOBAL_NAMES,
  ]);
  for (const requiredGlobal of [
    "URL",
    "URLSearchParams",
    "Buffer",
    "JSON",
    "Math",
    "Reflect",
    "Intl",
    "Atomics",
    "WebAssembly",
    "crypto",
    "performance",
    "navigator",
    "setTimeout",
    "clearTimeout",
    "setInterval",
    "clearInterval",
    "setImmediate",
    "clearImmediate",
    "queueMicrotask",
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
    "console",
    "eval",
    "globalThis",
    "global",
    "__zod_globalConfig",
    "__zod_globalRegistry",
  ]) {
    if (!lockedGlobalCoverage.has(requiredGlobal)) {
      problems.push(
        `EXPLICIT_INTRINSIC_NAMES + LOCKED_HOST_GLOBAL_NAMES must cover globalThis binding '${requiredGlobal}'`,
      );
    }
  }
  const hardenIntrinsicsPath = path.join(repoRoot, "scripts/harden-intrinsics.mjs");
  if (existsSync(hardenIntrinsicsPath)) {
    let locksGlobalDescriptors = false;
    let lockHelperUsesReflectOwnKeys = false;
    let hardenIntrinsicsUsesReflectOwnKeys = false;
    let inspectUsesReflectOwnKeys = false;
    let hardenIntrinsicsCallsLockHelper = false;
    let hardenZodCallsLockHelper = false;
    let discoveryNamespacesSpreadsAllowlist = false;
    let hardenImportsCliRuntime = false;
    try {
      const { ast: hardenAst } = tseslint.parser.parseForESLint(
        readFileSync(hardenIntrinsicsPath, "utf8"),
        { sourceType: "module" },
      );
      for (const stmt of hardenAst.body) {
        if (
          stmt.type === "ImportDeclaration" ||
          stmt.type === "ExportAllDeclaration" ||
          (stmt.type === "ExportNamedDeclaration" && stmt.source !== null)
        ) {
          const spec = literalString(stmt.source);
          if (spec !== null && spec.includes("cli-runtime")) {
            hardenImportsCliRuntime = true;
          }
        }
      }
      const usesReflectOwnKeysGlobalThis = (fnNode) => {
        let found = false;
        walkAstNodes(fnNode, (node) => {
          if (
            node.type === "CallExpression" &&
            node.callee?.type === "MemberExpression" &&
            !node.callee.computed &&
            node.callee.object?.type === "Identifier" &&
            node.callee.object.name === "Reflect" &&
            node.callee.property?.type === "Identifier" &&
            node.callee.property.name === "ownKeys" &&
            node.arguments.length >= 1 &&
            node.arguments[0]?.type === "Identifier" &&
            node.arguments[0].name === "globalThis"
          ) {
            found = true;
          }
        });
        return found;
      };
      const callsLockHelper = (fnNode) => {
        let found = false;
        walkAstNodes(fnNode, (node) => {
          if (
            node.type === "CallExpression" &&
            node.callee?.type === "Identifier" &&
            node.callee.name === "lockGlobalThisBindings"
          ) {
            found = true;
          }
        });
        return found;
      };
      const definesLockedGlobalDescriptor = (fnNode) => {
        let found = false;
        walkAstNodes(fnNode, (node) => {
          if (
            isObjectMethodCall(node, "defineProperty") &&
            node.arguments.length >= 3 &&
            node.arguments[0]?.type === "Identifier" &&
            node.arguments[0].name === "globalThis" &&
            node.arguments[1]?.type === "Identifier" &&
            node.arguments[2]?.type === "ObjectExpression"
          ) {
            const props = node.arguments[2].properties;
            const hasValue = props.some((p) => propKeyName(p) === "value");
            const writableFalse = props.some(
              (p) =>
                propKeyName(p) === "writable" &&
                p.value?.type === "Literal" &&
                p.value.value === false,
            );
            const configurableFalse = props.some(
              (p) =>
                propKeyName(p) === "configurable" &&
                p.value?.type === "Literal" &&
                p.value.value === false,
            );
            if (hasValue && writableFalse && configurableFalse) {
              found = true;
            }
          }
        });
        return found;
      };
      let lockHelperFn = null;
      let hardenIntrinsicsFn = null;
      let hardenZodGlobalsFn = null;
      let inspectIntrinsicFn = null;
      let discoveryNamespacesInit = null;
      for (const stmt of hardenAst.body) {
        const declList =
          stmt.type === "VariableDeclaration"
            ? stmt.declarations
            : stmt.type === "ExportNamedDeclaration" && stmt.declaration?.type === "VariableDeclaration"
              ? stmt.declaration.declarations
              : [];
        for (const decl of declList) {
          if (decl.id?.type !== "Identifier") {
            continue;
          }
          if (decl.id.name === "lockGlobalThisBindings") {
            lockHelperFn = decl.init;
          } else if (decl.id.name === "hardenIntrinsics") {
            hardenIntrinsicsFn = decl.init;
          } else if (decl.id.name === "hardenZodGlobals") {
            hardenZodGlobalsFn = decl.init;
          } else if (decl.id.name === "inspectIntrinsicFreezeStatus") {
            inspectIntrinsicFn = decl.init;
          } else if (
            stmt.type === "ExportNamedDeclaration" &&
            decl.id.name === "DISCOVERY_EFFECT_NAMESPACE_NAMES"
          ) {
            discoveryNamespacesInit = decl.init;
          }
        }
      }
      if (
        discoveryNamespacesInit !== null &&
        isObjectMethodCall(discoveryNamespacesInit, "freeze")
      ) {
        walkAstNodes(discoveryNamespacesInit, (node) => {
          if (
            node.type === "SpreadElement" &&
            node.argument?.type === "Identifier" &&
            node.argument.name === "ALLOWED_SRC_EFFECT_IMPORTS"
          ) {
            discoveryNamespacesSpreadsAllowlist = true;
          }
        });
      }
      if (lockHelperFn !== null) {
        locksGlobalDescriptors = definesLockedGlobalDescriptor(lockHelperFn);
        lockHelperUsesReflectOwnKeys = usesReflectOwnKeysGlobalThis(lockHelperFn);
      }
      if (hardenIntrinsicsFn !== null) {
        hardenIntrinsicsCallsLockHelper = callsLockHelper(hardenIntrinsicsFn);
        hardenIntrinsicsUsesReflectOwnKeys = usesReflectOwnKeysGlobalThis(hardenIntrinsicsFn);
        if (!locksGlobalDescriptors && definesLockedGlobalDescriptor(hardenIntrinsicsFn)) {
          locksGlobalDescriptors = true;
          lockHelperUsesReflectOwnKeys =
            lockHelperUsesReflectOwnKeys || usesReflectOwnKeysGlobalThis(hardenIntrinsicsFn);
          hardenIntrinsicsCallsLockHelper = true;
        }
      }
      if (hardenZodGlobalsFn !== null) {
        hardenZodCallsLockHelper = callsLockHelper(hardenZodGlobalsFn);
      }
      if (inspectIntrinsicFn !== null) {
        inspectUsesReflectOwnKeys = usesReflectOwnKeysGlobalThis(inspectIntrinsicFn);
      }
    } catch {
      locksGlobalDescriptors = false;
      lockHelperUsesReflectOwnKeys = false;
      hardenIntrinsicsUsesReflectOwnKeys = false;
      inspectUsesReflectOwnKeys = false;
      hardenIntrinsicsCallsLockHelper = false;
      hardenZodCallsLockHelper = false;
    }
    if (!locksGlobalDescriptors || !hardenIntrinsicsCallsLockHelper || !hardenZodCallsLockHelper) {
      problems.push(
        "scripts/harden-intrinsics.mjs must redefine globalThis descriptors with writable: false and configurable: false in hardenIntrinsics and hardenZodGlobals via lockGlobalThisBindings",
      );
    }
    if (!lockHelperUsesReflectOwnKeys) {
      problems.push(
        "scripts/harden-intrinsics.mjs must iterate Reflect.ownKeys(globalThis) when locking globalThis bindings (including symbol-keyed globals)",
      );
    }
    if (!hardenIntrinsicsUsesReflectOwnKeys || !inspectUsesReflectOwnKeys) {
      problems.push(
        "scripts/harden-intrinsics.mjs must enumerate Reflect.ownKeys(globalThis) for provenance-based native intrinsic verification and symbol-keyed binding inspection in hardenIntrinsics and inspectIntrinsicFreezeStatus",
      );
    }
    if (!discoveryNamespacesSpreadsAllowlist) {
      problems.push(
        "DISCOVERY_EFFECT_NAMESPACE_NAMES in scripts/harden-intrinsics.mjs must be Object.freeze(...) spreading ALLOWED_SRC_EFFECT_IMPORTS",
      );
    }
    if (hardenImportsCliRuntime) {
      problems.push(
        "scripts/harden-intrinsics.mjs must not import scripts/cli-runtime.mjs (use the internal CLI containment registry in scripts/effect-containment.mjs)",
      );
    }
  }
  const fenceConstantsPath = path.join(repoRoot, "scripts/fence-constants.mjs");
  if (existsSync(fenceConstantsPath)) {
    const { ast: constantsAst } = tseslint.parser.parseForESLint(
      readFileSync(fenceConstantsPath, "utf8"),
      { sourceType: "module" },
    );
    for (const stmt of constantsAst.body) {
      if (
        stmt.type === "ImportDeclaration" ||
        stmt.type === "ExportAllDeclaration" ||
        (stmt.type === "ExportNamedDeclaration" && stmt.source !== null)
      ) {
        problems.push(
          `scripts/fence-constants.mjs must have zero module imports (found '${literalString(stmt.source) ?? "<unknown>"}')`,
        );
      }
    }
  }
  for (const leafConsumerRel of ["scripts/fence-policy.mjs", "scripts/fence-invariants.mjs"]) {
    const leafConsumerPath = path.join(repoRoot, leafConsumerRel);
    if (!existsSync(leafConsumerPath)) {
      continue;
    }
    const { ast: leafAst } = tseslint.parser.parseForESLint(
      readFileSync(leafConsumerPath, "utf8"),
      { sourceType: "module" },
    );
    for (const stmt of leafAst.body) {
      if (
        stmt.type === "ImportDeclaration" ||
        stmt.type === "ExportAllDeclaration" ||
        (stmt.type === "ExportNamedDeclaration" && stmt.source !== null)
      ) {
        const spec = literalString(stmt.source);
        if (spec !== null && spec.includes("harden-intrinsics")) {
          problems.push(
            `${leafConsumerRel} must not import scripts/harden-intrinsics.mjs (import shared constants from ./fence-constants.mjs)`,
          );
        }
      }
    }
  }
  for (const [flagName, value] of Object.entries(TS_TYPE_FLAGS)) {
    if (ts.TypeFlags[flagName] !== value) {
      problems.push(`TS_TYPE_FLAGS.${flagName} drifted from TypeScript TypeFlags`);
    }
  }
  for (const [flagName, value] of Object.entries(TS_SYMBOL_FLAGS)) {
    if (ts.SymbolFlags[flagName] !== value) {
      problems.push(`TS_SYMBOL_FLAGS.${flagName} drifted from TypeScript SymbolFlags`);
    }
  }
  if (TS_INDEX_KIND_NUMBER !== ts.IndexKind.Number) {
    problems.push("TS_INDEX_KIND_NUMBER drifted from TypeScript IndexKind.Number");
  }
  const typeGuardsPath = path.join(repoRoot, "src/shared/type-guards.ts");
  if (existsSync(typeGuardsPath)) {
    const typeGuardExports = readValueExports(typeGuardsPath);
    if (typeGuardExports.has("makeSealedClassifiedBoxGuard")) {
      problems.push("src/shared/type-guards.ts must not export makeSealedClassifiedBoxGuard");
    }
    const { ast: typeGuardsAst } = tseslint.parser.parseForESLint(
      readFileSync(typeGuardsPath, "utf8"),
      { sourceType: "module" },
    );
    for (const stmt of typeGuardsAst.body) {
      if (stmt.type !== "ImportDeclaration") {
        continue;
      }
      const specifiers = stmt.specifiers ?? [];
      const isTypeOnly =
        stmt.importKind === "type" ||
        (specifiers.length > 0 &&
          specifiers.every(
            (spec) => spec.type === "ImportSpecifier" && spec.importKind === "type",
          ));
      if (!isTypeOnly) {
        problems.push(
          `src/shared/type-guards.ts must have zero value ImportDeclarations (found import from '${literalString(stmt.source) ?? "<unknown>"}')`,
        );
      }
    }
  }
  const targets = [
    ["src/example.ts", (c) => checkTsAgentRules("src/example.ts", c, {}, problems)],
    ["src/capabilities/logger.ts", (c) => checkLoggerConfig(c, problems)],
    ["src/capabilities/other.ts", (c) => checkCapabilityConfig(c, problems)],
    ["src/security/pii.ts", (c) => checkPiiConfig(c, problems)],
    ["src/shared/type-guards.ts", (c) => checkTsAgentRules("src/shared/type-guards.ts", c, { allowPredicate: true }, problems)],
    ["src/decision/index.ts", (c) => checkTsAgentRules("src/decision/index.ts", c, { allowDecisionLayer: true }, problems)],
    ["src/decision/provider.ts", (c) => checkTsAgentRules("src/decision/provider.ts", c, { allowHttpLive: true }, problems)],
    ["src/review/llm-provider.ts", (c) => checkTsAgentRules("src/review/llm-provider.ts", c, { allowHttpLive: true }, problems)],
    ["eslint.config.mjs", (c) => checkConfigFile(c, problems)],
    ["src/__fence_probe__.mjs", (c) => checkSrcJsConfig(c, problems)],
    ["src/__fence_probe__.mts", (c) => checkTsAgentRules("src/__fence_probe__.mts", c, {}, problems)],
    ["tests/__fence_probe__.mts", (c) => checkTestProbeConfig("tests/__fence_probe__.mts", c, problems)],
    ["tests/__fence_probe__.mjs", (c) => checkTestProbeConfig("tests/__fence_probe__.mjs", c, problems)],
  ];
  for (const [label, check] of targets) {
    const config = await configLoader(label);
    if (config === undefined || config === null) {
      problems.push(`no eslint config for ${label}`);
      continue;
    }
    check(config);
  }
  return problems;
};
