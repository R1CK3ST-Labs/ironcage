import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ESLint } from "eslint";
import {
  AGENT_GLOBAL_NAMES,
  CLASSIFIED_PROPERTY,
  hostImportGroups,
  REQUIRED_SYNTAX_SELECTORS,
} from "./fence-policy.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const LOCK_FILES = [
  ".github/CODEOWNERS",
  ".github/workflows/ci.yml",
  ".github/workflows/review.yml",
  "eslint.config.mjs",
  "scripts/cli-gate.mjs",
  "scripts/cli-init.mjs",
  "scripts/fence-invariants.mjs",
  "scripts/fence-policy.mjs",
  "scripts/ironcage.mjs",
  "scripts/load-checklist.mjs",
  "scripts/verify-fence.mjs",
];

const lockPath = path.join(root, "fence.lock.json");

const hashFile = (relativePath) => {
  const content = readFileSync(path.join(root, relativePath), "utf8").replace(/\r\n/g, "\n");
  return createHash("sha256").update(content, "utf8").digest("hex");
};

export const currentHashes = () => {
  const files = {};
  for (const relativePath of LOCK_FILES) {
    files[relativePath] = hashFile(relativePath);
  }
  return files;
};

export const writeLock = () => {
  const payload = {
    algorithm: "sha256",
    files: currentHashes(),
  };
  writeFileSync(lockPath, `${JSON.stringify(payload, null, 2)}\n`);
};

export const lockProblems = () => {
  let raw;
  try {
    raw = readFileSync(lockPath, "utf8");
  } catch {
    return ["fence.lock.json is missing"];
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return ["fence.lock.json is not valid JSON"];
  }
  const problems = [];
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return ["fence.lock.json must be an object"];
  }
  if (parsed.algorithm !== "sha256") {
    problems.push("fence.lock.json algorithm must be sha256");
  }
  const recorded = parsed.files;
  if (recorded === null || typeof recorded !== "object" || Array.isArray(recorded)) {
    problems.push("fence.lock.json files must be an object");
    return problems;
  }
  const expected = currentHashes();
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
  return problems;
};

let eslintInstance;
let snippetEslintInstance;

const newEslint = () =>
  new ESLint({ cwd: root, overrideConfigFile: path.join(root, "eslint.config.mjs"), errorOnUnmatchedPattern: true });
const makeEslint = () => (eslintInstance ??= newEslint());
const makeSnippetEslint = () => (snippetEslintInstance ??= newEslint());

const configCache = new Map();

const cachedConfig = async (filename) => {
  const absolute = path.resolve(root, filename);
  const cached = configCache.get(absolute);
  if (cached !== undefined) {
    return cached;
  }
  const config = await makeEslint().calculateConfigForFile(absolute);
  configCache.set(absolute, config);
  return config;
};

const severityOf = (ruleValue) => {
  if (ruleValue === undefined || ruleValue === 0 || ruleValue === "off") {
    return "off";
  }
  const level = Array.isArray(ruleValue) ? ruleValue[0] : ruleValue;
  if (level === 0 || level === "off") {
    return "off";
  }
  if (level === 1 || level === "warn") {
    return "warn";
  }
  if (level === 2 || level === "error") {
    return "error";
  }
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

const collectStrings = (value, into) => {
  if (typeof value === "string") {
    into.add(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, into);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const item of Object.values(value)) {
      collectStrings(item, into);
    }
  }
};

const toHits = (messages) =>
  messages.map((message) => ({
    ruleId: message.ruleId ?? null,
    message: message.message,
  }));

const requireConfig = async (relativePath) => {
  const config = await cachedConfig(relativePath);
  if (config === undefined || config === null) {
    return undefined;
  }
  return config;
};

const lintOnDisk = async (filename, code, eslint = makeEslint()) => {
  const absolute = path.resolve(root, filename);
  const relative = path.relative(root, absolute);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return [{ ruleId: null, message: `probe path escapes the repository: ${filename}` }];
  }
  writeFileSync(absolute, code);
  try {
    const results = await eslint.lintFiles([absolute]);
    return results.flatMap((result) => toHits(result.messages));
  } finally {
    unlinkSync(absolute);
  }
};

const findDirTsTarget = (dir, normalized) => {
  if (!existsSync(dir)) return undefined;
  const skipLogger = normalized.startsWith("src/capabilities/");
  const match = readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith(".ts") && !d.name.endsWith(".d.ts") && !(skipLogger && d.name === "logger.ts"))
    .map((d) => d.name)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))[0];
  return match === undefined ? undefined : path.join(dir, match);
};

const resolveLintTextTarget = (absolute, normalized) => {
  if (existsSync(absolute)) return absolute;
  if (!normalized.endsWith(".ts")) return absolute;
  if (!normalized.startsWith("src/") && !normalized.startsWith("tests/")) return absolute;
  const sibling = findDirTsTarget(path.dirname(absolute), normalized);
  if (sibling !== undefined) return sibling;
  if (normalized.startsWith("src/capabilities/")) return path.resolve(root, "src/capabilities/reachability.ts");
  if (normalized.startsWith("tests/")) return path.resolve(root, "tests/fence/rules.test.ts");
  return path.resolve(root, "src/example.ts");
};

export const lintSnippet = async (filename, code) => {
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
  const results = await makeSnippetEslint().lintText(code, { filePath: targetPath });
  return results.flatMap((result) => toHits(result.messages));
};

export const lintTemporarySource = lintOnDisk;

export const lintExisting = async (filename) => {
  const absolute = path.resolve(root, filename);
  const relative = path.relative(root, absolute);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    return [{ ruleId: null, message: `path escapes the repository: ${filename}` }];
  }
  const results = await makeEslint().lintFiles([absolute]);
  return results.flatMap((result) => toHits(result.messages));
};

export const lintProject = async () => {
  const eslint = makeEslint();
  const results = await eslint.lintFiles([
    "src/**/*.ts",
    "tests/**/*.ts",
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

const pushMissing = (problems, label, actual, required) => {
  for (const item of required) {
    if (!actual.includes(item)) {
      problems.push(`${label} is missing ${item}`);
    }
  }
};

const checkAgentConfig = (agent, problems) => {
  const agentOptions = agent.linterOptions ?? {};
  if (agentOptions.noInlineConfig !== true) {
    problems.push("agent files must set linterOptions.noInlineConfig");
  }
  if (agentOptions.reportUnusedDisableDirectives !== "error" && agentOptions.reportUnusedDisableDirectives !== 2) {
    problems.push("agent files must report unused disable directives as errors");
  }
  const agentRules = agent.rules ?? {};
  const requiredErrors = [
    "no-console",
    "no-eval",
    "no-new-func",
    "@typescript-eslint/no-explicit-any",
    "@typescript-eslint/consistent-type-assertions",
    "@typescript-eslint/ban-ts-comment",
    "@typescript-eslint/no-require-imports",
    "@typescript-eslint/no-implied-eval",
    "@typescript-eslint/restrict-template-expressions",
    "no-restricted-syntax",
    "no-restricted-globals",
    "no-restricted-imports",
    "no-restricted-properties",
    "no-warning-comments",
  ];
  for (const ruleId of requiredErrors) {
    if (severityOf(agentRules[ruleId]) !== "error") {
      problems.push(`src/example.ts must error on ${ruleId}`);
    }
  }
  pushMissing(problems, "restricted globals", namedOptions(agentRules["no-restricted-globals"], "name"), AGENT_GLOBAL_NAMES);
  pushMissing(problems, "syntax selectors", namedOptions(agentRules["no-restricted-syntax"], "selector"), REQUIRED_SYNTAX_SELECTORS);
  const importGroups = new Set();
  collectStrings(ruleOptions(agentRules["no-restricted-imports"]), importGroups);
  for (const group of hostImportGroups) {
    if (!importGroups.has(group)) {
      problems.push(`host import ban is missing ${group}`);
    }
  }
  const properties = namedOptions(agentRules["no-restricted-properties"], "property");
  if (!properties.includes(CLASSIFIED_PROPERTY)) {
    problems.push("classified property access must stay banned");
  }
};

const checkLoggerConfig = (logger, problems) => {
  const loggerRules = logger.rules ?? {};
  if (severityOf(loggerRules["no-console"]) !== "off") {
    problems.push("logger.ts is the only console adapter and must be exempt from no-console");
  }
  const loggerGlobals = namedOptions(loggerRules["no-restricted-globals"], "name");
  if (loggerGlobals.includes("console")) {
    problems.push("logger.ts must not ban the console identifier it is audited to use");
  }
  if (!loggerGlobals.includes("process") || !loggerGlobals.includes("globalThis")) {
    problems.push("logger.ts must still ban process and globalThis");
  }
  if (severityOf(loggerRules["no-restricted-imports"]) !== "off") {
    problems.push("src/capabilities/ must stay exempt from the host import ban");
  }
};

const checkCapabilityConfig = (capability, problems) => {
  const capabilityRules = capability.rules ?? {};
  if (severityOf(capabilityRules["no-console"]) !== "error") {
    problems.push("capabilities other than logger.ts must ban console");
  }
  if (!namedOptions(capabilityRules["no-restricted-globals"], "name").includes("console")) {
    problems.push("capabilities other than logger.ts must ban the console global");
  }
  if (severityOf(capabilityRules["no-restricted-imports"]) !== "off") {
    problems.push("src/capabilities/ must stay exempt from the host import ban");
  }
};

const checkPiiConfig = (pii, problems) => {
  const piiRules = pii.rules ?? {};
  if (severityOf(piiRules["no-restricted-properties"]) !== "error") {
    problems.push("src/security/pii.ts must not be exempt from the classified property ban");
  }
  if (!namedOptions(piiRules["no-restricted-properties"], "property").includes(CLASSIFIED_PROPERTY)) {
    problems.push("src/security/pii.ts must ban __classifiedValue");
  }
};

const checkConfigFile = (configFile, problems) => {
  const configRules = configFile.rules ?? {};
  if (severityOf(configRules["no-eval"]) !== "error" || severityOf(configRules["no-console"]) !== "error") {
    problems.push("eslint.config.mjs must be linted and must ban eval and console");
  }
  if (!namedOptions(configRules["no-restricted-syntax"], "selector").includes("ImportExpression")) {
    problems.push("eslint.config.mjs must ban dynamic import()");
  }
  if (configFile.linterOptions?.noInlineConfig !== true) {
    problems.push("the fence config file must disable inline config");
  }
};

export const fenceProblems = async () => {
  const problems = [];
  const agent = await requireConfig("src/example.ts");
  const logger = await requireConfig("src/capabilities/logger.ts");
  const capability = await requireConfig("src/capabilities/other.ts");
  const pii = await requireConfig("src/security/pii.ts");
  const configFile = await requireConfig("eslint.config.mjs");
  const loaded = [
    ["src/example.ts", agent],
    ["src/capabilities/logger.ts", logger],
    ["src/capabilities/other.ts", capability],
    ["src/security/pii.ts", pii],
    ["eslint.config.mjs", configFile],
  ];
  for (const [label, config] of loaded) {
    if (config === undefined) {
      problems.push(`no eslint config for ${label}`);
    }
  }
  if (problems.length > 0 || agent === undefined || logger === undefined || capability === undefined || pii === undefined || configFile === undefined) {
    return problems;
  }
  checkAgentConfig(agent, problems);
  checkLoggerConfig(logger, problems);
  checkCapabilityConfig(capability, problems);
  checkPiiConfig(pii, problems);
  checkConfigFile(configFile, problems);
  return problems;
};
