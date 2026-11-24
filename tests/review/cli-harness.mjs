import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const ironcageScript = path.join(repoRoot, "scripts", "ironcage.mjs");

const cleanEnv = (overrides) => {
  const base = { ...process.env };
  for (const key of Object.keys(base)) {
    if (key.startsWith("IRONCAGE_")) {
      delete base[key];
    }
  }
  return { ...base, ...overrides };
};

export const withTempDir = (fn) => {
  const dir = mkdtempSync(path.join(tmpdir(), "ironcage-cli-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

export const withTempDirAsync = async (fn) => {
  const dir = mkdtempSync(path.join(tmpdir(), "ironcage-cli-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

export const runIroncage = (args, options = {}) => {
  const result = spawnSync(process.execPath, [ironcageScript, ...args], {
    cwd: options.cwd ?? repoRoot,
    env: cleanEnv(options.env ?? {}),
    encoding: "utf8",
    shell: false,
  });
  return {
    status: result.status ?? 1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
};

export const readRepoText = (relPath) =>
  readFileSync(path.join(repoRoot, relPath), "utf8");

export const readText = (filePath) => readFileSync(filePath, "utf8");

export const writeText = (filePath, content) => {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, content, "utf8");
};

export const fileExists = (filePath) => existsSync(filePath);

export const listChecklistYaml = (targetRoot = repoRoot) =>
  readdirSync(path.join(targetRoot, "checklist"), { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".yaml"))
    .map((entry) => entry.name)
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
