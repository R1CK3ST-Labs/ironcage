import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

const INIT_ROOT_FILES = [
  "AGENTS.md",
  "CLAUDE.md",
  ".cursorrules",
  ".github/copilot-instructions.md",
];

const readErrorCode = (error) => {
  if (typeof error === "object" && error !== null && "code" in error) {
    return String(error.code);
  }
  return "read-failed";
};

const collectInitFiles = (packageRoot) => {
  const checklistRoot = path.join(packageRoot, "checklist");
  const yamlNames = readdirSync(checklistRoot, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".yaml"))
    .map((entry) => entry.name)
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
  return [...INIT_ROOT_FILES, ...yamlNames.map((name) => path.join("checklist", name))];
};

const copyInitFile = (packageRoot, targetRoot, relPath, force, writeOut) => {
  const srcPath = path.join(packageRoot, relPath);
  const destPath = path.join(targetRoot, relPath);
  const label = relPath.replaceAll("\\", "/");
  const existed = existsSync(destPath);
  if (existed && !force) {
    writeOut(`skipped ${label} (already exists; pass --force to overwrite)\n`);
    return;
  }
  const content = readFileSync(srcPath);
  mkdirSync(path.dirname(destPath), { recursive: true });
  writeFileSync(destPath, content);
  writeOut(`${existed ? "overwrote" : "created"} ${label}\n`);
};

export const runInitCommand = (parsed, packageRoot, writeOut, writeErr) => {
  const targetRoot = path.resolve(parsed.dir);
  try {
    if (existsSync(targetRoot) && !statSync(targetRoot).isDirectory()) {
      writeErr("init target is not a directory\n");
      return 2;
    }
    mkdirSync(targetRoot, { recursive: true });
    for (const relPath of collectInitFiles(packageRoot)) {
      copyInitFile(packageRoot, targetRoot, relPath, parsed.force, writeOut);
    }
  } catch (error) {
    writeErr(`unable to initialize ironcage files (${readErrorCode(error)})\n`);
    return 2;
  }
  return 0;
};
