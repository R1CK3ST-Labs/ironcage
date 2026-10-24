import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

/**
 * Read checklist YAML files. Parsing stays in src/review/checklist.ts.
 * @param {string} dir
 * @returns {readonly { name: string, text: string }[]}
 */
export const readChecklistDir = (dir) => {
  const entries = readdirSync(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".yaml")) {
      continue;
    }
    files.push({
      name: entry.name,
      text: readFileSync(path.join(dir, entry.name), "utf8"),
    });
  }
  files.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
  return files;
};
