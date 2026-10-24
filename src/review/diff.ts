import { Effect } from "effect";
import { DiffError } from "./errors.js";
import { MAX_DIFF_CHARS } from "./limits.js";

export interface ParsedDiff {
  readonly text: string;
  readonly files: readonly string[];
}

const DIFF_GIT = /^diff --git a\/(.+) b\/(.+)$/;
const PLUS_PLUS = /^\+\+\+ (.*)$/;

const pathFromGit = (line: string): string | undefined => {
  const match = DIFF_GIT.exec(line);
  const name = match?.[2];
  if (name === undefined || name === "/dev/null") {
    return undefined;
  }
  return name;
};

const pathFromPlus = (line: string): string | undefined => {
  const match = PLUS_PLUS.exec(line);
  const raw = match?.[1];
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.split("\t")[0] ?? raw;
  if (trimmed === "/dev/null" || trimmed.length === 0) {
    return undefined;
  }
  if (trimmed.startsWith("b/")) {
    return trimmed.slice(2);
  }
  return trimmed;
};

const looksUnified = (text: string): boolean => {
  let minus = false;
  let plus = false;
  for (const line of text.split("\n")) {
    if (line.startsWith("diff --git ")) {
      return true;
    }
    if (line.startsWith("--- ")) {
      minus = true;
    }
    if (line.startsWith("+++ ")) {
      plus = true;
    }
  }
  return minus && plus;
};

const collectFiles = (text: string): readonly string[] => {
  const found: string[] = [];
  for (const line of text.split("\n")) {
    const gitPath = pathFromGit(line);
    const plusPath = gitPath ?? pathFromPlus(line);
    if (plusPath !== undefined && !found.includes(plusPath)) {
      found.push(plusPath);
    }
  }
  return [...found].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
};

/** Accept a unified diff and list the paths it touches. The text is not rewritten. */
export const parseDiff = (text: string): Effect.Effect<ParsedDiff, DiffError> => {
  if (text.trim().length === 0) {
    return Effect.fail(new DiffError({ details: "diff is empty" }));
  }
  if (text.length > MAX_DIFF_CHARS) {
    return Effect.fail(
      new DiffError({
        details: `diff exceeds ${String(MAX_DIFF_CHARS)} characters`,
      }),
    );
  }
  if (!looksUnified(text)) {
    return Effect.fail(new DiffError({ details: "diff must be a unified diff" }));
  }
  const parsed: ParsedDiff = {
    text,
    files: collectFiles(text),
  };
  return Effect.succeed(parsed);
};
