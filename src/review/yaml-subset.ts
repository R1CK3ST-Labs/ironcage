import { Effect } from "effect";
import { ChecklistError } from "./errors.js";

/**
 * Flat YAML subset used by `checklist/*.yaml`.
 *
 * Supported: comments, plain scalars, double and single quotes, integers,
 * and `|` / `>` block scalars. Nested maps, lists, anchors, and tabs are
 * rejected so a checklist file cannot grow syntax the loader ignores.
 */
export type YamlScalar = string | number;

export type YamlFields = Readonly<Record<string, YamlScalar>>;

const KEY_PATTERN = /^[A-Za-z][A-Za-z0-9-]*$/;

const INTEGER_PATTERN = /^(0|[1-9][0-9]*)$/;

interface BlockMark {
  readonly kind: "literal" | "folded";
}

const blockMark = (rest: string): BlockMark | undefined => {
  if (rest === "|") {
    return { kind: "literal" };
  }
  if (rest === ">") {
    return { kind: "folded" };
  }
  return undefined;
};

const leadingSpaces = (line: string): number => {
  let count = 0;
  while (count < line.length) {
    const char = line.charAt(count);
    if (char !== " ") {
      break;
    }
    count += 1;
  }
  return count;
};

const stripInlineComment = (value: string): string => {
  const marker = value.indexOf(" #");
  if (marker === -1) {
    return value.trim();
  }
  return value.slice(0, marker).trim();
};

const decodeDoubleQuoted = (
  body: string,
  lineNumber: number,
): Effect.Effect<string, ChecklistError> => {
  let decoded = "";
  let index = 0;
  while (index < body.length) {
    const char = body.charAt(index);
    if (char === "") {
      break;
    }
    if (char !== "\\") {
      decoded += char;
      index += 1;
      continue;
    }
    const next = body.charAt(index + 1);
    if (next === "n") {
      decoded += "\n";
    } else if (next === "t") {
      decoded += "\t";
    } else if (next === "\\") {
      decoded += "\\";
    } else if (next === "\"") {
      decoded += "\"";
    } else {
      return Effect.fail(
        new ChecklistError({
          details: `unsupported escape on line ${String(lineNumber)}`,
        }),
      );
    }
    index += 2;
  }
  return Effect.succeed(decoded);
};

const parseQuoted = (
  rest: string,
  lineNumber: number,
): Effect.Effect<string, ChecklistError> => {
  const quote = rest[0];
  if (quote !== "\"" && quote !== "'") {
    return Effect.fail(
      new ChecklistError({ details: `expected a scalar on line ${String(lineNumber)}` }),
    );
  }
  let index = 1;
  let decoded = "";
  while (index < rest.length) {
    const char = rest.charAt(index);
    if (char === "") {
      break;
    }
    if (quote === "'" && char === "'" && rest.charAt(index + 1) === "'") {
      decoded += "'";
      index += 2;
      continue;
    }
    if (char === quote) {
      const trailing = rest.slice(index + 1).trim();
      if (trailing.length > 0 && !trailing.startsWith("#")) {
        return Effect.fail(
          new ChecklistError({
            details: `trailing text after a quoted scalar on line ${String(lineNumber)}`,
          }),
        );
      }
      if (quote === "\"") {
        return decodeDoubleQuoted(decoded, lineNumber);
      }
      return Effect.succeed(decoded);
    }
    decoded += char;
    index += 1;
  }
  return Effect.fail(
    new ChecklistError({ details: `unclosed quote on line ${String(lineNumber)}` }),
  );
};

const parsePlain = (rest: string): YamlScalar => {
  const text = stripInlineComment(rest);
  if (INTEGER_PATTERN.test(text)) {
    return Number(text);
  }
  return text;
};

const foldBlock = (lines: readonly string[]): string => {
  const paragraphs: string[] = [];
  let current: string[] = [];
  const flush = (): void => {
    if (current.length === 0) {
      return;
    }
    paragraphs.push(current.join(" "));
    current = [];
  };
  for (const line of lines) {
    if (line.trim().length === 0) {
      flush();
      continue;
    }
    current.push(line.trim());
  }
  flush();
  return paragraphs.join("\n");
};

interface KeyLine {
  readonly indent: number;
  readonly key: string;
  readonly rest: string;
  readonly lineNumber: number;
}

const parseKeyLine = (
  line: string,
  lineNumber: number,
): Effect.Effect<KeyLine, ChecklistError> => {
  const indent = leadingSpaces(line);
  const trimmed = line.trim();
  const colon = trimmed.indexOf(":");
  if (colon <= 0) {
    return Effect.fail(
      new ChecklistError({ details: `expected key: value on line ${String(lineNumber)}` }),
    );
  }
  const key = trimmed.slice(0, colon);
  if (!KEY_PATTERN.test(key)) {
    return Effect.fail(
      new ChecklistError({ details: `invalid key ${key} on line ${String(lineNumber)}` }),
    );
  }
  return Effect.succeed({
    indent,
    key,
    rest: trimmed.slice(colon + 1).trim(),
    lineNumber,
  });
};

const collectBlock = (
  lines: readonly string[],
  start: number,
  keyIndent: number,
): Effect.Effect<{ readonly value: string; readonly next: number }, ChecklistError> => {
  let contentIndent = -1;
  let index = start;
  const content: string[] = [];
  while (index < lines.length) {
    const line = (index < 0 ? undefined : lines.at(index)) ?? "";
    if (line.trim().length === 0) {
      if (contentIndent !== -1) {
        content.push("");
      }
      index += 1;
      continue;
    }
    const indent = leadingSpaces(line);
    if (contentIndent === -1) {
      if (indent <= keyIndent) {
        return Effect.succeed({ value: "", next: index });
      }
      contentIndent = indent;
    }
    if (indent < contentIndent) {
      break;
    }
    content.push(line.slice(contentIndent));
    index += 1;
  }
  return Effect.succeed({ value: content.join("\n"), next: index });
};

export const parseFlatYaml = (text: string): Effect.Effect<YamlFields, ChecklistError> =>
  Effect.gen(function* () {
    if (text.includes("\t")) {
      return yield* Effect.fail(
        new ChecklistError({ details: "tabs are not allowed in checklist YAML" }),
      );
    }
    const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
    const fields = new Map<string, YamlScalar>();
    let index = 0;
    while (index < lines.length) {
      const raw = (index < 0 ? undefined : lines.at(index)) ?? "";
      const lineNumber = index + 1;
      const trimmed = raw.trim();
      if (trimmed.length === 0 || trimmed.startsWith("#")) {
        index += 1;
        continue;
      }
      if (trimmed === "---" || trimmed === "...") {
        return yield* Effect.fail(
          new ChecklistError({
            details: `document markers are not supported on line ${String(lineNumber)}`,
          }),
        );
      }
      if (trimmed.startsWith("- ")) {
        return yield* Effect.fail(
          new ChecklistError({
            details: `lists are not supported on line ${String(lineNumber)}`,
          }),
        );
      }
      const keyLine = yield* parseKeyLine(raw, lineNumber);
      if (fields.has(keyLine.key)) {
        return yield* Effect.fail(
          new ChecklistError({ details: `duplicate key ${keyLine.key}` }),
        );
      }
      const marked = blockMark(keyLine.rest);
      if (keyLine.rest.length === 0) {
        return yield* Effect.fail(
          new ChecklistError({
            details: `nested values are not supported on line ${String(lineNumber)}`,
          }),
        );
      }
      if (marked !== undefined) {
        const block = yield* collectBlock(lines, index + 1, keyLine.indent);
        const literal = block.value.replace(/\n+$/, "");
        const value = marked.kind === "folded" ? foldBlock(block.value.split("\n")) : literal;
        fields.set(keyLine.key, value);
        index = block.next;
        continue;
      }
      if (keyLine.rest.startsWith("\"") || keyLine.rest.startsWith("'")) {
        fields.set(keyLine.key, yield* parseQuoted(keyLine.rest, lineNumber));
      } else {
        const plain = parsePlain(keyLine.rest);
        if (typeof plain === "string" && plain.length === 0) {
          return yield* Effect.fail(
            new ChecklistError({
              details: `empty scalar on line ${String(lineNumber)}`,
            }),
          );
        }
        fields.set(keyLine.key, plain);
      }
      index += 1;
    }
    return Object.fromEntries(fields);
  });
