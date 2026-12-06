import { Effect } from "effect";
import { ChecklistError } from "./errors.js";
import { parseFlatYaml, type YamlScalar } from "./yaml-subset.js";

export const CHECKLIST_VERSION_FILE = "version.yaml";

export type Enforcement = "lint" | "test" | "reviewer";

export interface ChecklistRule {
  readonly id: string;
  readonly description: string;
  readonly example: string;
  readonly enforcement: Enforcement;
}

export interface Checklist {
  readonly version: number;
  readonly rules: readonly ChecklistRule[];
}

export interface ChecklistFile {
  readonly name: string;
  readonly text: string;
}

const RULE_ID_PATTERN = /^[a-z][a-z0-9]*(-[a-z0-9]+)*$/;

const RULE_FIELDS = ["id", "description", "example", "enforcement"] as const;

const parseEnforcement = (value: YamlScalar): Enforcement | null =>
  value === "lint" || value === "test" || value === "reviewer" ? value : null;

const requireString = (
  fields: Readonly<Record<string, YamlScalar>>,
  key: "id" | "description" | "example",
  fileName: string,
): Effect.Effect<string, ChecklistError> => {
  const value = new Map<string, YamlScalar>(Object.entries(fields)).get(key);
  if (typeof value !== "string" || value.trim().length === 0) {
    return Effect.fail(
      new ChecklistError({ details: `${fileName} field ${key} must be a non-empty string` }),
    );
  }
  return Effect.succeed(value.trim());
};

const unknownFields = (
  fields: Readonly<Record<string, YamlScalar>>,
  allowed: readonly string[],
): string | undefined => {
  for (const key of Object.keys(fields)) {
    if (!allowed.includes(key)) {
      return key;
    }
  }
  return undefined;
};

const parseVersionFile = (text: string): Effect.Effect<number, ChecklistError> =>
  Effect.gen(function* () {
    const fields = yield* parseFlatYaml(text);
    const extra = unknownFields(fields, ["version"]);
    if (extra !== undefined) {
      return yield* Effect.fail(
        new ChecklistError({ details: `${CHECKLIST_VERSION_FILE} has unknown field ${extra}` }),
      );
    }
    const version = fields["version"];
    if (typeof version !== "number" || !Number.isInteger(version) || version < 1) {
      return yield* Effect.fail(
        new ChecklistError({
          details: `${CHECKLIST_VERSION_FILE} version must be a positive integer`,
        }),
      );
    }
    return version;
  });

const parseRuleFile = (file: ChecklistFile): Effect.Effect<ChecklistRule, ChecklistError> =>
  Effect.gen(function* () {
    const fields = yield* parseFlatYaml(file.text).pipe(
      Effect.mapError(
        (error) => new ChecklistError({ details: `${file.name}: ${error.details}` }),
      ),
    );
    const extra = unknownFields(fields, RULE_FIELDS);
    if (extra !== undefined) {
      return yield* Effect.fail(
        new ChecklistError({ details: `${file.name} has unknown field ${extra}` }),
      );
    }
    const id = yield* requireString(fields, "id", file.name);
    const description = yield* requireString(fields, "description", file.name);
    const example = yield* requireString(fields, "example", file.name);
    const enforcementValue = fields["enforcement"];
    const enforcement =
      enforcementValue === undefined ? null : parseEnforcement(enforcementValue);
    if (enforcement === null) {
      return yield* Effect.fail(
        new ChecklistError({
          details: `${file.name} enforcement must be lint, test, or reviewer`,
        }),
      );
    }
    if (!RULE_ID_PATTERN.test(id)) {
      return yield* Effect.fail(
        new ChecklistError({ details: `${file.name} id must be kebab-case` }),
      );
    }
    const expectedName = `${id}.yaml`;
    if (file.name !== expectedName) {
      return yield* Effect.fail(
        new ChecklistError({
          details: `${file.name} must be named ${expectedName}`,
        }),
      );
    }
    const rule: ChecklistRule = {
      id,
      description,
      example,
      enforcement,
    };
    return rule;
  });

/**
 * Load a checklist from in-memory files.
 *
 * `version.yaml` is the checklist version. Every other `*.yaml` file is one
 * rule whose `id` matches the file name. Adding a rule is adding a file.
 */
export const parseChecklist = (
  files: readonly ChecklistFile[],
): Effect.Effect<Checklist, ChecklistError> =>
  Effect.gen(function* () {
    const versionFiles = files.filter((file) => file.name === CHECKLIST_VERSION_FILE);
    if (versionFiles.length !== 1) {
      return yield* Effect.fail(
        new ChecklistError({ details: "checklist must contain exactly one version.yaml" }),
      );
    }
    const versionFile = versionFiles[0];
    if (versionFile === undefined) {
      return yield* Effect.fail(
        new ChecklistError({ details: "checklist must contain exactly one version.yaml" }),
      );
    }
    const version = yield* parseVersionFile(versionFile.text);
    const ruleFiles = files.filter((file) => file.name !== CHECKLIST_VERSION_FILE);
    if (ruleFiles.length === 0) {
      return yield* Effect.fail(new ChecklistError({ details: "checklist has no rules" }));
    }
    const parsed: ChecklistRule[] = [];
    for (const file of ruleFiles) {
      if (!file.name.endsWith(".yaml")) {
        return yield* Effect.fail(
          new ChecklistError({ details: `${file.name} is not a .yaml checklist file` }),
        );
      }
      const rule = yield* parseRuleFile(file);
      if (parsed.some((existing) => existing.id === rule.id)) {
        return yield* Effect.fail(
          new ChecklistError({ details: `duplicate checklist rule ${rule.id}` }),
        );
      }
      parsed.push(rule);
    }
    const rules = [...parsed].sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
    const checklist: Checklist = { version, rules };
    return checklist;
  });
