import { Cause, Effect, Exit, Option } from "effect";
import { describe, expect, it } from "vitest";
import { parseChecklist, type ChecklistFile } from "../../src/review/checklist.js";
import { ChecklistError } from "../../src/review/errors.js";
import { parseFlatYaml } from "../../src/review/yaml-subset.js";
import { readChecklistDir } from "../../scripts/load-checklist.mjs";

const detailsOf = (exit: Exit.Exit<unknown, ChecklistError>): string => {
  if (!Exit.isFailure(exit)) {
    return "";
  }
  const error = Cause.findErrorOption(exit.cause);
  if (!Option.isSome(error) || !(error.value instanceof ChecklistError)) {
    return "";
  }
  return error.value.details;
};

const ruleFile = (
  name: string,
  id: string,
  enforcement: string,
): ChecklistFile => ({
  name,
  text: [
    `id: ${id}`,
    `enforcement: ${enforcement}`,
    "description: >",
    "  A rule used by the test.",
    "example: |",
    "  export const value = 1;",
    "",
  ].join("\n"),
});

describe("yaml subset", () => {
  it("reads scalars, quotes, folds, and literal blocks", async () => {
    const parsed = await Effect.runPromise(
      parseFlatYaml(
        [
          "version: 1",
          "id: hallucinated-import",
          'note: "line\\nbreak"',
          "title: 'it''s fine'",
          "description: >",
          "  The diff imports",
          "  a missing module.",
          "example: |",
          "  import { missing } from \"./nope.js\";",
          "  export const value = missing();",
          "",
        ].join("\n"),
      ),
    );
    expect(parsed["version"]).toBe(1);
    expect(parsed["note"]).toBe("line\nbreak");
    expect(parsed["title"]).toBe("it's fine");
    expect(parsed["description"]).toBe("The diff imports a missing module.");
    expect(parsed["example"]).toBe(
      'import { missing } from "./nope.js";\nexport const value = missing();',
    );
  });

  it("rejects tabs, lists, and duplicate keys", async () => {
    const tabbed = await Effect.runPromiseExit(parseFlatYaml("id:\tbanned\n"));
    expect(detailsOf(tabbed)).toContain("tabs");
    const listed = await Effect.runPromiseExit(parseFlatYaml("- id: no\n"));
    expect(detailsOf(listed)).toContain("lists");
    const duplicate = await Effect.runPromiseExit(parseFlatYaml("id: one\nid: two\n"));
    expect(detailsOf(duplicate)).toContain("duplicate key");
  });
});

describe("checklist", () => {
  it("loads the shipped rules", async () => {
    const checklist = await Effect.runPromise(parseChecklist(readChecklistDir("checklist")));
    expect(checklist.version).toBe(1);
    expect(checklist.rules.map((rule) => rule.id)).toEqual([
      "console-logging",
      "dead-code",
      "duplicated-logic",
      "giant-file",
      "hallucinated-import",
      "hardcoded-secret",
      "missing-error-handling",
      "missing-tests",
      "silent-catch",
      "unbounded-loop",
      "untyped-any",
      "unvalidated-input",
    ]);
    const enforcement = new Map(checklist.rules.map((rule) => [rule.id, rule.enforcement]));
    expect(enforcement.get("silent-catch")).toBe("lint");
    expect(enforcement.get("console-logging")).toBe("lint");
    expect(enforcement.get("untyped-any")).toBe("lint");
    expect(enforcement.get("hallucinated-import")).toBe("reviewer");
    expect(enforcement.get("hardcoded-secret")).toBe("reviewer");
    for (const rule of checklist.rules) {
      expect(rule.description.length).toBeGreaterThan(0);
      expect(rule.example.length).toBeGreaterThan(0);
    }
  });

  it("accepts a test enforcement value", async () => {
    const checklist = await Effect.runPromise(
      parseChecklist([
        { name: "version.yaml", text: "version: 2\n" },
        ruleFile("regression-case.yaml", "regression-case", "test"),
      ]),
    );
    expect(checklist.rules[0]?.enforcement).toBe("test");
  });

  it("fails closed on a drifted file name", async () => {
    const exit = await Effect.runPromiseExit(
      parseChecklist([
        { name: "version.yaml", text: "version: 1\n" },
        ruleFile("wrong-name.yaml", "right-id", "reviewer"),
      ]),
    );
    expect(detailsOf(exit)).toContain("must be named");
  });
});
