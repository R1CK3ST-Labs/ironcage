import { describe, expect, it } from "vitest";
import { requiredHostImportSpecs } from "../../scripts/fence-policy.mjs";
import {
  fenceProblems,
  lintProject,
  lintExisting,
  lintSnippet,
  lintTemporarySource,
  lockProblems,
  type LintHit,
} from "../../scripts/fence-invariants.mjs";

const hasRule = (hits: readonly LintHit[], ruleId: string): boolean =>
  hits.some((hit) => hit.ruleId === ruleId);

const importSnippet = (spec: string): string =>
  `import banned from ${JSON.stringify(spec)};\nexport const value = banned;\n`;

const criticalHostSpecs: readonly string[] = [
  "fs",
  "node:fs",
  "fs/promises",
  "node:fs/promises",
  "child_process",
  "node:child_process",
  "net",
  "node:net",
  "http",
  "node:http",
  "https",
  "node:https",
  "http2",
  "node:http2",
  "os",
  "node:os",
  "vm",
  "node:vm",
  "worker_threads",
  "node:worker_threads",
  "process",
  "node:process",
  "dns",
  "node:dns",
  "dns/promises",
  "node:dns/promises",
  "tls",
  "node:tls",
  "dgram",
  "node:dgram",
  "cluster",
  "node:cluster",
  "module",
  "node:module",
  "console",
  "node:console",
  "inspector",
  "node:inspector",
  "readline",
  "node:readline",
  "readline/promises",
  "node:readline/promises",
  "repl",
  "node:repl",
  "async_hooks",
  "node:async_hooks",
  "wasi",
  "node:wasi",
  "v8",
  "node:v8",
  "sqlite",
  "node:sqlite",
  "tty",
  "node:tty",
];

describe("fence policy", () => {
  it(
    "keeps the loaded config and the checksum locked",
    async () => {
      expect(lockProblems()).toEqual([]);
      expect(await fenceProblems()).toEqual([]);
    },
    60_000,
  );

  it("covers the host modules agents use to bypass capabilities", () => {
    expect([...requiredHostImportSpecs]).toEqual(expect.arrayContaining([...criticalHostSpecs]));
  });

  it(
    "lints the project, including the fence config, with no errors",
    async () => {
      const results = await lintProject();
      const failing = results.filter((result) => result.errorCount > 0 || result.warningCount > 0);
      expect(failing).toEqual([]);
      const paths = results.map((result) => result.filePath.replaceAll("\\", "/"));
      expect(paths.some((filePath) => filePath.endsWith("eslint.config.mjs"))).toBe(true);
      expect(paths.some((filePath) => filePath.endsWith("src/example.ts"))).toBe(true);
      expect(paths.some((filePath) => filePath.endsWith("src/capabilities/logger.ts"))).toBe(true);
    },
    60_000,
  );
});

describe("host import ban", () => {
  it.each([...requiredHostImportSpecs])("blocks import %s", async (spec) => {
    const hits = await lintSnippet("src/__probe_bypass.ts", importSnippet(spec));
    expect(hasRule(hits, "no-restricted-imports")).toBe(true);
  });

  it("allows a capability adapter to import node:fs", async () => {
    const hits = await lintSnippet("src/capabilities/__probe_fs.ts", importSnippet("node:fs"));
    expect(hasRule(hits, "no-restricted-imports")).toBe(false);
  });

  it("still bans the process global inside capabilities", async () => {
    const hits = await lintSnippet(
      "src/capabilities/__probe_env.ts",
      "export const value = process.env.API_KEY;\n",
    );
    expect(hasRule(hits, "no-restricted-globals")).toBe(true);
  });
});

describe("console and globals", () => {
  it("blocks console.log", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "console.log(\"classified\");\n");
    expect(hasRule(hits, "no-console")).toBe(true);
    expect(hasRule(hits, "no-restricted-globals")).toBe(true);
  });

  it("blocks computed console access", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "console[\"log\"](\"classified\");\n");
    expect(hasRule(hits, "no-console")).toBe(true);
  });

  it("blocks process.env", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "export const value = process.env.API_KEY;\n");
    expect(hasRule(hits, "no-restricted-globals")).toBe(true);
  });

  it("blocks globalThis.process", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "export const value = globalThis.process;\n");
    expect(hasRule(hits, "no-restricted-globals")).toBe(true);
    expect(hasRule(hits, "no-restricted-syntax")).toBe(true);
  });

  it("blocks computed globalThis access", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "export const value = globalThis[\"process\"];\n");
    expect(hasRule(hits, "no-restricted-syntax")).toBe(true);
  });

  it("blocks global.process", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "export const value = global.process;\n");
    expect(hasRule(hits, "no-restricted-globals")).toBe(true);
    expect(hasRule(hits, "no-restricted-syntax")).toBe(true);
  });

  it("allows console only in the logger adapter", async () => {
    const allowed = await lintExisting("src/capabilities/logger.ts");
    expect(hasRule(allowed, "no-console")).toBe(false);
    expect(hasRule(allowed, "no-restricted-globals")).toBe(false);
    const banned = await lintSnippet(
      "src/capabilities/__probe_other.ts",
      "console.log(\"adapter\");\n",
    );
    expect(hasRule(banned, "no-console")).toBe(true);
  });
});

describe("dynamic execution and syntax", () => {
  it("blocks dynamic import()", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "export const load = import(\"node:fs\");\n");
    expect(hits.some((hit) => hit.message.includes("Dynamic import() is banned"))).toBe(true);
  });

  it("blocks require()", async () => {
    const hits = await lintSnippet("src/__probe_leak.ts", "export const load = require(\"node:process\");\n");
    expect(hasRule(hits, "no-restricted-syntax")).toBe(true);
    expect(hasRule(hits, "@typescript-eslint/no-require-imports")).toBe(true);
  });

  it("blocks eval and the Function constructor", async () => {
    const evaluated = await lintSnippet("src/__probe_leak.ts", "export const value = eval(\"1\");\n");
    expect(hasRule(evaluated, "no-eval")).toBe(true);
    expect(hasRule(evaluated, "no-restricted-globals")).toBe(true);
    const constructed = await lintSnippet("src/__probe_leak.ts", "export const make = new Function(\"return 1\");\n");
    expect(hasRule(constructed, "no-new-func")).toBe(true);
    expect(hasRule(constructed, "no-restricted-globals")).toBe(true);
  });

  it("blocks raw try/catch", async () => {
    const hits = await lintSnippet(
      "src/__probe_leak.ts",
      "export const run = (): string => {\n  try {\n    return \"ok\";\n  } catch {\n    return \"bad\";\n  }\n};\n",
    );
    expect(hits.some((hit) => hit.message.includes("Raw try/catch is banned"))).toBe(true);
  });

  it("blocks any, assertions, and compiler suppression comments", async () => {
    const explicitAny = await lintSnippet("src/__probe_leak.ts", "export const value: any = 1;\n");
    expect(hasRule(explicitAny, "@typescript-eslint/no-explicit-any")).toBe(true);
    const assertion = await lintSnippet("src/__probe_leak.ts", "export const value = 1 as number;\n");
    expect(hasRule(assertion, "@typescript-eslint/consistent-type-assertions")).toBe(true);
    const suppressed = await lintSnippet("src/__probe_leak.ts", "// @ts-ignore\nexport const value = 1;\n");
    expect(hasRule(suppressed, "@typescript-eslint/ban-ts-comment")).toBe(true);
    expect(hasRule(suppressed, "no-warning-comments")).toBe(true);
  });

  it("blocks classified property access", async () => {
    const hits = await lintSnippet(
      "src/__probe_leak.ts",
      "export const read = (box: { readonly __classifiedValue: string }): string => box.__classifiedValue;\n",
    );
    expect(hasRule(hits, "no-restricted-properties")).toBe(true);
  });

  it("ignores an inline disable comment on the real config", async () => {
    const hits = await lintTemporarySource(
      "src/__fence_probe__.ts",
      "// eslint-disable-next-line no-console\nconsole.log(\"classified\");\n",
    );
    expect(hasRule(hits, "no-console")).toBe(true);
    expect(hasRule(hits, "no-warning-comments")).toBe(true);
  });

  it("blocks interpolating an object under the type-aware rule", async () => {
    const hits = await lintTemporarySource(
      "src/__fence_probe__.ts",
      "const box = { _tag: \"ClassifiedEmail\" };\nexport const text = `user ${box}`;\n",
    );
    expect(hasRule(hits, "@typescript-eslint/restrict-template-expressions")).toBe(true);
  });
});
