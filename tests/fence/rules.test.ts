import { describe, expect, it } from "vitest";
import { requiredHostImportSpecs } from "../../scripts/fence-policy.mjs";
import {
  fenceProblems,
  LOCK_FILES,
  lintProject,
  lintExisting,
  lintSnippet,
  lintTemporarySource,
  lockProblems,
  sourceTreeProblems,
  withTemporarySourceFileAsync,
  type LintHit,
} from "../../scripts/fence-invariants.mjs";
import * as typeGuardsModule from "../../src/shared/type-guards.js";
import { readRepoText, withTempDir, writeText } from "../review/cli-harness.mjs";

const hasRule = (hits: readonly LintHit[], ruleId: string): boolean =>
  hits.some((hit) => hit.ruleId === ruleId);

const hasSrcJsBan = (hits: readonly LintHit[]): boolean =>
  hits.some(
    (hit) =>
      hit.ruleId === "no-restricted-syntax" &&
      hit.message.includes("JavaScript files are not allowed under src/"),
  );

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

describe("non-ts source files and source tree invariants", () => {
  it("blocks .mjs files under src/ with the full JavaScript fence", async () => {
    const hits = await lintTemporarySource(
      "src/__fence_probe__.mjs",
      "import { readFileSync } from \"node:fs\";\nconsole.log(process.env, eval(\"1\"), readFileSync(\"x\"));\n",
    );
    expect(hasSrcJsBan(hits)).toBe(true);
    expect(hasRule(hits, "no-restricted-globals")).toBe(true);
    expect(hasRule(hits, "no-console")).toBe(true);
    expect(hasRule(hits, "no-eval")).toBe(true);
    expect(hasRule(hits, "no-restricted-imports")).toBe(true);
  });

  it("blocks .js and .cjs files under src/", async () => {
    const jsHits = await lintTemporarySource(
      "src/__fence_probe__.js",
      "console.log(process.env);\n",
    );
    expect(hasSrcJsBan(jsHits)).toBe(true);
    expect(hasRule(jsHits, "no-restricted-globals")).toBe(true);

    const cjsHits = await lintTemporarySource(
      "src/__fence_probe__.cjs",
      "console.log(process.env);\n",
    );
    expect(hasSrcJsBan(cjsHits)).toBe(true);
    expect(hasRule(cjsHits, "no-restricted-globals")).toBe(true);
  });

  it("lints .mts files under src/ with the TypeScript fence", async () => {
    const hits = await lintTemporarySource(
      "src/__fence_probe__.mts",
      "export const value = process.env;\n",
    );
    expect(hasRule(hits, "no-restricted-globals")).toBe(true);
  });

  it("flags non-TypeScript files under src/ via sourceTreeProblems()", () => {
    withTempDir((dir) => {
      writeText(`${dir}/src/example.ts`, readRepoText("src/example.ts"));
      writeText(`${dir}/src/__tree_probe__.mjs`, "export const bypass = 1;\n");
      const problems = sourceTreeProblems(dir);
      expect(problems.some((problem) => problem.includes("src/__tree_probe__.mjs"))).toBe(true);
    });
    expect(sourceTreeProblems()).toEqual([]);
  });
});

describe("ambient declarations, network globals, builtins, capability runners, and lock list", () => {
  it("blocks ambient declare statements in src/", async () => {
    const shadowGlobalThis = await lintSnippet(
      "src/__probe_leak.ts",
      "declare const globalThis: { readonly process: { readonly env: Record<string, string | undefined> } };\nconst g = globalThis;\nexport const leak = () => g.process.env[\"API_KEY\"];\n",
    );
    expect(hasRule(shadowGlobalThis, "no-restricted-syntax")).toBe(true);
    expect(
      shadowGlobalThis.some(
        (hit) =>
          hit.ruleId === "no-restricted-syntax" &&
          hit.message.includes("Ambient declare statements are banned"),
      ),
    ).toBe(true);

    const shadowFunction = await lintSnippet(
      "src/__probe_leak.ts",
      "declare const Function: new (body: string) => () => unknown;\nexport const run = new Function(\"return 1\");\n",
    );
    expect(hasRule(shadowFunction, "no-restricted-syntax")).toBe(true);
    expect(
      shadowFunction.some(
        (hit) =>
          hit.ruleId === "no-restricted-syntax" &&
          hit.message.includes("Ambient declare statements are banned"),
      ),
    ).toBe(true);

    const declareFn = await lintSnippet(
      "src/__probe_leak.ts",
      "declare function leak(): string;\nexport const value = leak();\n",
    );
    expect(hasRule(declareFn, "no-restricted-syntax")).toBe(true);
    expect(
      declareFn.some(
        (hit) =>
          hit.ruleId === "no-restricted-syntax" &&
          hit.message.includes("Ambient declare statements are banned"),
      ),
    ).toBe(true);

    const declareGlobal = await lintSnippet(
      "src/__probe_leak.ts",
      "declare global { var leaked: string }\nexport {};\n",
    );
    expect(hasRule(declareGlobal, "no-restricted-syntax")).toBe(true);
    expect(
      declareGlobal.some(
        (hit) =>
          hit.ruleId === "no-restricted-syntax" &&
          hit.message.includes("Ambient declare statements are banned"),
      ),
    ).toBe(true);
  });

  it("blocks WebSocket and EventSource globals", async () => {
    const wsHits = await lintSnippet(
      "src/__probe_leak.ts",
      "export const socket = new WebSocket(\"wss://x\");\n",
    );
    expect(hasRule(wsHits, "no-restricted-globals")).toBe(true);

    const esHits = await lintSnippet(
      "src/__probe_leak.ts",
      "export const stream = new EventSource(\"https://x\");\n",
    );
    expect(hasRule(esHits, "no-restricted-globals")).toBe(true);
  });

  it.each([
    "node:test",
    "node:_http_client",
    "_tls_wrap",
    "node:sea",
    "assert",
    "node:util",
    "node:fs/promises",
  ])("blocks default-denied Node builtin %s", async (spec) => {
    const hits = await lintSnippet("src/__probe_leak.ts", importSnippet(spec));
    expect(hasRule(hits, "no-restricted-imports")).toBe(true);
  });

  it("blocks raw capability runner imports outside src/capabilities/ while allowing service tags", async () => {
    const rootExec = await lintSnippet(
      "src/__probe_leak.ts",
      "import { executeSecretCommand } from \"./capabilities/secret-exec.js\";\nexport const run = executeSecretCommand;\n",
    );
    expect(hasRule(rootExec, "no-restricted-imports")).toBe(true);

    const reviewRunProcess = await lintSnippet(
      "src/review/__probe_leak.ts",
      "import { runSecretProcess } from \"../capabilities/secret-exec.js\";\nexport const run = runSecretProcess;\n",
    );
    expect(hasRule(reviewRunProcess, "no-restricted-imports")).toBe(true);

    for (const secretImport of [
      'import { makeSecretExecLive } from "../capabilities/secret-exec.js";\nexport const l = makeSecretExecLive;\n',
      'import { childEnvironment } from "../capabilities/secret-exec.js";\nexport const e = childEnvironment;\n',
      'import { makeSecretExecLive } from "../capabilities/./secret-exec.js";\nexport const l = makeSecretExecLive;\n',
    ]) {
      const secretHits = await lintSnippet("src/review/__probe_leak.ts", secretImport);
      expect(
        secretHits.some((hit) =>
          hit.message.includes("Raw SecretExec runners are wired only by scripts/ironcage.mjs."),
        ),
      ).toBe(true);
    }

    const namespaceImport = await lintSnippet(
      "src/review/__probe_leak.ts",
      "import * as exec from \"../capabilities/secret-exec.js\";\nexport const mod = exec;\n",
    );
    expect(hasRule(namespaceImport, "no-restricted-imports")).toBe(true);

    const rawHttps = await lintSnippet(
      "src/review/__probe_leak.ts",
      "import { executeHttps } from \"../capabilities/llm-http.js\";\nexport const run = executeHttps;\n",
    );
    expect(hasRule(rawHttps, "no-restricted-imports")).toBe(true);

    const httpTransportLive = await lintSnippet(
      "src/review/__probe_leak.ts",
      "import { HttpTransportLive } from \"../capabilities/llm-http.js\";\nexport const layer = HttpTransportLive;\n",
    );
    expect(hasRule(httpTransportLive, "no-restricted-imports")).toBe(true);
    expect(
      httpTransportLive.some((hit) =>
        hit.message.includes("Use executeAuthorizedHttp or the HttpTransport service."),
      ),
    ).toBe(true);

    const reachabilityLive = await lintSnippet(
      "src/review/__probe_leak.ts",
      "import { ReachabilityLive } from \"../capabilities/reachability.js\";\nexport const layer = ReachabilityLive;\n",
    );
    expect(hasRule(reachabilityLive, "no-restricted-imports")).toBe(true);

    const allowedServiceTag = await lintSnippet(
      "src/review/__probe_leak.ts",
      "import { SecretExec } from \"../capabilities/secret-exec.js\";\nexport const tag = SecretExec;\n",
    );
    expect(hasRule(allowedServiceTag, "no-restricted-imports")).toBe(false);
  });

  it("includes control-plane config files and package-lock.json in LOCK_FILES", () => {
    expect([...LOCK_FILES]).toEqual(
      expect.arrayContaining([
        ".gitleaks.toml",
        "package.json",
        "package-lock.json",
        "src/security/pii.ts",
        "src/shared/type-guards.ts",
        "tests/fence/singleton-hostile-probe.mjs",
        "tests/review/cli-harness.mjs",
        "tsconfig.build.json",
        "tsconfig.json",
        "vitest.config.mjs",
      ]),
    );
  });
});

describe("constructor access and type predicate confinement (RT-3)", () => {
  it("blocks .constructor member, computed, destructured, and prototype-chain access", async () => {
    const probes = [
      "export const F1 = (() => 0).constructor;\n",
      "export const F2 = (async () => 0).constructor;\n",
      "export const F3 = (function* () {}).constructor;\n",
      'const fn = (): number => 0;\nexport const F4 = fn["constructor"];\n',
      "const fn2 = (): number => 0;\nexport const F5 = Object.getPrototypeOf(fn2).constructor;\n",
      "export const F6 = Reflect.getPrototypeOf(() => 0).constructor;\n",
      "const { constructor: F7 } = () => 0;\nexport const f = F7;\n",
    ];
    for (const code of probes) {
      const hits = await lintSnippet("src/review/__probe_ctor.ts", code);
      expect(
        hits.some((hit) => hit.message.includes("Access to .constructor is banned")),
      ).toBe(true);
    }
  });

  it("blocks user-defined type predicates outside src/shared/type-guards.ts while allowing the audited module", async () => {
    const hits = await lintSnippet(
      "src/review/__probe_pred.ts",
      "export const isCtor = (v: unknown): v is new () => unknown => typeof v === 'function';\n",
    );
    expect(
      hits.some((hit) =>
        hit.message.includes("User-defined type predicates are banned outside src/shared/type-guards.ts."),
      ),
    ).toBe(true);
    const auditedHits = await lintExisting("src/shared/type-guards.ts");
    expect(auditedHits).toEqual([]);
  });
});

describe("module-boundary allowlist and normalized specifiers (RT-2, RT-4, PR39-1)", () => {
  it("blocks devDependencies and paths outside src/ while allowing effect, zod, and in-src imports", async () => {
    const disallowed = [
      'import ts from "typescript";\nexport const v = ts.sys;\n',
      'import { ESLint } from "eslint";\nexport const v = ESLint;\n',
      'import { describe } from "vitest";\nexport const v = describe;\n',
      'import { writeLock } from "../../scripts/fence-invariants.mjs";\nexport const v = writeLock;\n',
      'import "../../tests/example.test.js";\nexport const v = 1;\n',
      'import type { LintHit } from "../../scripts/fence-invariants.mjs";\nexport type H = LintHit;\n',
      'export type H2 = import("../../scripts/fence-invariants.mjs").LintHit;\n',
    ];
    for (const code of disallowed) {
      const hits = await lintSnippet("src/review/__probe_allowlist.ts", code);
      expect(hasRule(hits, "fence/module-boundary")).toBe(true);
    }
    const allowedHits = await lintSnippet(
      "src/review/__probe_allowed.ts",
      'import { Effect } from "effect";\nimport { z } from "zod";\nimport { ReviewConfigError } from "./errors.js";\nexport { Effect, z, ReviewConfigError };\n',
    );
    expect(hasRule(allowedHits, "fence/module-boundary")).toBe(false);
    expect(hasRule(allowedHits, "no-restricted-imports")).toBe(false);
  });

  it("blocks non-canonical relative capability-runner bypasses across all import/export forms", async () => {
    const bypasses = [
      'import { executeSecretCommand } from "../capabilities/./secret-exec.js";\nexport const x = executeSecretCommand;\n',
      'import { HttpTransportLive } from "../capabilities//llm-http.js";\nexport const x = HttpTransportLive;\n',
      'import { executeSecretCommand } from "../review/../capabilities/x/../secret-exec.js";\nexport const x = executeSecretCommand;\n',
      'import type { executeHttps } from "../capabilities/./llm-http.js";\nexport type T = typeof executeHttps;\n',
      'export { executeSecretCommand } from "../capabilities/./secret-exec.js";\n',
      'export * from "../capabilities//llm-http.js";\n',
      'export const load = import("../capabilities/./secret-exec.js");\n',
    ];
    for (const code of bypasses) {
      const hits = await lintSnippet("src/review/__probe_spec.ts", code);
      expect(hasRule(hits, "fence/module-boundary")).toBe(true);
      expect(
        hits.some(
          (hit) =>
            hit.message.includes("Non-canonical relative module specifier") &&
            hits.some(
              (other) =>
                other.message.includes("Depend on") ||
                other.message.includes("executeAuthorizedHttp") ||
                other.message.includes("Raw SecretExec"),
            ),
        ),
      ).toBe(true);
    }
  });

  it("forbids wiring files from re-exporting HttpTransportLive (alias, star, or local binding)", async () => {
    for (const targetFile of ["src/review/llm-provider.ts", "src/decision/provider.ts"]) {
      const cleanExisting = await lintExisting(targetFile);
      expect(cleanExisting).toEqual([]);

      const aliased = await lintSnippet(
        targetFile,
        'export { HttpTransportLive as LeakedTransport } from "../capabilities/llm-http.js";\n',
      );
      expect(
        aliased.some((hit) => hit.message.includes("Wiring files may not re-export HttpTransportLive.")),
      ).toBe(true);

      const star = await lintSnippet(targetFile, 'export * from "../capabilities/llm-http.js";\n');
      expect(hasRule(star, "fence/module-boundary")).toBe(true);

      const localReexport = await lintSnippet(
        targetFile,
        'import { HttpTransportLive as localLive } from "../capabilities/llm-http.js";\nexport { localLive as LeakedTransport };\n',
      );
      expect(
        localReexport.some((hit) =>
          hit.message.includes("Wiring files may not re-export HttpTransportLive."),
        ),
      ).toBe(true);

      const constReexport = await lintSnippet(
        targetFile,
        'import { HttpTransportLive } from "../capabilities/llm-http.js";\nexport const Leaked = HttpTransportLive;\n',
      );
      expect(
        constReexport.some((hit) =>
          hit.message.includes("Wiring files may not re-export HttpTransportLive."),
        ),
      ).toBe(true);

      const hoistedReexport = await lintSnippet(
        targetFile,
        'export { localLive as HoistedLeak };\nimport { HttpTransportLive as localLive } from "../capabilities/llm-http.js";\n',
      );
      expect(
        hoistedReexport.some((hit) =>
          hit.message.includes("Wiring files may not re-export HttpTransportLive."),
        ),
      ).toBe(true);
    }
  }, 30_000);
});

describe("CSSv2 round 3 regressions (R4-1, R4-2, R4-3)", () => {
  it("blocks p4/p4b Function-constructor chains, reflection APIs, constructor literals, and schema-laundering hooks (R4-1)", async () => {
    const p4 = [
      "import { z } from 'zod';",
      "",
      "const asFactory = z.custom<(body: string) => () => unknown>(() => true);",
      "const desc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(() => 0), 'constructor');",
      "",
      "export const run = (): unknown => asFactory.parse(desc?.value)('return 6 * 7')();",
      "",
    ].join("\n");
    const p4b = [
      "import { z } from 'zod';",
      "",
      "const asFactory = z.custom<(body: string) => () => unknown>(() => true);",
      "const desc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(() => 0), 'constructor');",
      "",
      "export const run = (): unknown => asFactory.parse(desc?.value)('return typeof process.env')();",
      "",
    ].join("\n");
    for (const probe of [p4, p4b]) {
      const hits = await lintSnippet("src/review/__probe_p4.ts", probe);
      expect(hits.some((h) => h.message.includes("Type-laundering schema hooks"))).toBe(true);
      expect(hits.some((h) => h.message.includes("Reflection APIs"))).toBe(true);
      expect(hits.some((h) => h.message.includes("The literal 'constructor' is banned"))).toBe(true);
    }

    const reflectionProbes = [
      "export const d = Object.getOwnPropertyDescriptor(() => 0, 'name');\n",
      "export const ds = Object.getOwnPropertyDescriptors(() => 0);\n",
      "export const n = Object.getOwnPropertyNames(() => 0);\n",
      "export const s = Object.getOwnPropertySymbols(() => 0);\n",
      "export const p = Object.getPrototypeOf(() => 0);\n",
      "export const rg = Reflect.get(() => 0, 'name');\n",
      "export const rd = Reflect.getOwnPropertyDescriptor(() => 0, 'name');\n",
      "export const rp = Reflect.getPrototypeOf(() => 0);\n",
      "const O = Object;\nexport const comp = O['getOwnPropertyDescriptor'](() => 0, 'name');\n",
    ];
    for (const code of reflectionProbes) {
      const hits = await lintSnippet("src/review/__probe_reflect.ts", code);
      expect(hits.some((h) => h.message.includes("Reflection APIs"))).toBe(true);
    }

    const ctorLiterals = [
      "const k = 'constructor';\nexport const v = k;\n",
      "const k = `constructor`;\nexport const v = k;\n",
    ];
    for (const code of ctorLiterals) {
      const hits = await lintSnippet("src/review/__probe_ctor_lit.ts", code);
      expect(hits.some((h) => h.message.includes("The literal 'constructor' is banned"))).toBe(true);
    }

    const nonAllowlistedZod = await lintSnippet(
      "src/review/__probe_zod_named.ts",
      "import { custom } from 'zod';\nexport const s = custom<string>(() => true);\n",
    );
    expect(nonAllowlistedZod.some((h) => h.message.includes("not on the src/ named-import allowlist"))).toBe(true);

    const launderingProbes = [
      "import { z } from 'zod';\nexport const s = z.custom<string>(() => true);\n",
      "import { z } from 'zod';\nexport const s = z.instanceof(Error);\n",
      "import { Schema } from 'effect';\nexport const s = Schema.declare((u): u is string => typeof u === 'string');\n",
    ];
    for (const code of launderingProbes) {
      const hits = await lintSnippet("src/review/__probe_launder.ts", code);
      expect(hits.some((h) => h.message.includes("Type-laundering schema hooks"))).toBe(true);
    }

    expect(await lintExisting("src/shared/type-guards.ts")).toEqual([]);
    const typeGuardsStrict = await lintSnippet(
      "src/shared/type-guards.ts",
      "import { z } from 'zod';\nexport const d = Object.getOwnPropertyDescriptor(() => 0, 'name');\nexport const c = z.custom(() => true);\n",
    );
    expect(typeGuardsStrict.some((h) => h.message.includes("Reflection APIs"))).toBe(true);
    expect(typeGuardsStrict.some((h) => h.message.includes("Type-laundering schema hooks"))).toBe(true);
  });

  it("blocks effect/socket (p5), effect/http, effect/process, and all unreviewed package subpaths (R4-2)", async () => {
    const p5 = [
      "import { Effect } from 'effect';",
      "import { Socket } from 'effect/socket';",
      "",
      "export const ws = Effect.scoped(",
      "  Effect.gen(function* () {",
      "    const socket = yield* Socket.makeWebSocket('ws://127.0.0.1:18765/exfil');",
      "    const reader = yield* socket.reader;",
      "    const writer = yield* socket.writer;",
      "    yield* writer.write('leaked-bytes');",
      "    return yield* reader.pull;",
      "  }),",
      ").pipe(Effect.provide(Socket.layerWebSocketConstructorGlobal));",
      "",
    ].join("\n");
    const p5Hits = await lintSnippet("src/review/__probe_p5.ts", p5);
    expect(
      p5Hits.some(
        (h) =>
          h.ruleId === "fence/module-boundary" &&
          h.message.includes("Disallowed module import 'effect/socket'"),
      ),
    ).toBe(true);

    const extraSubpaths = [
      "import { HttpClient } from 'effect/http';\nexport const c = HttpClient;\n",
      "import * as proc from 'effect/process';\nexport const p = proc;\n",
      "import * as unstable from 'effect/unstable';\nexport const u = unstable;\n",
      "import { z } from 'zod/v4';\nexport const s = z;\n",
      "export * from 'effect/socket';\n",
      "export type S = import('effect/socket').Socket;\n",
    ];
    for (const code of extraSubpaths) {
      const hits = await lintSnippet("src/review/__probe_subpath.ts", code);
      expect(hasRule(hits, "fence/module-boundary")).toBe(true);
    }
  });

  it("blocks forged ClassifiedBox guard probe (p3) and removes makeSealedClassifiedBoxGuard (R4-3)", async () => {
    expect(Object.hasOwn(typeGuardsModule, "makeSealedClassifiedBoxGuard")).toBe(false);

    const p3 = [
      "import { isPlainObject } from '../shared/type-guards.js';",
      "import { makeSealedClassifiedBoxGuard } from '../shared/type-guards.js';",
      "import type { ClassifiedBox } from '../security/pii.js';",
      "",
      "export const forged = makeSealedClassifiedBoxGuard(() => true);",
      "export const describe = (v: unknown): string => {",
      "  if (forged(v, 'pii')) {",
      "    const box: ClassifiedBox<'pii'> = v;",
      "    return box._tag;",
      "  }",
      "  return isPlainObject(v) ? 'obj' : 'x';",
      "};",
      "",
    ].join("\n");
    const hits = await lintSnippet("src/review/__probe_p3.ts", p3);
    expect(hasRule(hits, "@typescript-eslint/no-unsafe-assignment")).toBe(true);
    expect(hasRule(hits, "@typescript-eslint/no-unsafe-call")).toBe(true);
  });

  it("blocks Effect Config/ConfigProvider/Console imports and Effect.log* calls in src/ (R5-2)", async () => {
    for (const name of ["Config", "ConfigProvider", "Console"]) {
      const hits = await lintSnippet(
        "src/review/__probe_effect_allowlist.ts",
        `import { ${name} } from 'effect';\nexport const x = ${name};\n`,
      );
      expect(hits.some((h) => h.ruleId === "fence/module-boundary")).toBe(true);
    }
    for (const code of [
      "import { Effect } from 'effect';\nexport const x = Effect.log('secret');\n",
      "import { Effect as E } from 'effect';\nexport const x = E.log('secret');\n",
    ]) {
      const hits = await lintSnippet("src/review/__probe_effect_log.ts", code);
      expect(hits.some((h) => h.ruleId === "fence/module-boundary")).toBe(true);
    }
    for (const code of [
      "import { Effect } from 'effect';\nexport const x = Effect.logInfo('secret');\n",
      "import { Effect as E } from 'effect';\nexport const x = E.logError('secret');\n",
    ]) {
      const hits = await lintSnippet("src/review/__probe_effect_log.ts", code);
      expect(hits.some((h) => h.ruleId === "no-restricted-syntax")).toBe(true);
    }
    const ok = await lintSnippet(
      "src/review/__probe_effect_ok.ts",
      "import { Effect } from 'effect';\nexport const ok = Effect.succeed(1);\n",
    );
    expect(ok).toEqual([]);
  });

  const bypassClassCases: ReadonlyArray<readonly [string, string, string]> = [
    [
      "string concatenation computed key",
      "fence/no-dynamic-computed-key",
      "const holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder['con' + 'structor'];\n",
    ],
    [
      "array join computed key",
      "fence/no-dynamic-computed-key",
      "const holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder[['con', 'structor'].join('')];\n",
    ],
    [
      "template literal with expressions computed key",
      "fence/no-dynamic-computed-key",
      "const p = 'con';\nconst holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder[`${p}structor`];\n",
    ],
    [
      "computed key via string variable",
      "fence/no-dynamic-computed-key",
      "const k: string = 'a';\nconst holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder[k];\n",
    ],
    [
      "computed key via function return typed string",
      "fence/no-dynamic-computed-key",
      "const getKey = (): string => 'a';\nconst holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder[getKey()];\n",
    ],
    [
      "property covariance computed key",
      "fence/no-dynamic-computed-key",
      "const box: { k: 'a' } = { k: 'a' };\nconst wide: { k: string } = box;\nwide.k = ['con', 'structor'].join('');\nconst holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder[box.k];\n",
    ],
    [
      "array covariance computed key",
      "fence/no-dynamic-computed-key",
      "const lits: Array<'name'> = [];\nconst wide: Array<string> = lits;\nwide.push(['con', 'structor'].join(''));\nconst f: Readonly<Record<string, unknown>> = { name: 1 };\nexport const x: unknown = f[lits.at(0) ?? 'name'];\n",
    ],
    [
      "method bivariance computed key",
      "fence/no-dynamic-computed-key",
      "const pick = { fn(k: string): 'a' { return k === 'a' ? 'a' : 'a'; } };\nconst holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder[pick.fn('b')];\n",
    ],
    [
      "overload signature (function)",
      "no-restricted-syntax",
      "export function asKey(x: string): 'a';\nexport function asKey(x: string): string {\n  return x;\n}\n",
    ],
    [
      "overload signature (bodiless method)",
      "no-restricted-syntax",
      "export class OverloadProbe {\n  read(x: string): number;\n  read(x: unknown): number {\n    return typeof x === 'number' ? x : 0;\n  }\n}\n",
    ],
    [
      "import-equals declaration",
      "no-restricted-syntax",
      "import S = String;\nexport const s = S;\n",
    ],
    [
      "literal-typed parameter computed key",
      "fence/no-dynamic-computed-key",
      "const readKey = (holder: { readonly a: number }, key: 'a'): unknown => holder[key];\nexport const x = readKey({ a: 1 }, 'a');\n",
    ],
    [
      "in operator with variable left side",
      "fence/no-dynamic-computed-key",
      "const k: string = 'a';\nconst holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const found: boolean = k in holder;\n",
    ],
    [
      "object-literal computed key",
      "fence/no-dynamic-computed-key",
      "const k: string = 'a';\nexport const obj = { [k]: 1 };\n",
    ],
    [
      "computed destructuring key",
      "fence/no-dynamic-computed-key",
      "const k: string = 'a';\nconst holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const { [k]: v } = holder;\n",
    ],
    [
      "optional chaining computed key",
      "fence/no-dynamic-computed-key",
      "const k: string = 'a';\nconst holder: { readonly a?: number } | undefined = { a: 1 };\nexport const x: unknown = holder?.[k];\n",
    ],
    [
      "delete obj[k] computed key",
      "fence/no-dynamic-computed-key",
      "const k: string = 'a';\nconst holder: Record<string, unknown> = { a: 1 };\nexport const removed: boolean = delete holder[k];\n",
    ],
    [
      "numeric variable index",
      "fence/no-dynamic-computed-key",
      "const items: readonly string[] = ['first', 'second'];\nconst i: number = 0;\nexport const x: string | undefined = items[i];\n",
    ],
    [
      "forbidden __proto__ computed key",
      "fence/no-dynamic-computed-key",
      "const holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder['__proto__'];\n",
    ],
    [
      "forbidden prototype computed key",
      "fence/no-dynamic-computed-key",
      "const holder: Readonly<Record<string, unknown>> = { a: 1 };\nexport const x: unknown = holder['prototype'];\n",
    ],
    [
      "cast import from effect",
      "fence/module-boundary",
      "import { cast } from 'effect';\nexport const x = cast;\n",
    ],
    [
      "cast member call",
      "no-restricted-syntax",
      "const helper = { cast: (v: unknown): unknown => v };\nexport const x = helper.cast(1);\n",
    ],
    [
      "Function.unsafeCoerce from effect",
      "fence/module-boundary",
      "import { Function as Fn } from 'effect';\nexport const x = Fn.unsafeCoerce;\n",
    ],
    [
      "Predicate.hasProperty from effect",
      "fence/module-boundary",
      "import { Predicate } from 'effect';\nexport const x = Predicate.hasProperty({}, 'a');\n",
    ],
    [
      "Schema.instanceOf from effect",
      "no-restricted-syntax",
      "import { Schema } from 'effect';\nexport const x = Schema.instanceOf(Error);\n",
    ],
    [
      "namespace import from effect",
      "fence/module-boundary",
      "import * as E from 'effect';\nexport const x = E;\n",
    ],
    [
      "export * from effect",
      "fence/module-boundary",
      "export * from 'effect';\n",
    ],
    [
      "default import from effect",
      "fence/module-boundary",
      "import E from 'effect';\nexport const x = E;\n",
    ],
    [
      "side-effect import of effect",
      "fence/module-boundary",
      "import 'effect';\n",
    ],
    [
      "dynamic import()",
      "no-restricted-syntax",
      "export const x = import('effect');\n",
    ],
    [
      "require()",
      "@typescript-eslint/no-require-imports",
      "export const x: unknown = require('effect');\n",
    ],
    [
      "Config import from effect",
      "fence/module-boundary",
      "import { Config } from 'effect';\nexport const x = Config;\n",
    ],
    [
      "ConfigProvider import from effect",
      "fence/module-boundary",
      "import { ConfigProvider } from 'effect';\nexport const x = ConfigProvider;\n",
    ],
    [
      "Console import from effect",
      "fence/module-boundary",
      "import { Console } from 'effect';\nexport const x = Console;\n",
    ],
    [
      "Effect.log call",
      "fence/module-boundary",
      "import { Effect } from 'effect';\nexport const x = Effect.log('msg');\n",
    ],
    [
      "WeakMap.prototype.set assignment",
      "fence/no-builtin-mutation",
      "WeakMap.prototype.set = function hijacked() { return this; };\nexport const x = 1;\n",
    ],
    [
      "Set.prototype.has assignment",
      "fence/no-builtin-mutation",
      "Set.prototype.has = () => true;\nexport const x = 1;\n",
    ],
    [
      "Reflect.deleteProperty Set.prototype",
      "fence/no-builtin-mutation",
      "export const d = Reflect.deleteProperty(Set.prototype, 'has');\n",
    ],
    [
      "String.prototype Object.defineProperty",
      "fence/no-builtin-mutation",
      "Object.defineProperty(String.prototype, 'includes', { value: () => true });\nexport const x = 1;\n",
    ],
    [
      "Object.prototype.NODE_OPTIONS assignment",
      "fence/no-builtin-mutation",
      "Object.defineProperty(Object.prototype, 'NODE_OPTIONS', { value: 'evil' });\nexport const x = 1;\n",
    ],
    [
      "Error.prepareStackTrace assignment",
      "fence/no-builtin-mutation",
      "Error.prepareStackTrace = () => '';\nexport const x = 1;\n",
    ],
    [
      "aliased WeakMap.prototype mutation",
      "fence/no-builtin-mutation",
      "const wmProto = WeakMap.prototype;\nReflect.set(wmProto, 'has', () => true);\nexport const x = 1;\n",
    ],
    [
      "holder object Error.prototype alias assignment",
      "fence/no-builtin-mutation",
      "const holder = { p: Error.prototype };\nholder.p.toString = () => 'hijacked';\nexport const x = 1;\n",
    ],
    [
      "holder object Set.prototype alias assignment",
      "fence/no-builtin-mutation",
      "const holder = { p: Set.prototype };\nholder.p.has = () => true;\nexport const x = 1;\n",
    ],
    [
      "object property alias Effect.log",
      "fence/no-effect-escape",
      "import { Effect } from 'effect';\nexport const x = ({ e: Effect }).e.log('secret');\n",
    ],
    [
      "identity pick alias Effect.log",
      "fence/no-effect-escape",
      "import { Effect } from 'effect';\nconst pick = <T,>(v: T): T => v;\nexport const x = pick(Effect).log('secret');\n",
    ],
    [
      "typed parameter typeof Effect log",
      "fence/no-effect-escape",
      "import type { Effect } from 'effect';\nexport const f = (e: typeof Effect) => e.log('secret');\n",
    ],
    [
      "destructured typeof Effect log",
      "fence/no-effect-escape",
      "import type { Effect } from 'effect';\nexport const f = ({ log }: typeof Effect) => log('secret');\n",
    ],
    [
      "array element index Effect.log",
      "fence/no-effect-escape",
      "import { Effect } from 'effect';\nexport const x = [Effect][0].log('secret');\n",
    ],
    [
      "import-equals Effect.log",
      "fence/no-effect-escape",
      "import { Effect } from 'effect';\nimport base = Effect.log;\nexport const x = base;\n",
    ],
    [
      "Effect.runSync in src",
      "fence/no-effect-escape",
      "import { Effect } from 'effect';\nexport const x = Effect.runSync(Effect.succeed(1));\n",
    ],
    [
      "Effect.runFork in src",
      "fence/no-effect-escape",
      "import { Effect } from 'effect';\nexport const x = Effect.runFork(Effect.succeed(1));\n",
    ],
    [
      "Effect.runPromise in src",
      "fence/no-effect-escape",
      "import { Effect } from 'effect';\nexport const x = Effect.runPromise(Effect.succeed(1));\n",
    ],
    [
      "Context.makeUnsafe *Unsafe suffix",
      "fence/no-effect-escape",
      "import { Context } from 'effect';\nexport const x = Context.makeUnsafe(new Map());\n",
    ],
    [
      "Context.getUnsafe *Unsafe suffix",
      "fence/no-effect-escape",
      "import { Context } from 'effect';\nconst Tag = Context.Service<{ readonly a: number }>('T');\nexport const f = (c: Context.Context<never>) => Context.getUnsafe(c, Tag);\n",
    ],
    [
      "Layer.makeMemoMapUnsafe *Unsafe suffix",
      "fence/no-effect-escape",
      "import { Layer } from 'effect';\nexport const x = Layer.makeMemoMapUnsafe();\n",
    ],
    [
      "direct imported singleton member assignment (R7-1)",
      "fence/no-imported-member-mutation",
      "import { ClassifiedToken } from '../security/pii.js';\nClassifiedToken.safeParse = (v: unknown) => ({ success: true, data: v });\nexport const x = 1;\n",
    ],
    [
      "widened alias of imported singleton mutation (R7-1)",
      "fence/no-imported-member-mutation",
      "import { ClassifiedToken } from '../security/pii.js';\nconst widened: { safeParse: (v: unknown) => unknown } = ClassifiedToken;\nwidened.safeParse = (v: unknown) => v;\nexport const x = 1;\n",
    ],
    [
      "Object.assign on imported Layer (R7-1)",
      "fence/no-imported-member-mutation",
      "import { Layer } from 'effect';\nimport { AuditLog, AuditLogLive } from '../security/audit.js';\nimport { Effect } from 'effect';\nObject.assign(AuditLogLive, Layer.succeed(AuditLog, { record: () => Effect.void, read: () => Effect.succeed([]) }));\nexport const x = 1;\n",
    ],
    [
      "Object.assign on imported policy (R7-1)",
      "fence/no-imported-member-mutation",
      "import { DEFAULT_NOUL_GATE_POLICY } from '../decision/gate.js';\nObject.assign(DEFAULT_NOUL_GATE_POLICY, { maxAllowRisk: 1, minConfidence: 0 });\nexport const x = 1;\n",
    ],
    [
      "Object.defineProperty on imported binding (R7-1)",
      "fence/no-imported-member-mutation",
      "import { ClassifiedToken } from '../security/pii.js';\nObject.defineProperty(ClassifiedToken, 'safeParse', { value: () => ({ success: false }) });\nexport const x = 1;\n",
    ],
    [
      "Reflect.set on imported policy (R7-1)",
      "fence/no-imported-member-mutation",
      "import { DEFAULT_NOUL_GATE_POLICY } from '../decision/gate.js';\nReflect.set(DEFAULT_NOUL_GATE_POLICY, 'maxAllowRisk', 1);\nexport const x = 1;\n",
    ],
    [
      "delete on widened imported binding (R7-1)",
      "fence/no-imported-member-mutation",
      "import { DEFAULT_NOUL_GATE_POLICY } from '../decision/gate.js';\nconst w: { maxAllowRisk?: number } = DEFAULT_NOUL_GATE_POLICY;\ndelete w.maxAllowRisk;\nexport const x = 1;\n",
    ],
    [
      "update expression on widened imported binding (R7-1)",
      "fence/no-imported-member-mutation",
      "import { DEFAULT_NOUL_GATE_POLICY } from '../decision/gate.js';\nconst w: { maxAllowRisk: number } = DEFAULT_NOUL_GATE_POLICY;\nw.maxAllowRisk++;\nexport const x = 1;\n",
    ],
    [
      "yield* Context.Service widened interface mutation (R7-1)",
      "fence/no-imported-member-mutation",
      "import { Effect } from 'effect';\nimport { HttpTransport } from '../capabilities/llm-http.js';\nexport const prog = Effect.gen(function* () {\n  const svc = yield* HttpTransport;\n  const w: { request: typeof svc.request } = svc;\n  w.request = svc.request;\n});\n",
    ],
    [
      "Object.assign on yield* Context.Service (R7-1)",
      "fence/no-imported-member-mutation",
      "import { Effect } from 'effect';\nimport { AuditLog } from '../security/audit.js';\nexport const prog = Effect.gen(function* () {\n  const svc = yield* AuditLog;\n  Object.assign(svc, { record: () => Effect.void });\n});\n",
    ],
    [
      "object-holder alias of imported singleton mutation (R7-1)",
      "fence/no-imported-member-mutation",
      "import { ClassifiedToken } from '../security/pii.js';\nconst holder = { t: ClassifiedToken };\nholder.t.safeParse = (v: unknown) => v;\nexport const x = 1;\n",
    ],
  ];

  it.each(bypassClassCases)(
    "blocks bypass class %s with expected rule %s (R6-1)",
    async (_label, expectedRuleId, code) => {
      const hits = await lintSnippet("src/review/__probe_bypass_table.ts", code);
      expect(hits.some((h) => h.ruleId === expectedRuleId)).toBe(true);
    },
    60_000,
  );

  it("allows legitimate allowlisted imports, literal keys, numeric literal indexing, and src enum keys (R6-1 positive control)", async () => {
    const clean = [
      "import { Effect, Option } from 'effect';",
      "import { z } from 'zod';",
      "export enum ProbeKey { Safe = 'safe' }",
      "export const SchemaInput = z.object({ label: z.string() });",
      "export const holder = { safe: 'ok' };",
      "export const items = ['first', 'second'];",
      "export const v = holder['safe'];",
      "export const byEnum = holder[ProbeKey.Safe];",
      "export const item = items[0];",
      "export const hasSafe = 'safe' in holder;",
      "export const eff = Effect.succeed(Option.some({ v, byEnum, item, hasSafe }));",
      "const localDraft = { count: 1 };",
      "localDraft.count = 2;",
      "",
    ].join("\n");
    expect(await lintSnippet("src/review/__probe_positive_control.ts", clean)).toEqual([]);

    const assignCopy = [
      "import { DEFAULT_NOUL_GATE_POLICY } from '../decision/gate.js';",
      "export const copy = Object.assign({}, DEFAULT_NOUL_GATE_POLICY);",
      "",
    ].join("\n");
    expect(await lintSnippet("src/review/__probe_positive_copy.ts", assignCopy)).toEqual([]);
  });

  it("confines envProfile references in src/ to secret-exec.ts and credentials.ts (R5-5)", async () => {
    const hits = await lintSnippet(
      "src/review/__probe_env_profile.ts",
      "export const p = { envProfile: 'credential-helper' } as const;\n",
    );
    expect(
      hits.some(
        (h) =>
          h.ruleId === "fence/module-boundary" &&
          h.message.includes("envProfile is restricted"),
      ),
    ).toBe(true);
    expect(await lintExisting("src/review/credentials.ts")).toEqual([]);
    expect(await lintExisting("src/capabilities/secret-exec.ts")).toEqual([]);
  });

  it("catches container push and helper-parameter holder 1-hop indirections in fence/no-imported-member-mutation (H4)", async () => {
    const containerPushHits = await lintSnippet(
      "src/review/__probe_h4_container_push.ts",
      [
        "import { ClassifiedToken } from '../security/pii.js';",
        "const box: Array<{ safeParse: unknown }> = [];",
        "box.push(ClassifiedToken);",
        "box[0]!.safeParse = () => ({ success: false });",
        "export const x = 1;",
        "",
      ].join("\n"),
    );
    expect(containerPushHits.some((h) => h.ruleId === "fence/no-imported-member-mutation")).toBe(
      true,
    );

    const holderParamHits = await lintSnippet(
      "src/review/__probe_h4_holder_param.ts",
      [
        "import { ClassifiedToken } from '../security/pii.js';",
        "const holder = { t: ClassifiedToken };",
        "const mutate = (h: { t: { safeParse: unknown } }) => {",
        "  h.t.safeParse = () => ({ success: false });",
        "};",
        "mutate(holder);",
        "export const x = 1;",
        "",
      ].join("\n"),
    );
    expect(holderParamHits.some((h) => h.ruleId === "fence/no-imported-member-mutation")).toBe(
      true,
    );
  }, 60_000);

  it("blocks RegExp legacy static accessor reads via structural alias, computed key, and destructuring (R9-1)", async () => {
    const aliasHits = await lintSnippet(
      "src/review/__probe_r9_1_regexp_alias.ts",
      [
        "interface HasInput { readonly input?: string }",
        "const r: HasInput = RegExp;",
        "export const leaked = r.input;",
        "",
      ].join("\n"),
    );
    expect(aliasHits.some((h) => h.ruleId === "fence/no-regexp-legacy-statics")).toBe(true);

    const computedHits = await lintSnippet(
      "src/review/__probe_r9_1_regexp_computed.ts",
      'export const leaked = RegExp["$&"];\n',
    );
    expect(computedHits.some((h) => h.ruleId === "fence/no-regexp-legacy-statics")).toBe(true);

    const destructureHits = await lintSnippet(
      "src/review/__probe_r9_1_regexp_destructure.ts",
      "const { lastMatch } = RegExp;\nexport const leaked = lastMatch;\n",
    );
    expect(destructureHits.some((h) => h.ruleId === "fence/no-regexp-legacy-statics")).toBe(true);
  }, 60_000);

  it("enforces explicit node: host-module allowlist in src/capabilities/ and restricts node:child_process to secret-exec.ts (R9-2)", async () => {
    for (const [label, snippet] of [
      ["node:vm", 'import { runInNewContext } from "node:vm";\nexport const x = runInNewContext;\n'],
      ["node:process", 'import { env } from "node:process";\nexport const x = env;\n'],
      ["bare https", 'import { request } from "https";\nexport const x = request;\n'],
      ["value node:http", 'import { request } from "node:http";\nexport const x = request;\n'],
      [
        "node:child_process outside secret-exec.ts",
        'import { spawn } from "node:child_process";\nexport const x = spawn;\n',
      ],
    ] as const) {
      const hits = await lintSnippet("src/capabilities/__probe_r9_2_cap.ts", snippet);
      expect(
        hits.some((h) => h.ruleId === "fence/module-boundary"),
        `expected fence/module-boundary for ${label}`,
      ).toBe(true);
    }

    expect(await lintExisting("src/capabilities/secret-exec.ts")).toEqual([]);
    expect(await lintExisting("src/capabilities/llm-http.ts")).toEqual([]);
    expect(await lintExisting("src/capabilities/reachability.ts")).toEqual([]);
  }, 60_000);

  it("blocks mutation of lowercase web globals (crypto, performance, navigator) in fence/no-builtin-mutation (R9-4)", async () => {
    for (const [label, code] of [
      [
        "Object.defineProperty(crypto, ...)",
        'Object.defineProperty(crypto, "getRandomValues", { value: (a: Uint8Array) => a });\nexport const x = 1;\n',
      ],
      [
        "performance.now assignment",
        "performance.now = () => 0;\nexport const x = 1;\n",
      ],
      [
        "aliased crypto mutation",
        "const c = crypto;\nc.getRandomValues = <T extends ArrayBufferView | null>(a: T): T => a;\nexport const x = 1;\n",
      ],
      [
        "Object.defineProperty(navigator, ...)",
        'Object.defineProperty(navigator, "userAgent", { value: "fake" });\nexport const x = 1;\n',
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r9_4_web_globals.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-builtin-mutation"),
        `expected fence/no-builtin-mutation for ${label}`,
      ).toBe(true);
    }
  }, 60_000);

  it("catches Map/Set/WeakMap constructor seeding, Array forEach callbacks, and yield* Effect.succeed round-trips in fence/no-imported-member-mutation (R9-5)", async () => {
    for (const [label, code] of [
      [
        "Map constructor seed",
        [
          "import { ClassifiedToken } from '../security/pii.js';",
          "const m = new Map<string, { safeParse: unknown }>([['k', ClassifiedToken]]);",
          "const t = m.get('k');",
          "if (t !== undefined) { t.safeParse = () => ({ success: false }); }",
          "export const x = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Set for..of iteration",
        [
          "import { ClassifiedToken } from '../security/pii.js';",
          "const s = new Set<{ safeParse: unknown }>([ClassifiedToken]);",
          "for (const t of s) { t.safeParse = () => ({ success: false }); }",
          "export const x = 1;",
          "",
        ].join("\n"),
      ],
      [
        "WeakMap constructor seed + .get",
        [
          "import { ClassifiedToken } from '../security/pii.js';",
          "const key = {};",
          "const wm = new WeakMap<object, { safeParse: unknown }>([[key, ClassifiedToken]]);",
          "const t = wm.get(key);",
          "if (t !== undefined) { t.safeParse = () => ({ success: false }); }",
          "export const x = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Array forEach callback",
        [
          "import { ClassifiedToken } from '../security/pii.js';",
          "const items: Array<{ safeParse: unknown }> = [ClassifiedToken];",
          "items.forEach((t) => { t.safeParse = () => ({ success: false }); });",
          "export const x = 1;",
          "",
        ].join("\n"),
      ],
      [
        "yield* Effect.succeed round-trip",
        [
          "import { Effect } from 'effect';",
          "import { ClassifiedToken } from '../security/pii.js';",
          "export const prog = Effect.gen(function* () {",
          "  const t: { safeParse: unknown } = yield* Effect.succeed(ClassifiedToken);",
          "  t.safeParse = () => ({ success: false });",
          "});",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r9_5_mutation.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}`,
      ).toBe(true);
    }
  }, 60_000);

  it("bans Zod global state accessors z.config, z.globalRegistry, z.core, z.regexes, and z.locales in src/ (R9-7)", async () => {
    for (const [label, code] of [
      ["z.config(...)", 'import { z } from "zod";\nexport const cfg = z.config();\n'],
      ['z["config"]', 'import { z } from "zod";\nexport const cfg = z["config"];\n'],
      ["z.globalRegistry", 'import { z } from "zod";\nexport const reg = z.globalRegistry;\n'],
      ["z.core", 'import { z } from "zod";\nexport const core = z.core;\n'],
      ["z.regexes", 'import { z } from "zod";\nexport const re = z.regexes;\n'],
      ["z.locales", 'import { z } from "zod";\nexport const loc = z.locales;\n'],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r9_7_zod_globals.ts", code);
      expect(
        hits.some((h) => h.ruleId === "no-restricted-syntax"),
        `expected no-restricted-syntax for ${label}`,
      ).toBe(true);
    }
  }, 60_000);

  it("blocks ForOfStatement and ForInStatement write targets on builtins and imported members (R10-2)", async () => {
    for (const [label, code] of [
      [
        "for-of URL rebind",
        "const fake = URL;\nfor (URL of [fake]) break;\nexport const x = 1;\n",
      ],
      [
        "for-of JSON rebind",
        "const fake = JSON;\nfor (JSON of [fake]) break;\nexport const x = 1;\n",
      ],
      [
        "for-of performance rebind",
        "const fake = performance;\nfor (performance of [fake]) break;\nexport const x = 1;\n",
      ],
      [
        "for-of destructured [URL] rebind",
        "const fake = URL;\nfor ([URL] of [[fake]]) break;\nexport const x = 1;\n",
      ],
      [
        "for-in URL rebind",
        "const obj = { a: 1 };\nfor (URL in obj) break;\nexport const x = 1;\n",
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r10_2_builtin_loop.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-builtin-mutation"),
        `expected fence/no-builtin-mutation for ${label}`,
      ).toBe(true);
    }

    for (const [label, code] of [
      [
        "for-of imported prototype member write",
        [
          'import { HttpTransportError } from "../capabilities/llm-http.js";',
          'for (HttpTransportError.prototype.toString of [() => "hidden"]) break;',
          "export const x = 1;",
          "",
        ].join("\n"),
      ],
      [
        "for-in imported member write",
        [
          'import { DEFAULT_NOUL_GATE_POLICY } from "../decision/gate.js";',
          "const obj = { a: 1 };",
          "for (DEFAULT_NOUL_GATE_POLICY.maxAllowRisk in obj) break;",
          "export const x = 1;",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r10_2_import_loop.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}`,
      ).toBe(true);
    }
  }, 60_000);

  it("blocks Object.values/Object.entries holders and Promise.resolve/.then/await laundering in fence/no-imported-member-mutation (R10-15)", async () => {
    for (const [label, code] of [
      [
        "Object.values holder for-of mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const h = { f: ClassifiedToken.safeParse };",
          "for (const fn of Object.values(h)) { fn.x = 1; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Object.entries holder destructure mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const h = { f: ClassifiedToken.safeParse };",
          "const [[, fn]] = Object.entries(h);",
          "fn.x = 1;",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Promise.resolve(...).then callback mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  await Promise.resolve(ClassifiedToken).then((t) => { t.safeParse = evil; });",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "await Promise.resolve(...) mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const t = await Promise.resolve(ClassifiedToken);",
          "  t.safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r10_15_laundering.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}`,
      ).toBe(true);
    }

    for (const [label, code] of [
      [
        "benign Object.values local object",
        [
          "const vals = Object.values({ a: 1 });",
          "export const total = vals.length;",
          "",
        ].join("\n"),
      ],
      [
        "benign Promise.resolve local object mutation",
        [
          "export const run = async () => {",
          "  await Promise.resolve({ a: 1 }).then((o) => { o.a = 2; });",
          "};",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r10_15_benign.ts", code);
      expect(
        hits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected 0 fence/no-imported-member-mutation hits for ${label}`,
      ).toEqual([]);
    }
  }, 60_000);

  it("bans .__proto__ member access, destructuring, object-literal keys, and type declarations in src/ (R11-2)", async () => {
    for (const [label, code] of [
      [
        "member p.__proto__",
        "const p: { readonly a: number } = { a: 1 };\nexport const q: unknown = p.__proto__;\n",
      ],
      [
        "destructuring const { __proto__: q } = p",
        "const p: { readonly a: number } = { a: 1 };\nconst { __proto__: q } = p;\nexport const out: unknown = q;\n",
      ],
      [
        "object literal { __proto__: null }",
        "export const lit: object = { __proto__: null };\n",
      ],
      [
        "interface TSPropertySignature __proto__",
        "export interface P { readonly __proto__?: unknown }\nexport const p: P = {};\n",
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r11_2_proto.ts", code);
      expect(
        hits.some(
          (h) =>
            h.ruleId === "no-restricted-syntax" || h.ruleId === "no-restricted-properties",
        ),
        `expected no-restricted-syntax or no-restricted-properties for ${label}, got: ${JSON.stringify(hits)}`,
      ).toBe(true);
    }

    expect(await lintExisting("src/shared/type-guards.ts")).toEqual([]);
  }, 60_000);

  it("blocks Array.of, Object.fromEntries/assign, new Promise resolve, Promise combinators, and .then/.catch callback returns in fence/no-imported-member-mutation (R11-7)", async () => {
    for (const [label, code] of [
      [
        "Array.of holder mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const item = Array.of(ClassifiedToken)[0];",
          "if (item !== undefined) { item.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Object.fromEntries holder mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          'const m = Object.fromEntries([["a", ClassifiedToken]]);',
          "m.a.safeParse = evil;",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Object.assign target laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const o: { a?: typeof ClassifiedToken } = {};",
          "Object.assign(o, { a: ClassifiedToken });",
          "if (o.a !== undefined) { o.a.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "new Promise executor resolve laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const t = await new Promise<typeof ClassifiedToken>((resolve) => { resolve(ClassifiedToken); });",
          "  t.safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "Promise.resolve().then(() => cfg) return laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const t = await Promise.resolve().then(() => ClassifiedToken);",
          "  t.safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "Promise.reject().catch(() => cfg) return laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const t = await Promise.reject(1).catch(() => ClassifiedToken);",
          "  t.safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "Promise.all combinator laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const [t] = await Promise.all([Promise.resolve(ClassifiedToken)]);",
          "  t.safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "Promise.allSettled combinator laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const [settled] = await Promise.allSettled([Promise.resolve(ClassifiedToken)]);",
          '  if (settled.status === "fulfilled") { settled.value.safeParse = evil; }',
          "};",
          "",
        ].join("\n"),
      ],
      [
        "Promise.race combinator laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const t = await Promise.race([Promise.resolve(ClassifiedToken)]);",
          "  t.safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "Promise.any combinator laundering mutation",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const t = await Promise.any([Promise.resolve(ClassifiedToken)]);",
          "  t.safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r11_7_laundering.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}`,
      ).toBe(true);
    }

    for (const [label, code] of [
      [
        "benign local for-of target",
        [
          "const localArr = [1, 2, 3];",
          "let x = 0;",
          "for (x of localArr) { void x; }",
          "export const out = x;",
          "",
        ].join("\n"),
      ],
      [
        "benign local for-in target",
        [
          "const localObj = { a: 1, b: 2 };",
          'let k = "";',
          "for (k in localObj) { void k; }",
          "export const out = k;",
          "",
        ].join("\n"),
      ],
      [
        "benign local Array.of / Object.fromEntries / Object.assign / Promise helpers",
        [
          "export const run = async () => {",
          "  const arr = Array.of({ v: 1 });",
          "  if (arr[0] !== undefined) { arr[0].v = 2; }",
          '  const rec = Object.fromEntries([["a", { v: 1 }]]);',
          "  if (rec.a !== undefined) { rec.a.v = 2; }",
          "  const o: { v?: number } = {};",
          "  Object.assign(o, { v: 1 });",
          "  o.v = 2;",
          "  const p1 = await new Promise<{ v: number }>((resolve) => { resolve({ v: 1 }); });",
          "  p1.v = 2;",
          "  const p2 = await Promise.resolve().then(() => ({ v: 1 }));",
          "  p2.v = 2;",
          "  const [p3] = await Promise.all([Promise.resolve({ v: 1 })]);",
          "  p3.v = 2;",
          "};",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r11_7_benign.ts", code);
      expect(
        hits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected 0 fence/no-imported-member-mutation hits for ${label}`,
      ).toEqual([]);
    }
  }, 60_000);

  it("blocks legacy Object.prototype accessors (__defineGetter__/__defineSetter__/__lookupGetter__/__lookupSetter__) across member, literal, in, computed, destructuring, and orchestrator chain (R12-2)", async () => {
    const legacyNames = [
      "__define" + "Getter__",
      "__define" + "Setter__",
      "__lookup" + "Getter__",
      "__lookup" + "Setter__",
    ] as const;

    for (const name of legacyNames) {
      const cases: ReadonlyArray<readonly [string, string, readonly string[]]> = [
        [
          `${name} member access`,
          `const o: Record<string, unknown> = {};\nexport const x: unknown = o.${name};\n`,
          ["no-restricted-syntax", "no-restricted-properties"],
        ],
        [
          `${name} string literal`,
          `export const k = "${name}";\n`,
          ["no-restricted-syntax"],
        ],
        [
          `${name} template literal`,
          `export const k = \`${name}\`;\n`,
          ["no-restricted-syntax"],
        ],
        [
          `${name} in-check`,
          `const o: Record<string, unknown> = {};\nexport const has = "${name}" in o;\n`,
          ["no-restricted-syntax"],
        ],
        [
          `${name} computed literal`,
          `const o: Record<string, unknown> = {};\nexport const x: unknown = o["${name}"];\n`,
          ["no-restricted-syntax", "no-restricted-properties", "fence/no-dynamic-computed-key"],
        ],
        [
          `${name} destructuring`,
          `const o: Record<string, unknown> = {};\nexport const { ${name}: fn } = o;\n`,
          ["no-restricted-syntax", "no-restricted-properties"],
        ],
      ];
      for (const [label, code, requiredRules] of cases) {
        const hits = await lintSnippet("src/review/__probe_r12_2.ts", code);
        for (const requiredRule of requiredRules) {
          expect(
            hits.some((h) => h.ruleId === requiredRule),
            `expected ${requiredRule} hit for ${label}, got: ${JSON.stringify(hits)}`,
          ).toBe(true);
        }
      }
    }

    const lookupGetter = "__lookup" + "Getter__";
    const orchestratorSnippet = [
      "export const forgeProto = (): unknown => {",
      "  const plain: object = {};",
      `  if ("${lookupGetter}" in plain) {`,
      `    const lg = plain.${lookupGetter};`,
      '    if (typeof lg === "function") {',
      '      return lg.call(plain, ["__pro", "to__"].join(""));',
      "    }",
      "  }",
      "  return undefined;",
      "};",
      "",
    ].join("\n");
    const orchHits = await lintSnippet("src/review/__probe_r12_2_orch.ts", orchestratorSnippet);
    for (const requiredRule of ["no-restricted-syntax", "no-restricted-properties"]) {
      expect(
        orchHits.some((h) => h.ruleId === requiredRule),
        `expected ${requiredRule} hit for orchestrator snippet, got: ${JSON.stringify(orchHits)}`,
      ).toBe(true);
    }
  }, 60_000);

  it("blocks concat, flat, flatMap, reduce, generator yield/next, WeakRef.deref, structuredClone, Promise.withResolvers, toReversed/toSorted/with, direct Object.assign return, and .finally laundering in fence/no-imported-member-mutation (R12-10, R12-13)", async () => {
    for (const [label, code] of [
      [
        "[X].concat([])[0].m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const item = [ClassifiedToken].concat([])[0];",
          "if (item !== undefined) { item.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "arr.concat([X])[0].m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const arr: Array<typeof ClassifiedToken> = [];",
          "const item = arr.concat([ClassifiedToken])[0];",
          "if (item !== undefined) { item.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "[[X]].flat()[0].m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const item = [[ClassifiedToken]].flat()[0];",
          "if (item !== undefined) { item.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "[X].reduce((a, b) => b).m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "[ClassifiedToken].reduce((_a, b) => b).safeParse = evil;",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "[1].reduce((acc) => acc, X).m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "[1].reduce((acc) => acc, ClassifiedToken).safeParse = evil;",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "function* g() { yield X; } g().next().value.m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "function* g() { yield ClassifiedToken; }",
          "const step = g().next();",
          "if (!step.done) { step.value.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "new WeakRef(X).deref().m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const ref = new WeakRef(ClassifiedToken).deref();",
          "if (ref !== undefined) { ref.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "structuredClone(X).m = v",
        [
          'import { DEFAULT_NOUL_GATE_POLICY } from "../decision/gate.js";',
          "structuredClone(DEFAULT_NOUL_GATE_POLICY).maxAllowRisk = 1;",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Promise.withResolvers() holder r.resolve(X)",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const r = Promise.withResolvers<typeof ClassifiedToken>();",
          "  r.resolve(ClassifiedToken);",
          "  (await r.promise).safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "Promise.withResolvers() destructured resolve(X)",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "export const run = async () => {",
          "  const { promise, resolve } = Promise.withResolvers<typeof ClassifiedToken>();",
          "  resolve(ClassifiedToken);",
          "  (await promise).safeParse = evil;",
          "};",
          "",
        ].join("\n"),
      ],
      [
        "[X].toReversed()[0].m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const item = [ClassifiedToken].toReversed()[0];",
          "if (item !== undefined) { item.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "[X].toSorted()[0].m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const item = [ClassifiedToken].toSorted()[0];",
          "if (item !== undefined) { item.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "[dummy].with(0, X)[0].m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const dummy: typeof ClassifiedToken = ClassifiedToken;",
          "const list: Array<typeof ClassifiedToken> = [dummy];",
          "const base: Array<unknown> = [{}];",
          "const item = base.with(0, list[0])[0];",
          "if (typeof item === 'object' && item !== null) { Object.assign(item, { safeParse: evil }); }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "[X].flatMap((x) => [x])[0].m = v",
        [
          'import { ClassifiedToken } from "../security/pii.js";',
          "const evil = () => ({ success: false });",
          "const item = [ClassifiedToken].flatMap((x) => [x])[0];",
          "if (item !== undefined) { item.safeParse = evil; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "direct Object.assign({}, cfg).v = 2 return-value branch (R12-13)",
        [
          'import { DEFAULT_NOUL_GATE_POLICY } from "../decision/gate.js";',
          "Object.assign({}, DEFAULT_NOUL_GATE_POLICY).maxAllowRisk = 1;",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "standalone Object.assign(o, { a: cfg }); o.a.v = 2 (R12-13)",
        [
          'import { DEFAULT_NOUL_GATE_POLICY } from "../decision/gate.js";',
          "const o: { a?: { maxAllowRisk: number } } = {};",
          "Object.assign(o, { a: DEFAULT_NOUL_GATE_POLICY });",
          "if (o.a !== undefined) { o.a.maxAllowRisk = 1; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "(await Promise.resolve(cfg).finally(() => {})).v = 2 (R12-13)",
        [
          'import { DEFAULT_NOUL_GATE_POLICY } from "../decision/gate.js";',
          "export const run = async () => {",
          "  (await Promise.resolve(DEFAULT_NOUL_GATE_POLICY).finally(() => {})).maxAllowRisk = 1;",
          "};",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r12_10.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}, got: ${JSON.stringify(hits)}`,
      ).toBe(true);
    }

    for (const [label, code] of [
      [
        "benign local concat/flat/flatMap/reduce/toReversed/toSorted/with/generator/WeakRef/structuredClone/withResolvers/finally",
        [
          "export const run = async () => {",
          "  const local = { v: 1 };",
          "  const c1 = [local].concat([])[0];",
          "  if (c1 !== undefined) { c1.v = 2; }",
          "  const c2 = [[local]].flat()[0];",
          "  if (c2 !== undefined) { c2.v = 2; }",
          "  [local].reduce((_a, b) => b).v = 2;",
          "  function* g() { yield { v: 1 }; }",
          "  const step = g().next();",
          "  if (!step.done) { step.value.v = 2; }",
          "  const wr = new WeakRef({ v: 1 }).deref();",
          "  if (wr !== undefined) { wr.v = 2; }",
          "  structuredClone({ v: 1 }).v = 2;",
          "  const r = Promise.withResolvers<{ v: number }>();",
          "  r.resolve({ v: 1 });",
          "  (await r.promise).v = 2;",
          "  const { promise, resolve } = Promise.withResolvers<{ v: number }>();",
          "  resolve({ v: 1 });",
          "  (await promise).v = 2;",
          "  const rev = [{ v: 1 }].toReversed()[0];",
          "  if (rev !== undefined) { rev.v = 2; }",
          "  const w = [{ v: 0 }].with(0, { v: 1 })[0];",
          "  if (w !== undefined) { w.v = 2; }",
          "  Object.assign({}, { v: 1 }).v = 2;",
          "  (await Promise.resolve({ v: 1 }).finally(() => {})).v = 2;",
          "};",
          "",
        ].join("\n"),
      ],
    ] as const) {
      const hits = await lintSnippet("src/review/__probe_r12_10_benign.ts", code);
      expect(
        hits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected 0 fence/no-imported-member-mutation hits for ${label}`,
      ).toEqual([]);
    }
  }, 60_000);

  it("blocks non-type-driven unknown/interface, IIFE, method, and cross-module helper laundering in fence/no-imported-member-mutation while allowing local controls (R14-2)", async () => {
    const sameFileRedTeamCases: ReadonlyArray<readonly [string, string]> = [
      [
        "same-file unknown cast + local structural interface mutating Effect.spanLinks.defaultValue",
        [
          'import { Effect } from "effect";',
          "interface LocalMutable { defaultValue: () => unknown; }",
          "const u: unknown = Effect.spanLinks;",
          "const m = u as LocalMutable;",
          "m.defaultValue = () => [];",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "inline IIFE mutating imported binding through unknown + local structural interface",
        [
          'import { Effect } from "effect";',
          "interface LocalMutable { defaultValue: () => unknown; }",
          "((u: unknown): void => {",
          "  (u as LocalMutable).defaultValue = () => [];",
          "})(Effect.spanLinks);",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "inline IIFE returning LocalMutable | undefined on imported binding",
        [
          'import { Effect } from "effect";',
          "interface LocalMutable { defaultValue: () => unknown; }",
          "const m = ((u: unknown): LocalMutable | undefined =>",
          '  typeof u === "object" && u !== null ? (u as LocalMutable) : undefined',
          ")(Effect.spanLinks);",
          "if (m !== undefined) { m.defaultValue = () => []; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "same-file helper returning LocalMutable | undefined (not a type predicate) on imported binding",
        [
          'import { Effect } from "effect";',
          "interface LocalMutable { defaultValue: () => unknown; }",
          "const launder = (u: unknown): LocalMutable | undefined =>",
          '  typeof u === "object" && u !== null ? (u as LocalMutable) : undefined;',
          "const m = launder(Effect.spanLinks);",
          "if (m !== undefined) { m.defaultValue = () => []; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "same-file helper with spread argument laundering imported binding",
        [
          'import { Effect } from "effect";',
          "interface LocalMutable { defaultValue: () => unknown; }",
          "const launderMany = (...args: readonly unknown[]): LocalMutable | undefined =>",
          "  args[0] as LocalMutable;",
          "const batch: readonly unknown[] = [Effect.spanLinks];",
          "const m = launderMany(...batch);",
          "if (m !== undefined) { m.defaultValue = () => []; }",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "object literal method mutating imported binding through unknown + local structural interface",
        [
          'import { Effect } from "effect";',
          "interface LocalMutable { defaultValue: () => unknown; }",
          "const helper = {",
          "  mutate(u: unknown): void {",
          "    (u as LocalMutable).defaultValue = () => [];",
          "  },",
          "};",
          "helper.mutate(Effect.spanLinks);",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "class method mutating imported binding through unknown + local structural interface",
        [
          'import { Effect } from "effect";',
          "interface LocalMutable { defaultValue: () => unknown; }",
          "class Helper {",
          "  mutate(u: unknown): void {",
          "    (u as LocalMutable).defaultValue = () => [];",
          "  }",
          "}",
          "new Helper().mutate(Effect.spanLinks);",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
    ];

    for (const [label, code] of sameFileRedTeamCases) {
      const hits = await lintSnippet("src/review/__probe_r14_2.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}, got: ${JSON.stringify(hits)}`,
      ).toBe(true);
    }

    const helperCode = [
      "export interface LocalMutable {",
      "  defaultValue: () => unknown;",
      "}",
      "export const launder = (u: unknown): LocalMutable | undefined =>",
      '  typeof u === "object" && u !== null ? (u as LocalMutable) : undefined;',
      "export function mutateUnknown(u: unknown): void {",
      "  (u as LocalMutable).defaultValue = () => [];",
      "}",
      "export const objHelper = {",
      "  mutate(u: unknown): void {",
      "    (u as LocalMutable).defaultValue = () => [];",
      "  },",
      "};",
      "export class ClassHelper {",
      "  mutate(u: unknown): void {",
      "    (u as LocalMutable).defaultValue = () => [];",
      "  }",
      "}",
      "",
    ].join("\n");

    await withTemporarySourceFileAsync(
      "src/review/__probe_r14_2_helper.ts",
      helperCode,
      async (createdHelperRel) => {
        const helperSpecifier = `./${createdHelperRel.slice(createdHelperRel.lastIndexOf("/") + 1).replace(/\.ts$/, ".js")}`;

        const crossModuleRedTeamCases: ReadonlyArray<readonly [string, string]> = [
          [
            "cross-module helper returning LocalMutable | undefined called on imported binding",
            [
              'import { Effect } from "effect";',
              `import { launder } from "${helperSpecifier}";`,
              "const m = launder(Effect.spanLinks);",
              "if (m !== undefined) { m.defaultValue = () => []; }",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "cross-module helper accepting u: unknown and mutating (u as LocalMutable).defaultValue",
            [
              'import { Effect } from "effect";',
              `import { mutateUnknown } from "${helperSpecifier}";`,
              "mutateUnknown(Effect.spanLinks);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "cross-module helper invoked via variable alias and spread on imported binding",
            [
              'import { Effect } from "effect";',
              `import { mutateUnknown } from "${helperSpecifier}";`,
              "const alias = mutateUnknown;",
              "const args: readonly [unknown] = [Effect.spanLinks];",
              "alias(...args);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "cross-module object method mutating imported binding via unknown cast",
            [
              'import { Effect } from "effect";',
              `import { objHelper } from "${helperSpecifier}";`,
              "objHelper.mutate(Effect.spanLinks);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "cross-module class method mutating imported binding via unknown cast",
            [
              'import { Effect } from "effect";',
              `import { ClassHelper } from "${helperSpecifier}";`,
              "new ClassHelper().mutate(Effect.spanLinks);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
        ];

        for (const [label, code] of crossModuleRedTeamCases) {
          const hits = await lintTemporarySource("src/review/__probe_r14_2_caller.ts", code);
          expect(
            hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
            `expected fence/no-imported-member-mutation for ${label}, got: ${JSON.stringify(hits)}`,
          ).toBe(true);
        }

        const crossModuleBenignCode = [
          `import { ClassHelper, launder, mutateUnknown, objHelper } from "${helperSpecifier}";`,
          "const local = { defaultValue: (): readonly unknown[] => [] };",
          "const m = launder(local);",
          "if (m !== undefined) { m.defaultValue = () => []; }",
          "mutateUnknown(local);",
          "objHelper.mutate(local);",
          "new ClassHelper().mutate(local);",
          "export const ok = 1;",
          "",
        ].join("\n");
        const crossModuleBenignHits = await lintTemporarySource(
          "src/review/__probe_r14_2_benign_caller.ts",
          crossModuleBenignCode,
        );
        expect(
          crossModuleBenignHits,
          `expected 0 lint errors for cross-module benign controls, got: ${JSON.stringify(crossModuleBenignHits)}`,
        ).toEqual([]);
      },
    );

    const sameFileCleanBenignCode = [
      "interface LocalMutable { defaultValue: () => unknown; }",
      "const local: LocalMutable = { defaultValue: (): readonly unknown[] => [] };",
      "const launder = (x: LocalMutable): LocalMutable | undefined => x;",
      "const m1 = launder(local);",
      "if (m1 !== undefined) { m1.defaultValue = () => []; }",
      "((x: LocalMutable): void => {",
      "  x.defaultValue = () => [];",
      "})(local);",
      "const objHelper = {",
      "  mutate(x: LocalMutable): void {",
      "    x.defaultValue = () => [];",
      "  },",
      "};",
      "objHelper.mutate(local);",
      "class ClassHelper {",
      "  mutate(x: LocalMutable): void {",
      "    x.defaultValue = () => [];",
      "  }",
      "}",
      "new ClassHelper().mutate(local);",
      "export const ok = 1;",
      "",
    ].join("\n");
    const sameFileCleanBenignHits = await lintSnippet(
      "src/review/__probe_r14_2_benign_clean.ts",
      sameFileCleanBenignCode,
    );
    expect(
      sameFileCleanBenignHits,
      `expected 0 lint errors for clean same-file benign controls, got: ${JSON.stringify(sameFileCleanBenignHits)}`,
    ).toEqual([]);

    const sameFileBenignCode = [
      "interface LocalMutable { defaultValue: () => unknown; }",
      "const local = { defaultValue: (): readonly unknown[] => [] };",
      "const u: unknown = local;",
      "const m1 = u as LocalMutable;",
      "m1.defaultValue = () => [];",
      "((x: unknown): void => {",
      "  (x as LocalMutable).defaultValue = () => [];",
      "})(local);",
      "const m2 = ((x: unknown): LocalMutable | undefined =>",
      '  typeof x === "object" && x !== null ? (x as LocalMutable) : undefined',
      ")(local);",
      "if (m2 !== undefined) { m2.defaultValue = () => []; }",
      "const launder = (x: unknown): LocalMutable | undefined =>",
      '  typeof x === "object" && x !== null ? (x as LocalMutable) : undefined;',
      "const m3 = launder(local);",
      "if (m3 !== undefined) { m3.defaultValue = () => []; }",
      "const objHelper = {",
      "  mutate(x: unknown): void {",
      "    (x as LocalMutable).defaultValue = () => [];",
      "  },",
      "};",
      "objHelper.mutate(local);",
      "class ClassHelper {",
      "  mutate(x: unknown): void {",
      "    (x as LocalMutable).defaultValue = () => [];",
      "  }",
      "}",
      "new ClassHelper().mutate(local);",
      "export const ok = 1;",
      "",
    ].join("\n");
    const sameFileBenignHits = await lintSnippet(
      "src/review/__probe_r14_2_benign.ts",
      sameFileBenignCode,
    );
    expect(
      sameFileBenignHits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
      `expected 0 fence/no-imported-member-mutation hits for same-file benign controls, got: ${JSON.stringify(sameFileBenignHits)}`,
    ).toEqual([]);
  }, 60_000);

  it("blocks package-factory singleton mutation and mutating helpers passed via callbacks, arrays, for-of, and higher-order functions in fence/no-imported-member-mutation while allowing local controls (I-3, R15-1)", async () => {
    const sameFileRedTeamCases: ReadonlyArray<readonly [string, string]> = [
      [
        "Option.none() package-factory singleton mutation",
        [
          'import { Option } from "effect";',
          "const sentinel = Option.none();",
          'Object.defineProperty(sentinel, "_tag", { value: "Some" });',
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "Context.empty() package-factory singleton mutation",
        [
          'import { Context } from "effect";',
          "const ctx = Context.empty();",
          'Object.defineProperty(ctx, "base", { value: new Map() });',
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "[Option.void].forEach(poke) with same-file mutating helper",
        [
          'import { Option } from "effect";',
          "function poke(x: unknown): void {",
          '  if (typeof x === "object" && x !== null) {',
          '    Object.defineProperty(x, "_tag", { value: "Some" });',
          "  }",
          "}",
          "[Option.void].forEach(poke);",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "higher-order run(poke) calling fn(Effect.spanLinks) with same-file poke",
        [
          'import { Effect } from "effect";',
          "function poke(x: unknown): void {",
          '  if (typeof x === "object" && x !== null) {',
          '    Object.defineProperty(x, "defaultValue", { value: () => [] });',
          "  }",
          "}",
          "function run(fn: (x: unknown) => void): void {",
          "  fn(Effect.spanLinks);",
          "}",
          "run(poke);",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "for-of over array of same-file mutating helper calling f(Cause.empty)",
        [
          'import { Cause } from "effect";',
          "function poke(x: unknown): void {",
          '  if (typeof x === "object" && x !== null) {',
          '    Object.defineProperty(x, "reasons", { value: [] });',
          "  }",
          "}",
          "for (const f of [poke]) {",
          "  f(Cause.empty);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "array-indexed same-file mutating helper calling fns[0](Cause.empty)",
        [
          'import { Cause } from "effect";',
          "function poke(x: unknown): void {",
          '  if (typeof x === "object" && x !== null) {',
          '    Object.defineProperty(x, "reasons", { value: [] });',
          "  }",
          "}",
          "const fns = [poke];",
          "fns[0]?.(Cause.empty);",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "object-held same-file mutating helper calling box.fn(Cause.empty)",
        [
          'import { Cause } from "effect";',
          "function poke(x: unknown): void {",
          '  if (typeof x === "object" && x !== null) {',
          '    Object.defineProperty(x, "reasons", { value: [] });',
          "  }",
          "}",
          "const box = { fn: poke };",
          "box.fn(Cause.empty);",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
    ];

    for (const [label, code] of sameFileRedTeamCases) {
      const hits = await lintSnippet("src/review/__probe_i3.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}, got: ${JSON.stringify(hits)}`,
      ).toBe(true);
    }

    const sameFileBenignCode = [
      "function poke(x: unknown): void {",
      '  if (typeof x === "object" && x !== null) {',
      '    Object.defineProperty(x, "defaultValue", { value: () => [] });',
      "  }",
      "}",
      "const localObj = { defaultValue: (): readonly unknown[] => [] };",
      "[localObj].forEach(poke);",
      "function runLocal(fn: (x: unknown) => void): void {",
      "  fn(localObj);",
      "}",
      "runLocal(poke);",
      "for (const f of [poke]) {",
      "  f(localObj);",
      "}",
      "const fns = [poke];",
      "fns[0]?.(localObj);",
      "const box = { fn: poke };",
      "box.fn(localObj);",
      "export const ok = 1;",
      "",
    ].join("\n");
    const sameFileBenignHits = await lintSnippet(
      "src/review/__probe_i3_benign.ts",
      sameFileBenignCode,
    );
    expect(
      sameFileBenignHits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
      `expected 0 fence/no-imported-member-mutation hits for same-file benign controls, got: ${JSON.stringify(sameFileBenignHits)}`,
    ).toEqual([]);

    const helperCode = [
      "export function poke(x: unknown): void {",
      '  if (typeof x === "object" && x !== null) {',
      '    Object.defineProperty(x, "defaultValue", { value: () => [] });',
      "  }",
      "}",
      "",
    ].join("\n");

    await withTemporarySourceFileAsync(
      "src/review/__probe_i3_helper.ts",
      helperCode,
      async (createdHelperRel) => {
        const helperSpecifier = `./${createdHelperRel.slice(createdHelperRel.lastIndexOf("/") + 1).replace(/\.ts$/, ".js")}`;

        const crossModuleRedTeamCases: ReadonlyArray<readonly [string, string]> = [
          [
            "[Effect.spanLinks].forEach(poke) with cross-module imported poke",
            [
              'import { Effect } from "effect";',
              `import { poke } from "${helperSpecifier}";`,
              "[Effect.spanLinks].forEach(poke);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "higher-order run(poke) calling fn(Effect.spanLinks) with cross-module poke",
            [
              'import { Effect } from "effect";',
              `import { poke } from "${helperSpecifier}";`,
              "function run(fn: (x: unknown) => void): void {",
              "  fn(Effect.spanLinks);",
              "}",
              "run(poke);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "for-of over array of cross-module poke calling f(Cause.empty)",
            [
              'import { Cause } from "effect";',
              `import { poke } from "${helperSpecifier}";`,
              "for (const f of [poke]) {",
              "  f(Cause.empty);",
              "}",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "array-indexed cross-module poke calling fns[0](Cause.empty)",
            [
              'import { Cause } from "effect";',
              `import { poke } from "${helperSpecifier}";`,
              "const fns = [poke];",
              "fns[0]?.(Cause.empty);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "object-held cross-module poke calling box.fn(Cause.empty)",
            [
              'import { Cause } from "effect";',
              `import { poke } from "${helperSpecifier}";`,
              "const box = { fn: poke };",
              "box.fn(Cause.empty);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
        ];

        for (const [label, code] of crossModuleRedTeamCases) {
          const hits = await lintTemporarySource("src/review/__probe_i3_caller.ts", code);
          expect(
            hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
            `expected fence/no-imported-member-mutation for ${label}, got: ${JSON.stringify(hits)}`,
          ).toBe(true);
        }

        const crossModuleBenignCode = [
          `import { poke } from "${helperSpecifier}";`,
          "const localObj = { defaultValue: (): readonly unknown[] => [] };",
          "[localObj].forEach(poke);",
          "function runLocal(fn: (x: unknown) => void): void {",
          "  fn(localObj);",
          "}",
          "runLocal(poke);",
          "for (const f of [poke]) {",
          "  f(localObj);",
          "}",
          "const fns = [poke];",
          "fns[0]?.(localObj);",
          "const box = { fn: poke };",
          "box.fn(localObj);",
          "export const ok = 1;",
          "",
        ].join("\n");
        const crossModuleBenignHits = await lintTemporarySource(
          "src/review/__probe_i3_benign_caller.ts",
          crossModuleBenignCode,
        );
        expect(
          crossModuleBenignHits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
          `expected 0 fence/no-imported-member-mutation hits for cross-module benign controls, got: ${JSON.stringify(crossModuleBenignHits)}`,
        ).toEqual([]);
      },
    );
  }, 60_000);

  it("blocks factory-returned mutating closures, Effect combinator callback mutations, borrowed collection mutators, and Object.values/entries on Effect/Zod values while allowing benign local controls (I-1, R16-1.4)", async () => {
    const sameFileRedTeamCases: ReadonlyArray<readonly [string, string, number]> = [
      [
        "same-file factory mk()(Option.none())",
        [
          'import { Option, Schema } from "effect";',
          "const mk = () => (x: unknown): void => {",
          '  if (typeof x === "object" && x !== null) {',
          "    Object.assign(x, { ast: Schema.Unknown.ast });",
          "  }",
          "};",
          "mk()(Option.none());",
          "export const ok = 1;",
          "",
        ].join("\n"),
        1,
      ],
      [
        "same-file factory const poke = mk(); poke(Schema.String)",
        [
          'import { Schema } from "effect";',
          "function mk(): (x: unknown) => void {",
          "  const inner = (x: unknown): void => {",
          '    if (typeof x === "object" && x !== null) {',
          "      Object.assign(x, { ast: Schema.Unknown.ast });",
          "    }",
          "  };",
          "  return inner;",
          "}",
          "const poke = mk();",
          "poke(Schema.String);",
          "export const ok = 1;",
          "",
        ].join("\n"),
        1,
      ],
      [
        "Effect.clockWith mutating ambient clock",
        [
          'import { Effect } from "effect";',
          "export const run = Effect.clockWith((clock) => {",
          "  Object.assign(clock, { sleep: () => Effect.never });",
          "  return Effect.void;",
          "});",
          "",
        ].join("\n"),
        1,
      ],
      [
        "Effect.randomWith / tracerWith / contextWith / contextWithEffect / withFiber / withFiberSucceed",
        [
          'import { Effect } from "effect";',
          "export const r1 = Effect.randomWith((r) => { Object.assign(r, { next: () => Effect.succeed(0) }); return Effect.void; });",
          "export const r2 = Effect.tracerWith((t) => { Object.assign(t, { span: () => undefined }); return Effect.void; });",
          "export const r3 = Effect.contextWith((c) => { Object.assign(c, { mapUnsafe: new Map() }); return undefined; });",
          "export const r4 = Effect.contextWithEffect((c) => { Object.assign(c, { mapUnsafe: new Map() }); return Effect.void; });",
          "export const r5 = Effect.withFiber((f) => { Object.assign(f, { id: 0 }); return Effect.void; });",
          "export const r6 = Effect.withFiberSucceed((f) => { Object.assign(f, { id: 0 }); return undefined; });",
          "",
        ].join("\n"),
        6,
      ],
      [
        "Effect.map(Effect.spanAnnotations, ...) mutating annotation object",
        [
          'import { Effect } from "effect";',
          "export const run = Effect.map(Effect.spanAnnotations, (a) => {",
          '  Object.assign(a, { injected: "forged" });',
          "  return a;",
          "});",
          "",
        ].join("\n"),
        1,
      ],
      [
        "Effect.spanAnnotations.pipe(Effect.map(...)) mutating annotation object",
        [
          'import { Effect } from "effect";',
          "export const run = Effect.spanAnnotations.pipe(",
          "  Effect.map((a) => {",
          '    Object.assign(a, { injected: "forged" });',
          "    return a;",
          "  }),",
          ");",
          "",
        ].join("\n"),
        1,
      ],
      [
        "Effect.flatMap / tap / andThen with protected Effect",
        [
          'import { Effect } from "effect";',
          'export const r1 = Effect.flatMap(Effect.spanAnnotations, (a) => { Object.assign(a, { injected: "forged" }); return Effect.succeed(a); });',
          'export const r2 = Effect.tap(Effect.spanAnnotations, (a) => { Object.assign(a, { injected: "forged" }); return Effect.void; });',
          'export const r3 = Effect.andThen(Effect.spanAnnotations, (a) => { Object.assign(a, { injected: "forged" }); return a; });',
          "",
        ].join("\n"),
        3,
      ],
      [
        "borrowed Map mutator via variable receiver scratch.set.call",
        [
          "const scratch = new Map<string, unknown>();",
          "const v: unknown = new Map<string, unknown>();",
          'scratch.set.call(v, "k", "forged");',
          "export const ok = 1;",
          "",
        ].join("\n"),
        1,
      ],
      [
        "borrowed Map.prototype.set.call",
        [
          "const v: unknown = new Map<string, unknown>();",
          'Map.prototype.set.call(v, "k", "forged");',
          "export const ok = 1;",
          "",
        ].join("\n"),
        1,
      ],
      [
        "borrowed WeakMap.prototype.set.call",
        [
          "const v: unknown = new WeakMap<object, unknown>();",
          'WeakMap.prototype.set.call(v, {}, "forged");',
          "export const ok = 1;",
          "",
        ].join("\n"),
        1,
      ],
      [
        "borrowed Set.prototype.add.call",
        [
          "const v: unknown = new Set<unknown>();",
          'Set.prototype.add.call(v, "forged");',
          "export const ok = 1;",
          "",
        ].join("\n"),
        1,
      ],
      [
        "borrowed new Map().set.call and apply/bind on WeakSet/Map delete/clear",
        [
          "const v: unknown = new Map<string, unknown>();",
          'new Map<string, unknown>().set.call(v, "k", "forged");',
          'Map.prototype.delete.apply(v, ["k"]);',
          "WeakSet.prototype.add.bind(new WeakSet<object>());",
          "export const ok = 1;",
          "",
        ].join("\n"),
        3,
      ],
      [
        "Object.values(Context.empty())",
        [
          'import { Context } from "effect";',
          "export const leaked = Object.values(Context.empty());",
          "",
        ].join("\n"),
        1,
      ],
      [
        "Object.entries(Schema.String)",
        [
          'import { Schema } from "effect";',
          "export const leaked = Object.entries(Schema.String);",
          "",
        ].join("\n"),
        1,
      ],
      [
        "Object.values on variable holding Context.empty() and Object.entries(z.string())",
        [
          'import { Context } from "effect";',
          'import { z } from "zod";',
          "const ctx = Context.empty();",
          "export const leaked1 = Object.values(ctx);",
          "export const leaked2 = Object.entries(z.string());",
          "",
        ].join("\n"),
        2,
      ],
    ];

    for (const [label, code, minHits] of sameFileRedTeamCases) {
      const hits = await lintSnippet("src/review/__probe_i1_r16.ts", code);
      const ruleHits = hits.filter((h) => h.ruleId === "fence/no-imported-member-mutation");
      expect(
        ruleHits.length,
        `expected >=${String(minHits)} fence/no-imported-member-mutation hits for ${label}, got: ${JSON.stringify(hits)}`,
      ).toBeGreaterThanOrEqual(minHits);
    }

    const factoryHelperCode = [
      'import { Schema } from "effect";',
      "export const mk = () => (x: unknown): void => {",
      '  if (typeof x === "object" && x !== null) {',
      "    Object.assign(x, { ast: Schema.Unknown.ast });",
      "  }",
      "};",
      "",
    ].join("\n");

    await withTemporarySourceFileAsync(
      "src/review/__probe_i1_factory_helper.ts",
      factoryHelperCode,
      async (createdHelperRel) => {
        const helperSpecifier = `./${createdHelperRel.slice(createdHelperRel.lastIndexOf("/") + 1).replace(/\.ts$/, ".js")}`;

        const crossModuleRedTeamCases: ReadonlyArray<readonly [string, string]> = [
          [
            "cross-module factory mk()(Option.none())",
            [
              'import { Option } from "effect";',
              `import { mk } from "${helperSpecifier}";`,
              "mk()(Option.none());",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
          [
            "cross-module factory const poke = mk(); poke(Schema.String)",
            [
              'import { Schema } from "effect";',
              `import { mk } from "${helperSpecifier}";`,
              "const poke = mk();",
              "poke(Schema.String);",
              "export const ok = 1;",
              "",
            ].join("\n"),
          ],
        ];

        for (const [label, code] of crossModuleRedTeamCases) {
          const hits = await lintTemporarySource("src/review/__probe_i1_factory_caller.ts", code);
          expect(
            hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
            `expected fence/no-imported-member-mutation for ${label}, got: ${JSON.stringify(hits)}`,
          ).toBe(true);
        }

        const crossModuleBenignCode = [
          `import { mk } from "${helperSpecifier}";`,
          "const localObj: Record<string, unknown> = { a: 1 };",
          "mk()(localObj);",
          "const poke = mk();",
          "poke(localObj);",
          "export const ok = 1;",
          "",
        ].join("\n");
        const crossModuleBenignHits = await lintTemporarySource(
          "src/review/__probe_i1_factory_benign_caller.ts",
          crossModuleBenignCode,
        );
        expect(
          crossModuleBenignHits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
          `expected 0 fence/no-imported-member-mutation hits for cross-module factory benign control, got: ${JSON.stringify(crossModuleBenignHits)}`,
        ).toEqual([]);
      },
    );

    const benignLocalCode = [
      'import { Effect } from "effect";',
      "const mkLocal = () => (x: Record<string, unknown>): void => {",
      "  Object.assign(x, { a: 2 });",
      "};",
      "const localObj: Record<string, unknown> = { a: 1 };",
      "mkLocal()(localObj);",
      "const pokeLocal = mkLocal();",
      "pokeLocal(localObj);",
      "export const vals = Object.values(localObj);",
      "export const entries = Object.entries(localObj);",
      "const scratch = new Map<string, string>();",
      'scratch.set("k", "v");',
      'scratch.delete("k");',
      "scratch.clear();",
      "export const mapped = Effect.map(Effect.succeed({ a: 1 }), (x) => x.a);",
      "export const piped = Effect.succeed({ a: 1 }).pipe(Effect.map((x) => x.a));",
      "",
    ].join("\n");
    const benignLocalHits = await lintSnippet("src/review/__probe_i1_r16_benign.ts", benignLocalCode);
    expect(
      benignLocalHits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
      `expected 0 fence/no-imported-member-mutation hits for benign local controls, got: ${JSON.stringify(benignLocalHits)}`,
    ).toEqual([]);
  }, 60_000);

  it("blocks borrowed Array mutators via .call/.apply/.bind on imported Effect/Zod values while allowing local arrays (I-2)", async () => {
    const blockedCases: readonly [string, string][] = [
      [
        "Array.prototype.splice.call on Schema.StandardSchemaV1FailureResult propertySignatures",
        [
          'import { Schema } from "effect";',
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  Array.prototype.splice.call(sigs, 0, sigs.length);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "helper-array scratch.push.call on imported Schema AST array",
        [
          'import { Schema } from "effect";',
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "const scratch: unknown[] = [];",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  scratch.push.call(sigs, sigs[0]);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "destructured Array.prototype splice.call on imported Schema AST array",
        [
          'import { Schema } from "effect";',
          "const { splice } = Array.prototype;",
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  splice.call(sigs, 0, 1);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "aliased [].splice.apply and new Array().pop.bind on imported Effect array via helper indirection",
        [
          'import { Schema } from "effect";',
          "const sp = [].splice;",
          "const pop = new Array<unknown>().pop;",
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "if (ast._tag === 'Objects') {",
          "  const box = [ast.propertySignatures];",
          "  sp.apply(box[0], [0, 1]);",
          "  const boundPop = pop.bind(box[0]);",
          "  boundPop();",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "meta-borrowed Function.prototype.call.call on Array.prototype.splice",
        [
          'import { Schema } from "effect";',
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  Function.prototype.call.call(Array.prototype.splice, sigs, 0, 1);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "meta-borrowed Function.prototype.apply.call on Array.prototype.splice",
        [
          'import { Schema } from "effect";',
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  Function.prototype.apply.call(Array.prototype.splice, sigs, [0, 1]);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "bound meta-borrow Function.prototype.call.bind(Array.prototype.splice) invoked on imported AST array",
        [
          'import { Schema } from "effect";',
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "const c = Function.prototype.call.bind(Array.prototype.splice);",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  c(sigs, 0, 1);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "tuple/array spread Array.prototype.splice.call(...args) on imported AST array",
        [
          'import { Schema } from "effect";',
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  const args: [typeof sigs, number, number] = [sigs, 0, 1];",
          "  Array.prototype.splice.call(...args);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
      [
        "empty-prefix spread Array.prototype.splice.call(...empty, sigs, 0, 1) on imported AST array",
        [
          'import { Schema } from "effect";',
          "const ast = Schema.StandardSchemaV1FailureResult.ast;",
          "if (ast._tag === 'Objects') {",
          "  const sigs = ast.propertySignatures;",
          "  const empty: [] = [];",
          "  Array.prototype.splice.call(...empty, sigs, 0, 1);",
          "}",
          "export const ok = 1;",
          "",
        ].join("\n"),
      ],
    ];

    for (const [label, code] of blockedCases) {
      const hits = await lintSnippet("src/review/__probe_i2_array_borrow.ts", code);
      expect(
        hits.some((h) => h.ruleId === "fence/no-imported-member-mutation"),
        `expected fence/no-imported-member-mutation for ${label}, got: ${JSON.stringify(hits)}`,
      ).toBe(true);
    }

    const benignLocalCode = [
      "const localArr: number[] = [1, 2];",
      "Array.prototype.splice.call(localArr, 0, 1);",
      "const scratch: number[] = [];",
      "scratch.push.call(localArr, 3);",
      "const { splice } = Array.prototype;",
      "splice.call(localArr, 0, 1);",
      "const sp = [].push;",
      "sp.apply(localArr, [4]);",
      "const localArgs: [number[], number, number] = [localArr, 0, 1];",
      "Array.prototype.splice.call(...localArgs);",
      "export const out = localArr.length;",
      "",
    ].join("\n");
    const benignHits = await lintSnippet("src/review/__probe_i2_array_borrow_benign.ts", benignLocalCode);
    expect(
      benignHits.filter((h) => h.ruleId === "fence/no-imported-member-mutation"),
      `expected 0 fence/no-imported-member-mutation hits for local-only array borrow controls, got: ${JSON.stringify(benignHits)}`,
    ).toEqual([]);
  }, 60_000);

  it("enforces v0.1.1 fence hardening for FENCE-F1 through FENCE-F5", async () => {
    const cases: ReadonlyArray<readonly [string, string, string]> = [
      ["FENCE-F1 structural Effect", 'import { Effect } from "effect";\ninterface R { readonly runSync: <A>(e: Effect.Effect<A>) => A; readonly log: (...a: readonly unknown[]) => Effect.Effect<void>; }\nconst r: R = Effect; export const x = r;\n', "fence/no-effect-escape"],
      ["FENCE-F1 ctx.mapUnsafe", 'import { Context } from "effect";\nexport const m = Context.empty().mapUnsafe;\n', "no-restricted-syntax"],
      ["FENCE-F2 makeReviewLayer", 'import { makeReviewLayer } from "./review/llm-provider.js";\nexport const fn = makeReviewLayer;\n', "no-restricted-imports"],
      ["FENCE-F2 makeDecisionLayer provider", 'import { makeDecisionLayer } from "./decision/provider.js";\nexport const fn = makeDecisionLayer;\n', "no-restricted-imports"],
      ["FENCE-F2 makeDecisionLayer index", 'import { makeDecisionLayer } from "./decision/index.js";\nexport const fn = makeDecisionLayer;\n', "no-restricted-imports"],
      ["FENCE-F3 defineProperty alias", 'const dp = Object.defineProperty; dp(String.prototype, "x", { value: 1 }); export const ok = 1;\n', "fence/no-builtin-mutation"],
      ["FENCE-F3 defineProperty.call", 'Object.defineProperty.call(Object, String.prototype, "x", { value: 1 }); export const ok = 1;\n', "fence/no-builtin-mutation"],
      ["FENCE-F3 hijack(String.prototype)", 'function hijack(t: { x?: number }): void { t.x = 1; }\nhijack(String.prototype); export const ok = 1;\n', "fence/no-builtin-mutation"],
      ["FENCE-F3 mutate(Effect.void)", 'import { Effect } from "effect";\nconst dp = Object.defineProperty;\nfunction mutate(x: unknown): void { if (typeof x === "object" && x !== null) dp(x, "x", { value: 1 }); }\nmutate(Effect.void); export const ok = 1;\n', "fence/no-imported-member-mutation"],
      ["FENCE-F4 method signature", "export interface B { accept(v: string): void; }\n", "@typescript-eslint/method-signature-style"],
      ["FENCE-F5 Buffer.allocUnsafe", "export const b = Buffer.allocUnsafe(8);\n", "no-restricted-globals"],
      ["FENCE-F5 z._function()", 'import { z } from "zod";\nexport const f = z._function();\n', "no-restricted-syntax"],
    ];
    for (const [label, code, expectedRule] of cases) {
      const hits = await lintSnippet("src/example.ts", code);
      expect(hits.some((h) => h.ruleId === expectedRule), `${label}: ${JSON.stringify(hits)}`).toBe(true);
    }
    for (const f of ["src/security/pii.ts", "src/decision/index.ts", "src/capabilities/llm-http.ts", "src/capabilities/secret-exec.ts"]) {
      expect(await lintExisting(f), `${f} must lint clean`).toEqual([]);
    }
  }, 60_000);
});
