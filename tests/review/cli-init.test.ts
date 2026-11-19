import path from "node:path";
import { describe, expect, it } from "vitest";
import { helpText, parseArgs } from "../../src/review/cli.js";
import { PROVIDER_CREDENTIAL_ENV } from "../../src/review/env-names.js";
import {
  fileExists,
  listChecklistYaml,
  readRepoText,
  readText,
  runIroncage,
  withTempDir,
  writeText,
} from "./cli-harness.mjs";

const sampleCredential = "ironcage-cli-test-key";
const guidanceFiles = [
  "AGENTS.md",
  "CLAUDE.md",
  ".cursorrules",
  ".github/copilot-instructions.md",
];
const minimalDiff = [
  "diff --git a/src/new.ts b/src/new.ts",
  "index 1111111..2222222 100644",
  "--- a/src/new.ts",
  "+++ b/src/new.ts",
  "@@ -0,0 +1,2 @@",
  "+export const value = 1;",
  "",
].join("\n");

const assertInvalidWithoutEcho = (argv: readonly string[], secret: string) => {
  const parsed = parseArgs(argv);
  expect(parsed._tag).toBe("invalid");
  if (parsed._tag === "invalid") {
    expect(parsed.details.includes(secret)).toBe(false);
  }
  return parsed;
};

const assertScaffoldMatches = (targetDir: string) => {
  for (const relPath of guidanceFiles) {
    const dest = path.join(targetDir, relPath);
    expect(fileExists(dest)).toBe(true);
    expect(readText(dest)).toBe(readRepoText(relPath));
  }
  const expectedYaml = listChecklistYaml();
  expect(expectedYaml.length).toBe(13);
  expect(listChecklistYaml(targetDir)).toEqual(expectedYaml);
  for (const name of expectedYaml) {
    const relPath = path.join("checklist", name);
    expect(readText(path.join(targetDir, relPath))).toBe(readRepoText(relPath));
  }
};

describe("cli init arguments", () => {
  it("parses defaults, --dir, and --force in any order", () => {
    expect(parseArgs(["init"])).toEqual({ _tag: "init", dir: ".", force: false });
    expect(parseArgs(["init", "--dir", "apps/web"])).toEqual({
      _tag: "init",
      dir: "apps/web",
      force: false,
    });
    expect(parseArgs(["init", "--force"])).toEqual({ _tag: "init", dir: ".", force: true });
    expect(parseArgs(["init", "--dir", "apps/web", "--force"])).toEqual({
      _tag: "init",
      dir: "apps/web",
      force: true,
    });
    expect(parseArgs(["init", "--force", "--dir", "apps/web"])).toEqual({
      _tag: "init",
      dir: "apps/web",
      force: true,
    });
  });

  it("rejects missing, empty, or flag-like --dir values", () => {
    expect(parseArgs(["init", "--dir"])).toEqual({
      _tag: "invalid",
      details: "--dir requires a value",
    });
    expect(parseArgs(["init", "--dir", "--force"])).toEqual({
      _tag: "invalid",
      details: "--dir requires a value",
    });
    expect(parseArgs(["init", "--dir", "   "])).toEqual({
      _tag: "invalid",
      details: "--dir requires a non-empty value",
    });
  });

  it("rejects unknown flags, positionals, and API key flags without echoing", () => {
    assertInvalidWithoutEcho(["init", "--unknown"], "--unknown");
    assertInvalidWithoutEcho(["init", sampleCredential], sampleCredential);
    assertInvalidWithoutEcho(["init", "--diff", "x.diff"], "x.diff");
    for (const keyFlag of ["--api-key", "--key", "-k"]) {
      const rejected = assertInvalidWithoutEcho(["init", keyFlag, sampleCredential], sampleCredential);
      if (rejected._tag === "invalid") {
        expect(rejected.details.includes(PROVIDER_CREDENTIAL_ENV)).toBe(true);
      }
    }
  });

  it("handles --help and empty argv usage", () => {
    expect(parseArgs(["init", "--help"])).toEqual({ _tag: "help" });
    expect(parseArgs(["--help"])).toEqual({ _tag: "help" });
    expect(parseArgs(["-h"])).toEqual({ _tag: "help" });
    const empty = parseArgs([]);
    expect(empty._tag).toBe("invalid");
    if (empty._tag === "invalid") {
      expect(empty.details.includes("init")).toBe(true);
    }
  });
});

describe("cli helpText", () => {
  it("documents init, --dir, --force, and gemini provider", () => {
    expect(helpText.includes("ironcage init [--dir <target>] [--force]")).toBe(true);
    expect(helpText.includes("--dir")).toBe(true);
    expect(helpText.includes("--force")).toBe(true);
    expect(helpText.includes("openai, anthropic, or gemini (default openai)")).toBe(true);
    expect(helpText.includes("openai or anthropic")).toBe(false);
  });
});

describe("ironcage init CLI subprocess", () => {
  it(
    "scaffolds guidance and all 13 checklist files into --dir",
    () => {
      withTempDir((dir) => {
        const target = path.join(dir, "project");
        const result = runIroncage(["init", "--dir", target]);
        expect(result.status).toBe(0);
        expect(result.stderr).toBe("");
        assertScaffoldMatches(target);
      });
    },
    60_000,
  );

  it(
    "defaults --dir to current working directory",
    () => {
      withTempDir((dir) => {
        const result = runIroncage(["init"], { cwd: dir });
        expect(result.status).toBe(0);
        assertScaffoldMatches(dir);
      });
    },
    60_000,
  );

  it(
    "exits 2 when --dir points to a regular file",
    () => {
      withTempDir((dir) => {
        const fileTarget = path.join(dir, "not-a-dir.txt");
        writeText(fileTarget, "occupied");
        const result = runIroncage(["init", "--dir", fileTarget]);
        expect(result.status).toBe(2);
        expect(result.stderr.includes("not a directory")).toBe(true);
      });
    },
    60_000,
  );
});

describe("ironcage init overwrite behavior", () => {
  it(
    "skips existing files without --force and creates missing files",
    () => {
      withTempDir((dir) => {
        const agentsPath = path.join(dir, "AGENTS.md");
        const versionPath = path.join(dir, "checklist", "version.yaml");
        writeText(agentsPath, "keep-existing-agents");
        writeText(versionPath, "keep-existing-version");

        const result = runIroncage(["init", "--dir", dir]);
        expect(result.status).toBe(0);
        expect(result.stdout.includes("skipped AGENTS.md")).toBe(true);
        expect(readText(agentsPath)).toBe("keep-existing-agents");
        expect(readText(versionPath)).toBe("keep-existing-version");
        expect(readText(path.join(dir, "CLAUDE.md"))).toBe(readRepoText("CLAUDE.md"));
        expect(readText(path.join(dir, "checklist", "giant-file.yaml"))).toBe(
          readRepoText(path.join("checklist", "giant-file.yaml")),
        );
      });
    },
    60_000,
  );

  it(
    "overwrites existing files when --force is passed",
    () => {
      withTempDir((dir) => {
        writeText(path.join(dir, "AGENTS.md"), "stale-agents");
        writeText(path.join(dir, "checklist", "version.yaml"), "stale-version");

        const result = runIroncage(["init", "--dir", dir, "--force"]);
        expect(result.status).toBe(0);
        expect(result.stdout.includes("overwrote AGENTS.md")).toBe(true);
        assertScaffoldMatches(dir);
      });
    },
    60_000,
  );
});

describe("bundled checklist fallback subprocess", () => {
  it(
    "falls back to bundled checklist when ./checklist is absent",
    () => {
      withTempDir((dir) => {
        writeText(path.join(dir, "change.diff"), minimalDiff);
        const result = runIroncage(["review", "--diff", "change.diff"], {
          cwd: dir,
          env: { IRONCAGE_KEY_SOURCE: "env", IRONCAGE_API_KEY: "" },
        });
        expect(result.status).toBe(2);
        expect(result.stderr.includes("unable to read the checklist directory")).toBe(false);
        expect(result.stderr.includes("provider credential is missing")).toBe(true);
      });
    },
    60_000,
  );

  it(
    "fails closed when explicit --checklist directory is missing",
    () => {
      withTempDir((dir) => {
        writeText(path.join(dir, "change.diff"), minimalDiff);
        const result = runIroncage(
          ["review", "--diff", "change.diff", "--checklist", "missing-dir"],
          { cwd: dir, env: { IRONCAGE_KEY_SOURCE: "env", IRONCAGE_API_KEY: "" } },
        );
        expect(result.status).toBe(2);
        expect(result.stderr.includes("unable to read the checklist directory")).toBe(true);
      });
    },
    60_000,
  );
});
