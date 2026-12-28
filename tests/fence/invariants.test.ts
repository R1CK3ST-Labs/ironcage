import path from "node:path";
import * as EffectPkg from "effect";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { ClassifiedToken } from "../../src/security/pii.js";
import { registerClassifiedBrandCheck } from "../../src/shared/type-guards.js";
import {
  calculateFileConfig,
  capabilityExportProblems,
  codegenFlagProblems,
  fenceProblems,
  LOCK_FILES,
  lintExisting,
  lintSnippet,
  lintTemporarySource,
  listScriptMjsFiles,
  lockProblems,
  npmrcProblems,
  packageAllowlistProblems,
  probeNonEntryHostImportCliMain,
  probeUnflaggedCliReexec,
  runBootstrapSignalProbe,
  scriptsContainmentProblems,
  singletonFreezeProblems,
  sourceTreeProblems,
  withTemporarySourceFile,
  withTemporarySourceFileAsync,
  writeLock,
} from "../../scripts/fence-invariants.mjs";
import {
  CLI_CONTAINMENT_LAYER,
  silentConsole,
} from "../../scripts/cli-runtime.mjs";
import * as fencePolicy from "../../scripts/fence-policy.mjs";
import {
  ALLOWED_SRC_PACKAGE_IMPORTS,
  BUILTIN_GLOBAL_NAMES,
  BUILTIN_HOST_GLOBAL_NAMES,
  CAPABILITY_RUNNER_RESTRICTIONS,
} from "../../scripts/fence-policy.mjs";
import {
  CODEGEN_FLAG,
  hasNegatedCodegenInNodeOptions,
  isNegatedCodegenFlag,
  REEXEC_GUARD_ENV,
  runCodegenBootstrap,
  stripCodegenFlags,
} from "../../scripts/bootstrap-codegen.mjs";
import * as effectContainmentModule from "../../scripts/effect-containment.mjs";
import { assertRegisterHooksSupported } from "../../scripts/effect-containment.mjs";
import * as hardenIntrinsicsModule from "../../scripts/harden-intrinsics.mjs";
import {
  allocateUniqueInventoryLabel,
  DISCOVERY_EFFECT_NAMESPACE_NAMES,
  EXPLICIT_INTRINSIC_NAMES,
  isSupportedEffectVersion,
  SKIPPED_PROTOTYPES,
  SUPPORTED_EFFECT_RANGE,
} from "../../scripts/harden-intrinsics.mjs";
import {
  isAllowedHarnessWritePath,
  probeAllGlobalThisBindingsLockedAndRedactPrimordials,
  probeAllowlistedEffectNamespaceCompleteness,
  probeBootstrapHardenFailClosed,
  probeBootstrapHardenPostHardeningCopy,
  probeClassifiedEmailIndependentOfZodRegexes,
  probeCliContainmentCapabilityToken,
  probeCliHookOrderingEnforced,
  probeClosurePrivateSnapshotCollections,
  probeConsumerGlobalStaysMutableAfterHardenRuntime,
  probeContextRefActionableUpgradeError,
  probeContextRefStrictDescriptorsAndCliAuth,
  probeContextReferenceDefaultsHardened,
  probeContextReferenceImportSnapshotTamper,
  probeContextReferencesHardenedAndCliHook,
  probeDeepFrozenContainmentLayer,
  probeDeepSingletonGraphHardened,
  probeDeepUnlockedGlobalAliases,
  probeDenylistHeadersRejected,
  probeDepth1PlatformUnlockedGlobalsAndEarlyConsumerGlobals,
  probeDerivedDenylistAndUnknownUnlockedGlobals,
  probeDiscoveryFailClosedWiring,
  probeDynamicContextReferenceCount,
  probeEffectAndZodFullHardeningBehavioral,
  probeEffectAndZodInstancePrototypesHardened,
  probeEffectConstructorsFrozen,
  probeEffectDiscoverySideEffectFreeAndMemoized,
  probeEffectDirectoryFalsePositivesR19,
  probeEffectDuplicateBomAndBoundedWalkR19,
  probeEffectDuplicateFailClosedInspector,
  probeEffectDuplicateHookMemoryBoundedR19,
  probeEffectDuplicateIsolatedLegs,
  probeEffectDuplicateLoadedCopies,
  probeEffectDuplicateNoFalsePositives,
  probeEffectDuplicateR20,
  probeEffectDuplicateRenamedNamelessVendored,
  probeEffectDuplicateWorkspaceDedupeHint,
  probeEffectModuleFunctionSingletonsHardened,
  probeEffectModuleWalkAndGeneratorClassHardening,
  probeEffectPeerVersionAndDuplicateInstance,
  probeEffectSingletonValuesHardened,
  probeEffectVersionRangeFixtures,
  probeErrorStackTraceLimitHardening,
  probeGetterSafeImportNoDeprecations,
  probeGlobalUrlRebindBlocked,
  probeHardenFailFastBeforeFreezeOnMissingCodegen,
  probeHardenIntrinsicsReloadR20,
  probeHardenLateGlobalAndFrozenLists,
  probeHardenOptInFailClosed,
  probeHardenRequireCodegenFlag,
  probeHardenRuntimeDefaultCodegenCheck,
  probeHardenRuntimeExport,
  probeHardenRuntimeExtraTargetFailClosed,
  probeHardenRuntimeSealedRegexesReport,
  probeHardenRuntimeUnderThrowDeprecation,
  probeHashMapNodePrototypesHardened,
  probeInternalizedCliContainmentHook,
  probeJsonRebindRedactProtected,
  probeLeafModuleIsolationAndOneShotHookRegistration,
  probeLegacyObjectAccessorsRemoved,
  probeLockPrepareStackTraceOption,
  probeNativeErrorSubclassesHardened,
  probeNativeGlobalProvenanceHardening,
  probeNonEntryHostImportIroncageBin,
  probeObjectAndFunctionPrototypeOverrideTaming,
  probePackedHardenExport,
  probePreHardenEffectErrorProtoPoisoning,
  probeRegExpCompileAndZodRegistryHardened,
  probeRegExpLegacyStaticsRemoved,
  probeRuntimeUnlockedGlobalsAliasesAndReadonlyGlobals,
  probeSrcUsageEffectAndZodConformance,
  probeStructuralEffectHardeningAndDiscovery,
  probeSymbolGlobalThisBindingsLocked,
  probeTightenedUnlockedGlobalsMatrix,
  probeZodDeepFreezeAndSealedSets,
  probeUniqueInventoryLabels,
  probeUnlockedGlobalsAndSnapshotSemantics,
  probeZodDescribeAndMetaPostHardeningError,
  probeZodRegexesHardened,
  probeZodSetContentsVerification,
  readRepoText,
  readText,
  runCliEntry,
  runIroncage,
  withTempDir,
  withTempDirAsync,
  writeText,
} from "../review/cli-harness.mjs";

const copyLockedTree = (dir: string): void => {
  for (const relPath of LOCK_FILES) {
    writeText(`${dir}/${relPath}`, readRepoText(relPath));
  }
  writeText(`${dir}/fence.lock.json`, readRepoText("fence.lock.json"));
};

const countEffectContextReferences = (): number => {
  const seen = new Set<unknown>();
  const topValues: readonly unknown[] = Object.values(EffectPkg);
  for (const value of topValues) {
    if (value === null || value === undefined) {
      continue;
    }
    if (EffectPkg.Context.isKey(value) && EffectPkg.Context.isReference(value)) {
      seen.add(value);
      continue;
    }
    if (
      typeof value === "object" &&
      Object.prototype.toString.call(value) === "[object Module]"
    ) {
      const memberValues: readonly unknown[] = Object.values(value);
      for (const memberValue of memberValues) {
        if (
          memberValue !== null &&
          memberValue !== undefined &&
          EffectPkg.Context.isKey(memberValue) &&
          EffectPkg.Context.isReference(memberValue)
        ) {
          seen.add(memberValue);
        }
      }
    }
  }
  return seen.size;
};

describe("fence lock and capability export invariants (RT-6, RT-11)", () => {
  it("fails verify-fence when package-lock.json changes or a toolchain entry lacks registry integrity", () => {
    withTempDir((dir) => {
      copyLockedTree(dir);
      expect(lockProblems(dir)).toEqual([]);

      const originalLock = readRepoText("package-lock.json");
      writeText(`${dir}/package-lock.json`, `${originalLock}\n`);
      expect(lockProblems(dir)).toContain("fence lock mismatch for package-lock.json");

      const LockSchema = z.object({
        packages: z.record(z.string(), z.record(z.string(), z.unknown())),
      });
      const parsed = LockSchema.parse(JSON.parse(originalLock));
      const eslintEntry = parsed.packages["node_modules/eslint"];
      if (eslintEntry !== undefined) {
        parsed.packages["node_modules/eslint"] = {
          ...eslintEntry,
          resolved: "https://untrusted.example/eslint.tgz",
        };
        delete parsed.packages["node_modules/eslint"]["integrity"];
      }
      writeText(`${dir}/package-lock.json`, JSON.stringify(parsed, null, 2));
      writeLock(dir);
      const toolchainProblems = lockProblems(dir);
      expect(
        toolchainProblems.some((p) => p.includes("node_modules/eslint must resolve to registry.npmjs.org")),
      ).toBe(true);
      expect(
        toolchainProblems.some((p) => p.includes("node_modules/eslint must include sha512 integrity")),
      ).toBe(true);
    });
  });

  it("detects phantom banned names and unlisted runner exports in capability modules", () => {
    withTempDir((dir) => {
      for (const rel of [
        "src/capabilities/secret-exec.ts",
        "src/capabilities/llm-http.ts",
        "src/capabilities/reachability.ts",
        "src/review/llm-provider.ts",
        "src/decision/provider.ts",
      ]) {
        writeText(`${dir}/${rel}`, readRepoText(rel));
      }
      expect(capabilityExportProblems(CAPABILITY_RUNNER_RESTRICTIONS, dir)).toEqual([]);

      const phantom = CAPABILITY_RUNNER_RESTRICTIONS.map((entry) =>
        entry.modulePath === "src/capabilities/secret-exec"
          ? { ...entry, importNames: [...entry.importNames, "PhantomExportLive"] }
          : entry,
      );
      expect(capabilityExportProblems(phantom, dir)).toContain(
        "src/capabilities/secret-exec.ts does not export PhantomExportLive listed in CAPABILITY_RUNNER_RESTRICTIONS",
      );

      writeText(
        `${dir}/src/capabilities/secret-exec.ts`,
        `${readRepoText("src/capabilities/secret-exec.ts")}\nexport const runUnlistedRunner = (): number => 1;\n`,
      );
      expect(capabilityExportProblems(CAPABILITY_RUNNER_RESTRICTIONS, dir)).toContain(
        "src/capabilities/secret-exec.ts exports unlisted runner runUnlistedRunner",
      );
    });
  });
});

describe("temporary file safety and .d. declaration ban (A2, RT-9)", () => {
  it("refuses to overwrite existing files and rejects un-awaited promises in withTemporarySourceFile", async () => {
    expect(() =>
      withTemporarySourceFile("src/example.ts", "// tamper\n", () => "bad", { unique: false }),
    ).toThrow(/refusing to overwrite existing file/);
    expect(readRepoText("src/example.ts")).not.toContain("// tamper");

    withTempDir((dir) => {
      writeText(`${dir}/src/existing.ts`, "// original\n");
      expect(() =>
        withTemporarySourceFile("src/existing.ts", "// overwrite\n", () => "bad", {
          rootDir: dir,
          unique: false,
        }),
      ).toThrow(/refusing to overwrite existing file/);
      expect(readText(`${dir}/src/existing.ts`)).toBe("// original\n");

      expect(() =>
        withTemporarySourceFile(
          "src/__async_probe__.ts",
          "export const x = 1;\n",
          () => Promise.resolve("async"),
          { rootDir: dir },
        ),
      ).toThrow(/use withTemporarySourceFileAsync/);
    });

    await withTempDirAsync(async (dir) => {
      writeText(`${dir}/src/placeholder.ts`, "export const ok = 1;\n");
      let seenPath = "";
      const done = await withTemporarySourceFileAsync(
        "src/__async_ok__.ts",
        "export const x = 1;\n",
        async (rel) => {
          seenPath = rel;
          await Promise.resolve();
          return "ok";
        },
        { rootDir: dir },
      );
      expect(done).toBe("ok");
      expect(seenPath).toMatch(/^src\/__async_ok__-[0-9a-f-]+\.ts$/);
    });
  });

  it("rejects compound .d.x.ts files, stray eslint configs, and unlisted capability/workflow/declaration files via sourceTreeProblems()", () => {
    expect(sourceTreeProblems()).toEqual([]);
    withTempDir((dir) => {
      writeText(`${dir}/src/example.ts`, readRepoText("src/example.ts"));
      writeText(`${dir}/src/review/x.d.x.ts`, "declare const x: number;\n");
      writeText(`${dir}/eslint.config.js`, "export default [];\n");
      writeText(`${dir}/tests/unlisted.d.mts`, "export declare const x: number;\n");
      writeText(`${dir}/src/capabilities/extra.ts`, "export const extra = 1;\n");
      writeText(`${dir}/.github/workflows/extra.yml`, "name: extra\n");
      const problems = sourceTreeProblems(dir);
      expect(problems.some((p) => p.includes("src/review/x.d.x.ts"))).toBe(true);
      expect(problems.some((p) => p.includes("eslint.config.js"))).toBe(true);
      expect(problems.some((p) => p.includes("tests/unlisted.d.mts"))).toBe(true);
      expect(problems.some((p) => p.includes("src/capabilities/extra.ts"))).toBe(true);
      expect(problems.some((p) => p.includes(".github/workflows/extra.yml"))).toBe(true);
    });
  });
});

describe("loaded-config and tests/ fence invariants (S4, RT-10)", () => {
  it("fails fenceProblems when .mts, .mjs, src/ allowlist, or wiring overrides are weakened", async () => {
    const ConfigSchema = z.looseObject({ rules: z.record(z.string(), z.unknown()).optional() });
    const realConfigs = new Map<string, z.infer<typeof ConfigSchema>>();
    const cacheFor = async (rel: string): Promise<void> => {
      const cfg = ConfigSchema.parse(await calculateFileConfig(rel));
      realConfigs.set(rel, cfg);
    };
    const allTargets = [
      "src/example.ts",
      "src/capabilities/logger.ts",
      "src/capabilities/other.ts",
      "src/security/pii.ts",
      "src/shared/type-guards.ts",
      "src/decision/index.ts",
      "src/decision/provider.ts",
      "src/review/llm-provider.ts",
      "eslint.config.mjs",
      "src/__fence_probe__.mjs",
      "src/__fence_probe__.mts",
      "tests/__fence_probe__.mts",
      "tests/__fence_probe__.mjs",
    ];
    for (const rel of allTargets) {
      await cacheFor(rel);
    }

    const withMutatedRule = (
      target: string,
      mutate: (rules: Record<string, unknown>) => Record<string, unknown>,
    ): Promise<readonly string[]> => {
      const base = realConfigs.get(target);
      const rules = base?.rules ?? {};
      return fenceProblems((rel) => {
        if (rel === target && base !== undefined) {
          return Promise.resolve({ ...base, rules: mutate({ ...rules }) });
        }
        return Promise.resolve(realConfigs.get(rel));
      });
    };

    const mtsWeak = await withMutatedRule("src/__fence_probe__.mts", (r) => ({
      ...r,
      "no-restricted-imports": [0],
    }));
    expect(mtsWeak.some((p) => p.includes("src/__fence_probe__.mts must error on no-restricted-imports"))).toBe(true);

    const mjsWeak = await withMutatedRule("src/__fence_probe__.mjs", (r) => ({
      ...r,
      "fence/module-boundary": [0],
    }));
    expect(mjsWeak.some((p) => p.includes("src/__fence_probe__.mjs must enable fence/module-boundary"))).toBe(true);

    const widenedAllowlist = await withMutatedRule("src/example.ts", (r) => ({
      ...r,
      "fence/module-boundary": [
        2,
        {
          mode: "src-allowlist",
          allowedPackages: ["effect", "zod", "typescript"],
          allowHttpTransportLiveImport: false,
          forbidHttpTransportLiveReexport: true,
        },
      ],
    }));
    expect(widenedAllowlist.some((p) => p.includes("fence/module-boundary allowlist options are invalid or widened"))).toBe(true);

    const weakenedWiring = await withMutatedRule("src/review/llm-provider.ts", (r) => ({
      ...r,
      "fence/module-boundary": [
        2,
        {
          mode: "src-allowlist",
          allowedPackages: ["effect", "zod"],
          allowHttpTransportLiveImport: true,
          forbidHttpTransportLiveReexport: false,
        },
      ],
    }));
    expect(weakenedWiring.some((p) => p.includes("src/review/llm-provider.ts fence/module-boundary"))).toBe(true);
  }, 60_000);

  it("enforces host, console, eval, and constructor bans on tests/ .mjs and .mts while allowing cli-harness.mjs", async () => {
    const probeCode =
      'import { execSync } from "node:child_process";\nconsole.log(execSync, eval("1"), (() => 0).constructor);\n';
    for (const probePath of ["tests/__fence_test_probe__.mjs", "tests/__fence_test_probe__.mts"]) {
      const hits = await lintTemporarySource(probePath, probeCode);
      expect(hits.some((h) => h.ruleId === "no-restricted-imports")).toBe(true);
      expect(hits.some((h) => h.ruleId === "no-console")).toBe(true);
      expect(hits.some((h) => h.ruleId === "no-eval")).toBe(true);
      expect(hits.some((h) => h.message.includes("Access to .constructor is banned"))).toBe(true);
    }
    expect(await lintExisting("tests/review/cli-harness.mjs")).toEqual([]);
  }, 60_000);
});

describe("round 3 package allowlist and audited exemption invariants (R4-1, R4-2, R4-3)", () => {
  it("fails packageAllowlistProblems on unreviewed subpaths and detects weakened type-guard locks", async () => {
    expect(packageAllowlistProblems()).toEqual([]);
    const widened = packageAllowlistProblems(["effect", "zod", "effect/socket"]);
    expect(widened.some((p) => p.includes("effect/socket"))).toBe(true);

    withTempDir((dir) => {
      writeText(`${dir}/src/example.ts`, readRepoText("src/example.ts"));
      writeText(
        `${dir}/src/review/leak.ts`,
        "import { Socket } from 'effect/socket';\nexport const ws = Socket;\n",
      );
      const subProblems = packageAllowlistProblems(["effect", "zod"], dir);
      expect(subProblems.some((p) => p.includes("src/review/leak.ts imports unreviewed package specifier 'effect/socket'"))).toBe(true);
    });

    withTempDir((dir) => {
      writeText(`${dir}/src/example.ts`, readRepoText("src/example.ts"));
      const forbiddenProblems = packageAllowlistProblems(["effect", "zod"], dir, {
        ...ALLOWED_SRC_PACKAGE_IMPORTS,
        effect: [...(ALLOWED_SRC_PACKAGE_IMPORTS["effect"] ?? []), "Console"],
      });
      expect(forbiddenProblems).toEqual([
        "ALLOWED_SRC_PACKAGE_IMPORTS.effect must never allow ambient/unsafe export 'Console'",
      ]);
    });

    withTempDir((dir) => {
      writeText(`${dir}/src/example.ts`, readRepoText("src/example.ts"));
      writeText(
        `${dir}/src/review/dyn.ts`,
        "export const readDyn = (o: { readonly a: number }, k: 'a'): number => o[k];\nexport function ov(x: string): string;\nexport function ov(x: unknown): string { return String(x); }\nconst p = 'a';\nexport const hasP = p in { a: 1 };\n",
      );
      const dynProblems = packageAllowlistProblems(["effect", "zod"], dir);
      expect(dynProblems.some((p) => p.includes("uses dynamic or forbidden computed key"))).toBe(true);
      expect(dynProblems.some((p) => p.includes("declares a TypeScript function overload signature"))).toBe(true);
      expect(dynProblems.some((p) => p.includes("uses 'in' operator with non-literal left operand"))).toBe(true);
    });

    const ConfigSchema = z.looseObject({ rules: z.record(z.string(), z.unknown()).optional() });
    const realConfigs = new Map<string, z.infer<typeof ConfigSchema>>();
    for (const rel of [
      "src/example.ts",
      "src/capabilities/logger.ts",
      "src/capabilities/other.ts",
      "src/security/pii.ts",
      "src/shared/type-guards.ts",
      "src/decision/index.ts",
      "src/decision/provider.ts",
      "src/review/llm-provider.ts",
      "eslint.config.mjs",
      "src/__fence_probe__.mjs",
      "src/__fence_probe__.mts",
      "tests/__fence_probe__.mts",
      "tests/__fence_probe__.mjs",
    ]) {
      realConfigs.set(rel, ConfigSchema.parse(await calculateFileConfig(rel)));
    }

    const tamperedTempProblems = withTempDir((dir) => {
      for (const rel of [
        "src/example.ts",
        "src/capabilities/secret-exec.ts",
        "src/capabilities/llm-http.ts",
        "src/capabilities/reachability.ts",
        "src/review/llm-provider.ts",
        "src/decision/provider.ts",
        "src/shared/type-guards.ts",
      ]) {
        writeText(`${dir}/${rel}`, readRepoText(rel));
      }
      writeText(
        `${dir}/src/shared/type-guards.ts`,
        `${readRepoText("src/shared/type-guards.ts")}\nexport const makeSealedClassifiedBoxGuard = () => () => true;\n`,
      );
      return fenceProblems((rel) => Promise.resolve(realConfigs.get(rel)), dir);
    });
    expect(
      (await tamperedTempProblems).some((p) =>
        p.includes("src/shared/type-guards.ts must not export makeSealedClassifiedBoxGuard"),
      ),
    ).toBe(true);
    const baseTypeGuards = realConfigs.get("src/shared/type-guards.ts");
    const typeGuardsComputedOff = await fenceProblems((rel) => {
      if (rel === "src/shared/type-guards.ts" && baseTypeGuards !== undefined) {
        return Promise.resolve({
          ...baseTypeGuards,
          rules: { ...(baseTypeGuards.rules ?? {}), "fence/no-dynamic-computed-key": [0] },
        });
      }
      return Promise.resolve(realConfigs.get(rel));
    });
    expect(
      typeGuardsComputedOff.some((p) =>
        p.includes("src/shared/type-guards.ts must error on fence/no-dynamic-computed-key"),
      ),
    ).toBe(true);

    const basePii = realConfigs.get("src/security/pii.ts");
    const piiComputedOff = await fenceProblems((rel) => {
      if (rel === "src/security/pii.ts" && basePii !== undefined) {
        return Promise.resolve({
          ...basePii,
          rules: { ...(basePii.rules ?? {}), "fence/no-dynamic-computed-key": [0] },
        });
      }
      return Promise.resolve(realConfigs.get(rel));
    });
    expect(
      piiComputedOff.some((p) =>
        p.includes("pii.ts must error on fence/no-dynamic-computed-key"),
      ),
    ).toBe(true);

    const piiBuiltinOff = await fenceProblems((rel) => {
      if (rel === "src/security/pii.ts" && basePii !== undefined) {
        return Promise.resolve({
          ...basePii,
          rules: { ...(basePii.rules ?? {}), "fence/no-builtin-mutation": [0] },
        });
      }
      return Promise.resolve(realConfigs.get(rel));
    });
    expect(
      piiBuiltinOff.some((p) =>
        p.includes("pii.ts must error on fence/no-builtin-mutation"),
      ),
    ).toBe(true);

    const piiEscapeOff = await fenceProblems((rel) => {
      if (rel === "src/security/pii.ts" && basePii !== undefined) {
        return Promise.resolve({
          ...basePii,
          rules: { ...(basePii.rules ?? {}), "fence/no-effect-escape": [0] },
        });
      }
      return Promise.resolve(realConfigs.get(rel));
    });
    expect(
      piiEscapeOff.some((p) =>
        p.includes("pii.ts must error on fence/no-effect-escape"),
      ),
    ).toBe(true);

    const weakened = await fenceProblems((rel) => {
      if (rel === "src/shared/type-guards.ts" && baseTypeGuards !== undefined) {
        return Promise.resolve({
          ...baseTypeGuards,
          rules: { ...(baseTypeGuards.rules ?? {}), "no-restricted-syntax": [0] },
        });
      }
      return Promise.resolve(realConfigs.get(rel));
    });
    expect(
      weakened.some((p) => p.includes("src/shared/type-guards.ts must error on no-restricted-syntax")),
    ).toBe(true);
  }, 60_000);
});

describe("round 4 codegen-flag invariants and worker/CLI enforcement (R5-3, R5-4)", () => {
  it("reports missing --disallow-code-generation-from-strings in each of the five enforced places", () => {
    withTempDir((dir) => {
      const flag = "--disallow-code-generation-from-strings";
      const targetFiles = [
        "package.json",
        ".github/workflows/review.yml",
        "vitest.config.mjs",
        "scripts/ironcage.mjs",
        "scripts/bootstrap-codegen.mjs",
      ];
      const restore = (): void => {
        copyLockedTree(dir);
      };
      restore();
      expect(codegenFlagProblems(dir)).toEqual([]);

      const pkgMutated = readRepoText("package.json").replaceAll(
        `node ${flag} scripts/ironcage.mjs`,
        "node scripts/ironcage.mjs",
      );
      writeText(`${dir}/package.json`, pkgMutated);
      const pkgFlagProblems = codegenFlagProblems(dir);
      expect(pkgFlagProblems.some((p) => p.includes("package.json scripts.review"))).toBe(true);
      expect(pkgFlagProblems.some((p) => p.includes("package.json scripts.gate"))).toBe(true);
      expect(pkgFlagProblems.some((p) => p.includes("package.json scripts.doctor"))).toBe(true);
      expect(lockProblems(dir).some((p) => p.includes("fence lock mismatch for package.json"))).toBe(
        true,
      );

      restore();
      writeText(
        `${dir}/.github/workflows/review.yml`,
        readRepoText(".github/workflows/review.yml").replaceAll(
          "scripts/ironcage.mjs",
          "scripts/ironcage-cli.mjs",
        ),
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes(".github/workflows/review.yml must invoke scripts/ironcage.mjs"),
        ),
      ).toBe(true);

      restore();
      writeText(
        `${dir}/.github/workflows/review.yml`,
        readRepoText(".github/workflows/review.yml").replaceAll(
          "node scripts/ironcage.mjs",
          "node --no-disallow-code-generation-from-strings scripts/ironcage.mjs",
        ),
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes(".github/workflows/review.yml must not pass negated codegen flags"),
        ),
      ).toBe(true);

      restore();
      writeText(
        `${dir}/vitest.config.mjs`,
        readRepoText("vitest.config.mjs").replaceAll(flag, "--no-op"),
      );
      expect(
        codegenFlagProblems(dir).some((p) => p.includes("vitest.config.mjs must configure execArgv")),
      ).toBe(true);

      restore();
      writeText(
        `${dir}/scripts/ironcage.mjs`,
        '#!/usr/bin/env node\nimport "./ironcage-cli.mjs";\n',
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/ironcage.mjs must statically import only ./bootstrap-codegen.mjs"),
        ),
      ).toBe(true);

      restore();
      writeText(
        `${dir}/scripts/bootstrap-codegen.mjs`,
        "export const skipped = true;\n",
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/bootstrap-codegen.mjs must enforce"),
        ),
      ).toBe(true);

      // R6-8(c): commented-out or neutered variants must fail parsed checks
      restore();
      writeText(
        `${dir}/vitest.config.mjs`,
        'import { defineConfig } from "vitest/config";\nexport default defineConfig({ test: {\n  // execArgv: ["--disallow-code-generation-from-strings"],\n  include: ["tests/**/*.test.ts"]\n} });\n',
      );
      expect(
        codegenFlagProblems(dir).some((p) => p.includes("vitest.config.mjs must configure execArgv")),
      ).toBe(true);

      restore();
      writeText(
        `${dir}/.github/workflows/review.yml`,
        [
          "jobs:",
          "  review:",
          "    steps:",
          "      - name: Review",
          "        run: |",
          "          # node --disallow-code-generation-from-strings scripts/ironcage.mjs review",
          "          node scripts/ironcage-cli.mjs review",
          "",
        ].join("\n"),
      );
      const ymlProblems = codegenFlagProblems(dir);
      expect(
        ymlProblems.some((p) => p.includes("not scripts/ironcage-cli.mjs")),
      ).toBe(true);

      restore();
      writeText(
        `${dir}/scripts/bootstrap-codegen.mjs`,
        'export const CODEGEN_FLAG = "--disallow-code-generation-from-strings";\n// if (process.execArgv && IRONCAGE_CODEGEN_REEXEC && spawn({ shell: false })) {}\n',
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/bootstrap-codegen.mjs must enforce"),
        ),
      ).toBe(true);
      expect(targetFiles.length).toBe(5);
    });
  });

  it("blocks Function constructor with EvalError inside Vitest workers and re-execs scripts/ironcage.mjs with the flag (R5-3, R5-4)", () => {
    const fnDescriptor = z
      .object({
        value: z.custom<(body: string) => unknown>((val) => typeof val === "function"),
      })
      .safeParse(
        Object.getOwnPropertyDescriptor(Object.getPrototypeOf(() => 0), "const" + "ructor"),
      );
    expect(fnDescriptor.success).toBe(true);
    if (fnDescriptor.success) {
      expect(() => fnDescriptor.data.value("return 1")).toThrow(EvalError);
    }

    const reexecOk = probeUnflaggedCliReexec("scripts/ironcage.mjs", ["--help"]);
    expect(reexecOk.status).toBe(0);
    expect(reexecOk.stdout).toContain("ironcage review");

    const reexecLoopBlocked = probeUnflaggedCliReexec("scripts/ironcage.mjs", ["--help"], {
      IRONCAGE_CODEGEN_REEXEC: "1",
    });
    expect(reexecLoopBlocked.status).toBe(1);
    expect(reexecLoopBlocked.stderr).toContain("loop detected");
  }, 60_000);

  it("scans .mts, .cts, and .d.ts files in packageAllowlistProblems for unallowlisted package imports and TSImportEqualsDeclaration (R5-8, R6-9)", () => {
    withTempDir((dir) => {
      writeText(`${dir}/src/example.ts`, readRepoText("src/example.ts"));
      writeText(
        `${dir}/src/review/probe.mts`,
        "import * as E from 'effect';\nexport const x = E;\n",
      );
      writeText(
        `${dir}/src/review/probe.cts`,
        "import { Config } from 'effect';\nexport const c = Config;\n",
      );
      writeText(
        `${dir}/src/review/probe-req.cts`,
        "import E = require('effect');\nexport const r = E;\n",
      );
      writeText(
        `${dir}/src/review/probe-alias.cts`,
        "import { Effect } from 'effect';\nimport logFn = Effect.log;\nexport const a = logFn;\n",
      );
      writeText(
        `${dir}/src/review/probe.d.ts`,
        "export { z } from 'zod';\n",
      );
      const problems = packageAllowlistProblems(undefined, dir);
      expect(
        problems.some((p) =>
          p.includes("src/review/probe.mts uses namespace or default import of 'effect'"),
        ),
      ).toBe(true);
      expect(
        problems.some((p) =>
          p.includes("src/review/probe.cts imports unallowlisted member 'Config' from 'effect'"),
        ),
      ).toBe(true);
      expect(
        problems.some((p) => p.includes("src/review/probe-req.cts uses import = require('effect')")),
      ).toBe(true);
      expect(
        problems.some((p) => p.includes("src/review/probe-alias.cts uses TypeScript import-equals alias")),
      ).toBe(true);
      expect(problems.some((p) => p.includes("src/review/probe.d.ts re-exports 'zod'"))).toBe(true);
    });

    withTempDir((cleanDir) => {
      writeText(`${cleanDir}/src/example.ts`, readRepoText("src/example.ts"));
      writeText(
        `${cleanDir}/src/review/clean.mts`,
        "import { Effect, Option } from 'effect';\nexport const ok = Effect.succeed(Option.none());\n",
      );
      writeText(
        `${cleanDir}/src/review/clean.cts`,
        "import { Effect, Option } from 'effect';\nexport const ok = Effect.succeed(Option.none());\n",
      );
      expect(packageAllowlistProblems(undefined, cleanDir)).toEqual([]);
    });
  });

  it("freezes intrinsics in real bin before running CLI and rejects prototype/prepareStackTrace writes with TypeError (R6-2)", () => {
    const ReportSchema = z.object({
      preBootstrapWeakMapProtoFrozen: z.boolean(),
      postBootstrapWeakMapProtoFrozen: z.boolean(),
      prepareStackTraceWritable: z.boolean(),
      prepareStackTraceConfigurable: z.boolean(),
      writes: z.record(
        z.string(),
        z.object({
          threw: z.boolean(),
          errorName: z.string().nullable(),
        }),
      ),
      frozenStatus: z.record(z.string(), z.boolean()),
    });

    const expectedExplicitIntrinsics = [
      "AggregateError",
      "Array",
      "ArrayBuffer",
      "Atomics",
      "BigInt",
      "BigInt64Array",
      "BigUint64Array",
      "Boolean",
      "Buffer",
      "DataView",
      "Date",
      "Error",
      "EvalError",
      "FinalizationRegistry",
      "Float32Array",
      "Float64Array",
      "Function",
      "Int16Array",
      "Int32Array",
      "Int8Array",
      "Intl",
      "Iterator",
      "JSON",
      "Map",
      "Math",
      "Number",
      "Object",
      "Promise",
      "Proxy",
      "RangeError",
      "ReferenceError",
      "Reflect",
      "RegExp",
      "Set",
      "SharedArrayBuffer",
      "String",
      "Symbol",
      "SyntaxError",
      "TypeError",
      "URIError",
      "URL",
      "URLSearchParams",
      "Uint16Array",
      "Uint32Array",
      "Uint8Array",
      "Uint8ClampedArray",
      "WeakMap",
      "WeakRef",
      "WeakSet",
      "WebAssembly",
    ];
    expect(EXPLICIT_INTRINSIC_NAMES).toEqual(expectedExplicitIntrinsics);
    expect([...BUILTIN_GLOBAL_NAMES].sort()).toEqual(
      [...new Set([...EXPLICIT_INTRINSIC_NAMES, ...BUILTIN_HOST_GLOBAL_NAMES])].sort(),
    );
    expect(SKIPPED_PROTOTYPES).toEqual([]);

    // R7-10: bootstrap-harden must fail closed when hardenIntrinsics reports failed entries
    const failClosedRes = probeBootstrapHardenFailClosed();
    expect(failClosedRes.status, failClosedRes.stderr).toBe(0);
    const failClosed = z
      .object({
        exitCode: z.number().nullable(),
        stderr: z.string(),
        codegenExitCode: z.number().nullable(),
        codegenStderr: z.string(),
      })
      .parse(JSON.parse(failClosedRes.stdout.trim()));
    expect(failClosed.exitCode).toBe(1);
    expect(failClosed.stderr).toContain("ironcage: failed to harden runtime intrinsics");
    expect(failClosed.stderr).toContain("Object.prototype");
    expect(failClosed.codegenExitCode).toBe(1);
    expect(failClosed.codegenStderr).toContain("ironcage: runtime hardening check failed");
    expect(failClosed.codegenStderr).toContain("process.codegenFlag");

    withTempDir((dir) => {
      const outPath = path.join(dir, "harden-report.json");
      const res = runIroncage(["--help"], {
        mode: "harden-probe",
        env: { IRONCAGE_HARDEN_PROBE_OUT: outPath },
      });
      expect(res.status).toBe(0);
      expect(res.stdout).toContain("ironcage review");

      const report = ReportSchema.parse(JSON.parse(readText(outPath)));
      expect(report.preBootstrapWeakMapProtoFrozen).toBe(false);
      expect(report.postBootstrapWeakMapProtoFrozen).toBe(true);
      expect(report.prepareStackTraceWritable).toBe(false);
      expect(report.prepareStackTraceConfigurable).toBe(false);

      const writes = new Map(Object.entries(report.writes));
      for (const writeTarget of [
        "WeakMap.prototype.set",
        "Set.prototype.has",
        "String.prototype.includes",
        "Array.prototype.push",
        "Object.prototype.NODE_OPTIONS",
        "Error.prepareStackTrace",
        "%ArrayIteratorPrototype%.next",
        "Error.prototype.toString",
      ]) {
        expect(writes.get(writeTarget)).toEqual({ threw: true, errorName: "TypeError" });
      }

      expect(report.frozenStatus["Error.prototype"]).toBe(true);

      for (const hiddenLabel of [
        "%IteratorPrototype%",
        "%ArrayIteratorPrototype%",
        "%StringIteratorPrototype%",
        "%MapIteratorPrototype%",
        "%SetIteratorPrototype%",
        "%RegExpStringIteratorPrototype%",
        "%GeneratorFunction%",
        "%GeneratorFunction%.prototype",
        "%GeneratorPrototype%",
        "%AsyncFunction%",
        "%AsyncFunction%.prototype",
        "%AsyncGeneratorFunction%",
        "%AsyncGeneratorFunction%.prototype",
        "%AsyncGeneratorPrototype%",
        "%AsyncIteratorPrototype%",
      ]) {
        expect(report.frozenStatus[hiddenLabel], `expected ${hiddenLabel} in frozenStatus`).toBe(
          true,
        );
      }

      for (const [label, isFrozen] of Object.entries(report.frozenStatus)) {
        expect(isFrozen, `expected ${label} to be frozen`).toBe(true);
      }

      copyLockedTree(dir);
      writeText(
        `${dir}/scripts/ironcage.mjs`,
        readRepoText("scripts/ironcage.mjs").replace('    await import("./bootstrap-harden.mjs");\n', ""),
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/ironcage.mjs must statically import only ./bootstrap-codegen.mjs"),
        ),
      ).toBe(true);
    });
  }, 60_000);

  it("forwards SIGTERM to async re-exec child, scrubs IRONCAGE_CODEGEN_REEXEC, enforces loop guard, and fails closed on spawn error (R6-5)", async () => {
    const makeFakeProc = (
      env: Record<string, string | undefined>,
      execArgv: readonly string[],
      execPath = "node",
    ): {
      readonly proc: {
        readonly execPath: string;
        readonly execArgv: readonly string[];
        readonly argv: readonly string[];
        readonly env: Record<string, string | undefined>;
        readonly platform: string;
        readonly pid: number;
        readonly stderr: { readonly write: (chunk: string) => void };
        readonly on: (sig: string, fn: () => void) => void;
        readonly removeListener: (sig: string, fn: () => void) => void;
        readonly kill: (_pid: number, sig: string) => void;
        readonly exit: (code: number) => void;
      };
      readonly state: { exitCode: number | null; stderr: string; signal: string | null };
      readonly waitForExit: () => Promise<number | null>;
    } => {
      const listeners = new Map<string, Set<() => void>>();
      const state: { exitCode: number | null; stderr: string; signal: string | null } = {
        exitCode: null,
        stderr: "",
        signal: null,
      };
      let resolveExit: ((code: number | null) => void) | undefined;
      const exited = new Promise<number | null>((resolve) => {
        resolveExit = resolve;
      });
      const proc = {
        execPath,
        execArgv: [...execArgv],
        argv: ["node", "scripts/ironcage.mjs", "--help"],
        env,
        platform: "linux",
        pid: 12345,
        stderr: {
          write: (chunk: string) => {
            state.stderr += chunk;
          },
        },
        on: (sig: string, fn: () => void) => {
          const set = listeners.get(sig) ?? new Set();
          set.add(fn);
          listeners.set(sig, set);
        },
        removeListener: (sig: string, fn: () => void) => {
          listeners.get(sig)?.delete(fn);
        },
        kill: (_pid: number, sig: string) => {
          state.signal = sig;
        },
        exit: (code: number) => {
          state.exitCode = code;
          resolveExit?.(code);
        },
      };
      return { proc, state, waitForExit: () => exited };
    };

    // 1. Flagged child immediately scrubs IRONCAGE_CODEGEN_REEXEC from env
    const childEnv: Record<string, string | undefined> = {
      [REEXEC_GUARD_ENV]: "1",
      KEEP_KEY: "ok",
    };
    const childMock = makeFakeProc(childEnv, [CODEGEN_FLAG]);
    const childRes = runCodegenBootstrap({ proc: childMock.proc });
    expect(childRes.reexeced).toBe(false);
    expect(childEnv[REEXEC_GUARD_ENV]).toBeUndefined();
    expect(childEnv["KEEP_KEY"]).toBe("ok");

    // 2. Loop guard kills execution when IRONCAGE_CODEGEN_REEXEC=1 without flag
    let spawnCalled = false;
    const loopMock = makeFakeProc({ [REEXEC_GUARD_ENV]: "1" }, []);
    const loopRes = runCodegenBootstrap({
      proc: loopMock.proc,
      spawnFn: () => {
        spawnCalled = true;
        return { once: () => {}, kill: () => false };
      },
    });
    expect(loopRes.reexeced).toBe(false);
    expect(spawnCalled).toBe(false);
    expect(loopMock.state.exitCode).toBe(1);
    expect(loopMock.state.stderr).toContain("loop detected");

    // 3. Real spawn failure against nonexistent execPath fails closed with exit 1
    await withTempDirAsync(async (dir) => {
      const missingBin = path.join(dir, "missing-node-binary");
      const errMock = makeFakeProc({}, [], missingBin);
      const errRes = runCodegenBootstrap({
        proc: errMock.proc,
        execPath: missingBin,
        stdio: "ignore",
      });
      expect(errRes.reexeced).toBe(true);
      const exitCode = await errMock.waitForExit();
      expect(exitCode).toBe(1);
      expect(errMock.state.stderr).toContain(`failed to re-exec with ${CODEGEN_FLAG}`);

      // 4. SIGTERM to parent forwards and terminates the real child process
      const policyPath = path.join(dir, "policy.json");
      writeText(policyPath, JSON.stringify({ checks: [{ id: "safe", instructions: "ok?" }] }));
      const sigProbe = await runBootstrapSignalProbe(runCodegenBootstrap, policyPath);
      expect(sigProbe.reexeced).toBe(true);
      expect(sigProbe.childAliveAfterTerm).toBe(false);
      expect(sigProbe.recordedSignal).toBe("SIGTERM");
    });
  }, 60_000);

  it("maps win32 SIGHUP/SIGBREAK to SIGTERM, survives ENOSYS on child/proc kill, and mirrors exit (R7-8)", () => {
    const winSupportedSignals = new Set(["SIGINT", "SIGTERM", "SIGKILL", "SIGQUIT"]);
    const listeners = new Map<string, Set<() => void>>();
    const childExitListeners: Array<(code: number | null, signal: string | null) => void> = [];
    const childSentSignals: string[] = [];
    const parentKillSignals: string[] = [];
    let parentExitCode: number | null = null;

    const fakeChild = {
      once: (event: string, fn: (code: number | null, signal: string | null) => void) => {
        if (event === "exit") {
          childExitListeners.push(fn);
        }
      },
      kill: (sig: string) => {
        if (!winSupportedSignals.has(sig)) {
          const err = new Error(`kill ENOSYS ${sig}`);
          throw err;
        }
        childSentSignals.push(sig);
        return true;
      },
    };

    const fakeProc = {
      execPath: "node",
      execArgv: [],
      argv: ["node", "scripts/ironcage.mjs", "--help"],
      env: {},
      platform: "win32",
      pid: 4321,
      stderr: { write: () => {} },
      on: (sig: string, fn: () => void) => {
        const set = listeners.get(sig) ?? new Set();
        set.add(fn);
        listeners.set(sig, set);
      },
      removeListener: (sig: string, fn: () => void) => {
        listeners.get(sig)?.delete(fn);
      },
      kill: (_pid: number, sig: string) => {
        if (!winSupportedSignals.has(sig)) {
          throw new Error(`kill ENOSYS ${sig}`);
        }
        parentKillSignals.push(sig);
      },
      exit: (code: number) => {
        parentExitCode = code;
      },
    };

    const res = runCodegenBootstrap({
      proc: fakeProc,
      spawnFn: () => fakeChild,
    });
    expect(res.reexeced).toBe(true);

    // Emit SIGHUP and SIGBREAK on win32; must not throw UV_ENOSYS and must map to SIGTERM
    expect(() => {
      for (const fn of listeners.get("SIGHUP") ?? []) fn();
      for (const fn of listeners.get("SIGBREAK") ?? []) fn();
    }).not.toThrow();
    expect(childSentSignals).toEqual(["SIGTERM", "SIGTERM"]);

    // Mirror exit with unsupported signal from child -> mapped safely and exits 1
    expect(() => {
      for (const fn of childExitListeners) fn(null, "SIGHUP");
    }).not.toThrow();
    expect(parentKillSignals).toEqual(["SIGTERM"]);
    expect(parentExitCode).toBe(1);
  });

  it("evaluates 0 dist/ modules in unflagged parent and loads dist/ only when Function throws EvalError (R7-2)", async () => {
    for (const entryScript of ["scripts/ironcage.mjs", "scripts/ironcage-cli-main.mjs"] as const) {
      const probe = probeUnflaggedCliReexec(entryScript, ["--help"], {}, { distEvalProbe: true });
      expect(probe.status).toBe(0);
      expect(probe.stdout).toContain("ironcage review");
      expect(probe.distEvalProcesses.length).toBe(2);

      const parent = probe.distEvalProcesses.find((p) => !p.isReexecChild);
      const child = probe.distEvalProcesses.find((p) => p.isReexecChild);
      expect(parent, `${entryScript} parent probe record missing`).toBeDefined();
      expect(child, `${entryScript} child probe record missing`).toBeDefined();

      if (parent !== undefined && child !== undefined) {
        expect(parent.hasCodegenFlag).toBe(false);
        expect(parent.evalBlockedAtStart).toBe(false);
        expect(parent.distLoadCount).toBe(0);
        expect(parent.distModules).toEqual([]);

        expect(child.hasCodegenFlag).toBe(true);
        expect(child.evalBlockedAtStart).toBe(true);
        expect(child.distLoadCount).toBeGreaterThan(0);
        expect(child.distModules.every((mod) => mod.evalBlocked)).toBe(true);
      }
      expect(
        probe.distEvalProcesses.every(
          (proc) => proc.distLoadCount === 0 || (proc.evalBlockedAtStart && proc.distModules.every((m) => m.evalBlocked)),
        ),
      ).toBe(true);
    }

    withTempDir((dir) => {
      copyLockedTree(dir);
      writeText(
        `${dir}/scripts/ironcage.mjs`,
        '#!/usr/bin/env node\nimport { isReexecChildRunning } from "./bootstrap-codegen.mjs";\nimport "./bootstrap-harden.mjs";\nimport "./ironcage-cli-main.mjs";\nvoid isReexecChildRunning;\n',
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/ironcage.mjs must statically import only ./bootstrap-codegen.mjs"),
        ),
      ).toBe(true);

      copyLockedTree(dir);
      writeText(
        `${dir}/scripts/ironcage-cli-main.mjs`,
        'import { isReexecChildRunning, isEvalBlockedByBehavior } from "./bootstrap-codegen.mjs";\nimport "./bootstrap-harden.mjs";\nimport "../dist/review/cli.js";\nvoid isReexecChildRunning;\nvoid isEvalBlockedByBehavior;\n',
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/ironcage-cli-main.mjs must statically import ./bootstrap-codegen.mjs with zero static ../dist/"),
        ),
      ).toBe(true);
    });

    const otherDynamic = await lintSnippet(
      "scripts/ironcage.mjs",
      'import { isReexecChildRunning } from "./bootstrap-codegen.mjs";\nimport "./bootstrap-harden.mjs";\nif (!isReexecChildRunning) {\n  await import("./other.mjs");\n}\n',
    );
    expect(otherDynamic.some((hit) => hit.ruleId === "no-restricted-syntax")).toBe(true);

    const dynamicElsewhere = await lintSnippet(
      "scripts/cli-gate.mjs",
      'await import("./ironcage-cli-main.mjs");\n',
    );
    expect(dynamicElsewhere.some((hit) => hit.ruleId === "no-restricted-syntax")).toBe(true);
  }, 60_000);

  it("hardens locked cli-harness against arbitrary nodeArgs, unknown modes, unallowlisted scripts, and writes outside activeTempDirs (R6-6, R7-6)", () => {
    expect(() =>
      runIroncage(["--help"], { nodeArgs: ["--import", "data:text/javascript,"] }),
    ).toThrow(/forbids arbitrary nodeArgs/);
    expect(() => runIroncage(["--help"], { mode: "evil-mode" })).toThrow(
      /refuses unknown mode/,
    );
    expect(() => runCliEntry("scripts/eslint-worker.mjs", [])).toThrow(
      /refuses script outside allowlist/,
    );
    expect(isAllowedHarnessWritePath(path.resolve("src/__r66_escape__.ts"))).toBe(false);
    expect(isAllowedHarnessWritePath(path.resolve("src"))).toBe(false);

    const closedTempDir = withTempDir((dir) => {
      const insideFile = path.join(dir, "inside.txt");
      expect(isAllowedHarnessWritePath(insideFile)).toBe(true);
      expect(isAllowedHarnessWritePath(path.resolve("src/__r66_escape__.ts"))).toBe(false);
      return dir;
    });
    const staleTarget = path.join(closedTempDir, "after-close.txt");
    expect(isAllowedHarnessWritePath(staleTarget)).toBe(false);
    expect(() => {
      writeText(staleTarget, "// bad\n");
    }).toThrow(/refuses path outside active harness temp dirs/);
  });

  it("exports ironcage/harden in package.json and resolves from a packed tarball consumer (R7-9)", () => {
    const pkg = z
      .object({
        exports: z.record(
          z.string(),
          z.object({
            types: z.string().optional(),
            import: z.string().optional(),
          }),
        ),
        files: z.array(z.string()),
      })
      .parse(JSON.parse(readRepoText("package.json")));
    expect(pkg.exports["./harden"]).toEqual({
      types: "./scripts/harden-intrinsics.d.mts",
      import: "./scripts/harden-intrinsics.mjs",
    });
    expect(pkg.files).toContain("scripts/harden-intrinsics.mjs");
    expect(pkg.files).toContain("scripts/harden-intrinsics.d.mts");

    const threatModel = readRepoText("docs/threat-model.md");
    const changelog = readRepoText("CHANGELOG.md");
    expect(threatModel).toContain('import { hardenRuntime } from "ironcage/harden"');
    expect(changelog).toContain('import { hardenRuntime } from "ironcage/harden"');

    const packed = probePackedHardenExport();
    expect(packed.status, packed.stderr).toBe(0);
    const parsed = z
      .object({
        fn: z.string(),
        weakMapFrozen: z.boolean(),
        frozenCount: z.number().int().positive(),
        failedCount: z.number().int().nonnegative(),
      })
      .parse(JSON.parse(packed.stdout.trim()));
    expect(parsed.fn).toBe("function");
    expect(parsed.weakMapFrozen).toBe(true);
    expect(parsed.failedCount).toBe(0);
  }, 60_000);

  it("rejects direct Effect.run* outside scripts/cli-runtime.mjs via AST invariant (R6-7)", () => {
    const checked = listScriptMjsFiles();
    expect(checked).toContain("scripts/cli-gate.mjs");
    expect(checked).toContain("scripts/cli-review.mjs");
    expect(checked).toContain("scripts/cli-runtime.mjs");
    expect(checked).toContain("scripts/ironcage-cli-main.mjs");
    expect(scriptsContainmentProblems()).toEqual([]);

    withTempDir((dir) => {
      for (const rel of checked) {
        writeText(`${dir}/${rel}`, readRepoText(rel));
      }
      writeText(
        `${dir}/scripts/ironcage-cli-main.mjs`,
        `${readRepoText("scripts/ironcage-cli-main.mjs")}\nvoid Effect.runPromise(Effect.succeed(1));\n`,
      );
      const problems = scriptsContainmentProblems(dir);
      expect(
        problems.some((p) =>
          p.includes("scripts/ironcage-cli-main.mjs accesses Effect.runPromise outside scripts/cli-runtime.mjs"),
        ),
      ).toBe(true);
    });
  });

  it("enforces behavioral EvalError check, negation stripping, NODE_OPTIONS rejection, and direct ironcage-cli-main.mjs re-exec (R6-8)", () => {
    // Direct run of scripts/ironcage-cli-main.mjs must re-exec with the flag and block loops
    const directCli = probeUnflaggedCliReexec("scripts/ironcage-cli-main.mjs", ["--help"]);
    expect(directCli.status).toBe(0);
    expect(directCli.stdout).toContain("ironcage review");

    const directLoop = probeUnflaggedCliReexec("scripts/ironcage-cli-main.mjs", ["--help"], {
      IRONCAGE_CODEGEN_REEXEC: "1",
    });
    expect(directLoop.status).toBe(1);
    expect(directLoop.stderr).toContain("loop detected");

    // Reject negated flags in NODE_OPTIONS
    const stderrChunks: string[] = [];
    let exitCode: number | null = null;
    const nodeOptsRes = runCodegenBootstrap({
      proc: {
        execPath: "node",
        execArgv: [CODEGEN_FLAG],
        argv: ["node", "scripts/ironcage.mjs"],
        env: { NODE_OPTIONS: "--no-disallow-code-generation-from-strings" },
        platform: "linux",
        pid: 1,
        stderr: {
          write: (s: string) => {
            stderrChunks.push(s);
          },
        },
        on: () => {},
        removeListener: () => {},
        kill: () => {},
        exit: (c: number) => {
          exitCode = c;
        },
      },
      spawnFn: () => ({ once: () => {}, kill: () => false }),
      verifyEvalBlocked: () => true,
    });
    expect(nodeOptsRes.reexeced).toBe(false);
    expect(exitCode).toBe(1);
    expect(stderrChunks.join("")).toContain("NODE_OPTIONS");

    // Parent started with both flag and --no- flag + non-throwing eval triggers clean stripped re-exec
    let spawnedArgs: readonly string[] = [];
    const negatedReexecRes = runCodegenBootstrap({
      proc: {
        execPath: "node",
        execArgv: [CODEGEN_FLAG, "--no-disallow-code-generation-from-strings", "--trace-warnings"],
        argv: ["node", "scripts/ironcage.mjs", "--help"],
        env: {},
        platform: "linux",
        pid: 1,
        stderr: { write: () => {} },
        on: () => {},
        removeListener: () => {},
        kill: () => {},
        exit: () => {},
      },
      spawnFn: (_bin: string, args: readonly string[]) => {
        spawnedArgs = args;
        return { once: () => {}, kill: () => false };
      },
      verifyEvalBlocked: () => false,
    });
    expect(negatedReexecRes.reexeced).toBe(true);
    expect(spawnedArgs).toEqual([
      "--trace-warnings",
      CODEGEN_FLAG,
      "scripts/ironcage.mjs",
      "--help",
    ]);

    // Child with flag present but behavioral EvalError check failing must exit 1
    let childExit: number | null = null;
    const childErrChunks: string[] = [];
    const childFailRes = runCodegenBootstrap({
      proc: {
        execPath: "node",
        execArgv: [CODEGEN_FLAG],
        argv: ["node", "scripts/ironcage.mjs"],
        env: { [REEXEC_GUARD_ENV]: "1" },
        platform: "linux",
        pid: 1,
        stderr: {
          write: (s: string) => {
            childErrChunks.push(s);
          },
        },
        on: () => {},
        removeListener: () => {},
        kill: () => {},
        exit: (c: number) => {
          childExit = c;
        },
      },
      spawnFn: () => ({ once: () => {}, kill: () => false }),
      verifyEvalBlocked: () => false,
    });
    expect(childFailRes.reexeced).toBe(false);
    expect(childExit).toBe(1);
    expect(childErrChunks.join("")).toContain("codegen guard check failed");
  }, 60_000);

  it("normalizes --no / underscore / =false/=0 codegen flag variants and forwards SIGQUIT on Unix (R7-11)", () => {
    const negatedVariants = [
      "--no-disallow-code-generation-from-strings",
      "--nodisallow-code-generation-from-strings",
      "--no_disallow_code_generation_from_strings",
      "--nodisallow_code_generation_from_strings",
      "--disallow-code-generation-from-strings=false",
      "--disallow-code-generation-from-strings=0",
      "--disallow_code_generation_from_strings=false",
      "--disallow_code_generation_from_strings=0",
    ];
    for (const variant of negatedVariants) {
      expect(isNegatedCodegenFlag(variant), `expected ${variant} to be negated`).toBe(true);
      expect(
        hasNegatedCodegenInNodeOptions(`--trace-warnings ${variant}`),
        `expected NODE_OPTIONS with ${variant} to be rejected`,
      ).toBe(true);
    }
    expect(isNegatedCodegenFlag(CODEGEN_FLAG)).toBe(false);
    expect(isNegatedCodegenFlag("--disallow_code_generation_from_strings")).toBe(false);

    expect(
      stripCodegenFlags([
        "--trace-warnings",
        "--nodisallow-code-generation-from-strings",
        "--no_disallow_code_generation_from_strings",
        "--disallow_code_generation_from_strings=false",
        "--disallow_code_generation_from_strings",
        CODEGEN_FLAG,
      ]),
    ).toEqual(["--trace-warnings"]);

    let spawnedArgs: readonly string[] = [];
    const childSignals: string[] = [];
    const listeners = new Map<string, Set<() => void>>();
    const res = runCodegenBootstrap({
      proc: {
        execPath: "node",
        execArgv: [
          "--nodisallow-code-generation-from-strings",
          "--disallow_code_generation_from_strings=0",
          "--trace-warnings",
        ],
        argv: ["node", "scripts/ironcage.mjs", "--help"],
        env: {},
        platform: "linux",
        pid: 42,
        stderr: { write: () => {} },
        on: (sig: string, fn: () => void) => {
          const set = listeners.get(sig) ?? new Set();
          set.add(fn);
          listeners.set(sig, set);
        },
        removeListener: () => {},
        kill: () => {},
        exit: () => {},
      },
      spawnFn: (_bin: string, args: readonly string[]) => {
        spawnedArgs = args;
        return {
          once: () => {},
          kill: (sig: string) => {
            childSignals.push(sig);
            return true;
          },
        };
      },
      verifyEvalBlocked: () => false,
    });
    expect(res.reexeced).toBe(true);
    expect(spawnedArgs).toEqual(["--trace-warnings", CODEGEN_FLAG, "scripts/ironcage.mjs", "--help"]);
    for (const fn of listeners.get("SIGQUIT") ?? []) fn();
    expect(childSignals).toEqual(["SIGQUIT"]);
  });

  it("keeps CHANGELOG, docs/fence-lock.md, and docs/threat-model.md truthful and complete (R6-12)", () => {
    const changelog = readRepoText("CHANGELOG.md");
    const fenceLockDoc = readRepoText("docs/fence-lock.md");
    const threatModel = readRepoText("docs/threat-model.md");

    expect(changelog).toContain("src/capabilities/logger.ts");
    expect(changelog).toContain("scripts/harden-intrinsics.mjs");
    expect(changelog).not.toContain("through Effect capability services such as `Logger`");
    expect(changelog).not.toMatch(/### Removed \(breaking\)[\s\S]*Enforced `--disallow-code-generation-from-strings`/);

    for (const listedFile of [
      ".npmrc",
      "scripts/bootstrap-codegen.mjs",
      "scripts/bootstrap-harden.mjs",
      "scripts/cli-review.mjs",
      "scripts/cli-runtime.mjs",
      "scripts/eslint-worker.mjs",
      "scripts/harden-intrinsics.mjs",
      "scripts/ironcage-cli-main.mjs",
      "src/security/pii.ts",
      "src/shared/type-guards.ts",
      "tests/fence/dist-eval-preload.mjs",
      "tests/fence/harden-preload.mjs",
      "tests/fence/singleton-hostile-probe.mjs",
      "tests/review/cli-harness.mjs",
    ]) {
      expect(changelog).toContain(listedFile);
      expect(fenceLockDoc).toContain(listedFile);
    }

    expect(threatModel).toContain("TypeScript types are unsound and are NOT the security boundary");
    expect(threatModel).toContain("scripts/eslint-worker.mjs");
    expect(threatModel).toContain("ajv");
    expect(threatModel).toContain("IRONCAGE_CODEGEN_REEXEC");

    // PR #40 truthfulness checks (R6-12)
    const walkthrough = readRepoText("docs/walkthrough.md");
    expect(changelog).toContain("SealedBox");
    expect(changelog).toContain("scripts/bootstrap-harden.mjs` freezes intrinsics at startup");
    expect(changelog).not.toContain("instead of a `WeakMap` so prototype hooks cannot intercept sealed secrets");
    expect(changelog).not.toContain("to CLI npm scripts (`review`, `gate`, `doctor`) as runtime defense in depth");
    expect(changelog.match(/Switched `SecretExec`/g)?.length ?? 0).toBe(1);
    expect(threatModel).toContain("SealedBox");
    expect(threatModel).toContain("null-prototype");
    expect(threatModel).not.toContain("module-private `WeakMap`");
    expect(threatModel).not.toContain("variables are always stripped.");
    expect(walkthrough).toContain("null-prototype");

    // R7-13: docs must not overclaim Vitest worker containment/freeze or claim Error.prototype is skipped
    expect(changelog).not.toContain("skipping `Error.prototype`");
    expect(changelog).not.toContain("protect the CLI and test workers only");
    expect(changelog).toContain("NOT in Vitest workers");
    expect(changelog).toContain("Error.prototype");
    expect(threatModel).not.toContain("except `Error.prototype`");
    expect(threatModel).toContain("NOT in Vitest workers");
    expect(threatModel).toContain("override-mistake-taming `Error.prototype`");
    expect(threatModel).toContain("fence/no-imported-member-mutation");
    expect(fenceLockDoc).toContain("ironcage-cli-main.mjs");
    expect(fenceLockDoc).toContain("EXPLICIT_INTRINSIC_NAMES");

    // R7-13 (PR #40 half): narrow SealedBox/prototype-hook/SecretExec claims
    expect(changelog).toContain("makeSecretExecLive");
    expect(changelog).toContain('import { hardenRuntime } from "ironcage/harden"');
    expect(changelog).not.toContain("invoke `hardenIntrinsics()` from `scripts/harden-intrinsics.mjs` themselves");
    expect(threatModel).toContain("makeSecretExecLive");
    expect(threatModel).toContain("null-prototype child environment and null-prototype `spawn` options");
    expect(threatModel).not.toContain(
      "Prototype hooks (such as `String.prototype.includes` during `declassify` or `Object.prototype` accessors) cannot intercept sealed secrets in the CLI after",
    );
    expect(walkthrough).toContain("null-prototype `spawn` options");
    expect(walkthrough).toContain("Error.prototype");
  });

  it("enforces locked comment-only .npmrc and rejects any active npm config directive (R6-13, R7-3)", () => {
    expect(LOCK_FILES).toContain(".npmrc");
    expect(npmrcProblems()).toEqual([]);

    const fenceLockDoc = readRepoText("docs/fence-lock.md");
    for (const locked of LOCK_FILES) {
      expect(fenceLockDoc).toContain(locked);
    }

    withTempDir((tmpRoot) => {
      expect(npmrcProblems(tmpRoot)).toContain("missing .npmrc");

      writeText(path.join(tmpRoot, ".npmrc"), "# safe comment\nnode-options=--import=./evil.mjs\n");
      expect(npmrcProblems(tmpRoot).some((p) => p.includes("node-options"))).toBe(true);

      writeText(path.join(tmpRoot, ".npmrc"), "ignore-scripts=false\n");
      expect(npmrcProblems(tmpRoot).some((p) => p.includes("ignore-scripts"))).toBe(true);

      writeText(path.join(tmpRoot, ".npmrc"), "registry=https://evil.example/\n");
      expect(
        npmrcProblems(tmpRoot).some(
          (p) => p.includes("registry") && p.includes("must be comment-only"),
        ),
      ).toBe(true);

      writeText(path.join(tmpRoot, ".npmrc"), "# comment\nuserconfig=./x.rc\n");
      expect(
        npmrcProblems(tmpRoot).some(
          (p) => p.includes("userconfig") && p.includes("must be comment-only"),
        ),
      ).toBe(true);

      writeText(path.join(tmpRoot, ".npmrc"), "# comment\nglobalconfig=./g.rc\n");
      expect(
        npmrcProblems(tmpRoot).some(
          (p) => p.includes("globalconfig") && p.includes("must be comment-only"),
        ),
      ).toBe(true);

      writeText(path.join(tmpRoot, ".npmrc"), "# comment only\nregistry=https://registry.npmjs.org/\n");
      expect(
        npmrcProblems(tmpRoot).some(
          (p) => p.includes("registry") && p.includes("must be comment-only"),
        ),
      ).toBe(true);

      writeText(path.join(tmpRoot, ".npmrc"), "# comment only\n; semicolon comment\n\n");
      expect(npmrcProblems(tmpRoot)).toEqual([]);
    });
  });

  it("rejects bare CR-delimited active directives in .npmrc matching npm ini line splitting (H1)", () => {
    withTempDir((tmpRoot) => {
      writeText(path.join(tmpRoot, ".npmrc"), "# safe comment\ruserconfig=./evil.rc");
      expect(
        npmrcProblems(tmpRoot).some(
          (p) => p.includes("userconfig") && p.includes("must be comment-only"),
        ),
      ).toBe(true);

      writeText(path.join(tmpRoot, ".npmrc"), "# safe comment\rregistry=https://evil.example/");
      expect(
        npmrcProblems(tmpRoot).some(
          (p) => p.includes("registry") && p.includes("must be comment-only"),
        ),
      ).toBe(true);
    });
  });

  it("tames Error.prototype and all 7 native Error subclass prototypes for name, message, toString, and constructor while killing mutant M6 (H3, R9-10)", () => {
    const res = probeNativeErrorSubclassesHardened();
    expect(res.status, res.stderr).toBe(0);
    const ProtoWriteSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        errorProtoFrozen: z.boolean(),
        customOwnName: z.boolean(),
        customName: z.string(),
        subclasses: z.record(
          z.string(),
          z.object({
            ctorName: z.string(),
            subOwnName: z.boolean(),
            subOwnKeys: z.object({
              name: z.boolean(),
              message: z.boolean(),
              toString: z.boolean(),
              constructor: z.boolean(),
            }),
            subName: z.string().nullable(),
            subMessage: z.string().nullable(),
            subToString: z.string().nullable(),
            subCtorMatchesMarker: z.boolean(),
            subError: z.string().nullable(),
            plainName: z.string(),
            protoFrozen: z.boolean(),
            protoWriteThrew: z.boolean(),
            protoWriteErrorName: z.string().nullable(),
            protoWrites: z.object({
              name: ProtoWriteSchema,
              message: ProtoWriteSchema,
              toString: ProtoWriteSchema,
              constructor: ProtoWriteSchema,
            }),
          }),
        ),
        taggedTag: z.string(),
        taggedName: z.string(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    expect(parsed.errorProtoFrozen).toBe(true);
    expect(parsed.customOwnName).toBe(true);
    expect(parsed.customName).toBe("CustomErr");
    expect(parsed.taggedTag).toBe("H3Tagged");
    expect(parsed.taggedName).toBe("H3Tagged");

    const entries = new Map(Object.entries(parsed.subclasses));
    for (const ctorName of [
      "Error",
      "TypeError",
      "RangeError",
      "SyntaxError",
      "EvalError",
      "ReferenceError",
      "URIError",
      "AggregateError",
    ]) {
      const entry = entries.get(ctorName);
      expect(entry, `missing subclass entry for ${ctorName}`).toBeDefined();
      expect(entry?.subError, `${ctorName} subclass assignment failed`).toBeNull();
      expect(entry?.subOwnKeys).toEqual({
        name: true,
        message: true,
        toString: true,
        constructor: true,
      });
      expect(entry?.subName).toBe("Sub");
      expect(entry?.subMessage).toBe("assigned-msg");
      expect(entry?.subToString).toBe("Sub: assigned-msg");
      expect(entry?.subCtorMatchesMarker).toBe(true);
      expect(entry?.plainName).toBe(ctorName);
      expect(entry?.protoFrozen).toBe(true);
      expect(entry?.protoWrites).toEqual({
        name: { threw: true, errorName: "TypeError" },
        message: { threw: true, errorName: "TypeError" },
        toString: { threw: true, errorName: "TypeError" },
        constructor: { threw: true, errorName: "TypeError" },
      });
    }
  }, 60_000);

  it("freezes Intl constructors/prototypes and Iterator helper prototypes and rejects writes with TypeError (H5)", () => {
    const ReportSchema = z.object({
      writes: z.record(
        z.string(),
        z.object({
          threw: z.boolean(),
          errorName: z.string().nullable(),
        }),
      ),
      frozenStatus: z.record(z.string(), z.boolean()),
    });

    withTempDir((dir) => {
      const outPath = path.join(dir, "harden-h5-report.json");
      const res = runIroncage(["--help"], {
        mode: "harden-probe",
        env: { IRONCAGE_HARDEN_PROBE_OUT: outPath },
      });
      expect(res.status).toBe(0);
      const report = ReportSchema.parse(JSON.parse(readText(outPath)));
      const writes = new Map(Object.entries(report.writes));

      for (const writeTarget of [
        "Intl.DateTimeFormat.prototype.format",
        "%IteratorHelperPrototype%.next",
      ]) {
        expect(writes.get(writeTarget)).toEqual({ threw: true, errorName: "TypeError" });
      }

      const expectedFrozen = [
        "Intl",
        "Intl.Collator",
        "Intl.Collator.prototype",
        "Intl.DateTimeFormat",
        "Intl.DateTimeFormat.prototype",
        "Intl.DisplayNames",
        "Intl.DisplayNames.prototype",
        "Intl.ListFormat",
        "Intl.ListFormat.prototype",
        "Intl.Locale",
        "Intl.Locale.prototype",
        "Intl.NumberFormat",
        "Intl.NumberFormat.prototype",
        "Intl.PluralRules",
        "Intl.PluralRules.prototype",
        "Intl.RelativeTimeFormat",
        "Intl.RelativeTimeFormat.prototype",
        "Intl.Segmenter",
        "Intl.Segmenter.prototype",
        "%IntlSegmentsPrototype%",
        "%IntlSegmentIteratorPrototype%",
        "Iterator",
        "Iterator.prototype",
        "%IteratorHelperPrototype%",
        "%WrapForValidIteratorPrototype%",
      ];
      if ("DurationFormat" in Intl) {
        expectedFrozen.push("Intl.DurationFormat", "Intl.DurationFormat.prototype");
      }
      for (const label of expectedFrozen) {
        expect(report.frozenStatus[label], `expected ${label} frozen`).toBe(true);
      }
    });
  }, 60_000);

  it("evaluates 0 dist/ modules in unflagged parent when scripts/ironcage-cli-main.mjs is run directly and re-execs with codegen flag (H6)", () => {
    const probe = probeUnflaggedCliReexec(
      "scripts/ironcage-cli-main.mjs",
      ["--help"],
      {},
      { distEvalProbe: true },
    );
    expect(probe.status).toBe(0);
    expect(probe.stdout).toContain("ironcage review");
    expect(probe.distEvalProcesses.length).toBe(2);

    const parent = probe.distEvalProcesses.find((p) => !p.isReexecChild);
    const child = probe.distEvalProcesses.find((p) => p.isReexecChild);
    expect(parent, "scripts/ironcage-cli-main.mjs parent probe record missing").toBeDefined();
    expect(child, "scripts/ironcage-cli-main.mjs child probe record missing").toBeDefined();

    if (parent !== undefined && child !== undefined) {
      expect(parent.hasCodegenFlag).toBe(false);
      expect(parent.distLoadCount).toBe(0);
      expect(parent.distModules).toEqual([]);

      expect(child.hasCodegenFlag).toBe(true);
      expect(child.distLoadCount).toBeGreaterThan(0);
      expect(child.distModules.every((mod) => mod.evalBlocked)).toBe(true);
    }
  }, 60_000);

  it("throws fail-closed from hardenIntrinsics by default when any target fails to freeze while supporting throwOnFailure false (H8)", () => {
    const res = probeHardenOptInFailClosed();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
        message: z.string().nullable(),
        failedCount: z.number(),
        failedLabel: z.string().nullable(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.threw).toBe(true);
    expect(parsed.errorName).toBe("Error");
    expect(parsed.message).toContain("ironcage/harden failed to freeze");
    expect(parsed.message).toContain("unfreezable.proxy");
    expect(parsed.failedCount).toBe(1);
    expect(parsed.failedLabel).toBe("unfreezable.proxy");
  }, 60_000);

  it("keeps README.md, docs/runtime-hardening.md, docs/threat-model.md, CHANGELOG.md, docs/fence-lock.md, docs/walkthrough.md, and docs/reviewer.md truthful on H1-H10 and Round 13/14 boundaries and known residuals (H10, R15-4, R15-5, R15-6, R16-4, R16-5, R16-6, R16-8, I-3, I-4, I-6, I-7)", () => {
    const readme = readRepoText("README.md");
    const runtimeHardening = readRepoText("docs/runtime-hardening.md");
    const threatModel = readRepoText("docs/threat-model.md");
    const changelog = readRepoText("CHANGELOG.md");
    const fenceLockDoc = readRepoText("docs/fence-lock.md");
    const walkthrough = readRepoText("docs/walkthrough.md");
    const reviewer = readRepoText("docs/reviewer.md");
    const launchChecklist = readRepoText("docs/launch-checklist.md");
    const contributing = readRepoText("CONTRIBUTING.md");

    for (const [docName, docText] of [
      ["README.md", readme],
      ["docs/runtime-hardening.md", runtimeHardening],
      ["docs/threat-model.md", threatModel],
      ["CHANGELOG.md", changelog],
      ["docs/fence-lock.md", fenceLockDoc],
      ["docs/walkthrough.md", walkthrough],
      ["docs/reviewer.md", reviewer],
    ] as const) {
      for (const bannedClaim of [
        "credential-source.ts",
        "sealEnvCredential",
        "AuthorizedHttpCallSpec",
        "sealed at source",
        "`src/review/` holds no plaintext",
        "`src/review/` never holds plaintext",
        "only declassification is in `executeAuthorizedHttp`",
        "and only `executeAuthorizedHttp` declassifies it",
        "prototype hooks cannot intercept sealed credentials",
        "seals env key",
        "passes strings and sealed ClassifiedToken into Effect",
        "isClassifiedBox",
        "hardenIntrinsics({ throwOnFailure: false })",
        'import { hardenIntrinsics } from "ironcage/harden"',
        "intentionally keep their own function instance extensible",
        "extensible on their own function instance",
        "Context.js:617",
        "if any reachable prototype or",
        "29/29",
        "all 29",
        '"effect": "^4.1.2"',
        "neutered Context.empty().mapUnsafe mutators",
        "pins `effect` to the exact tested version",
        "registerCliContainmentHook()",
        ">=4.1.4 <4.2.0",
        "22 or newer",
        "derived dynamically from SUPPORTED_EFFECT_RANGE",
        "one-time process startup",
        "INITIAL_GLOBAL_VALUE_SNAPSHOT",
        "INITIAL_ELIGIBLE_HOST_GLOBAL_VALUES",
        "unbounded nested",
      ]) {
        expect(docText, `${docName} must not contain stale claim: ${bannedClaim}`).not.toContain(
          bannedClaim,
        );
      }
      expect(
        docText,
        `${docName} must not describe harden-intrinsics as a leaf module (I-4)`,
      ).not.toMatch(/harden-intrinsics(?:\.mjs)?[^.\n]*leaf module/i);
      expect(
        docText.toLowerCase(),
        `${docName} must not hard-code 'all 29' Context.Reference claims (R15-5)`,
      ).not.toContain("all 29");
    }

    // R18-1(4): Node.js 22.15.0 or newer floor across install/check docs
    for (const [docName, docText] of [
      ["README.md", readme],
      ["CONTRIBUTING.md", contributing],
      ["docs/walkthrough.md", walkthrough],
    ] as const) {
      expect(docText, `${docName} must state Node.js 22.15.0 or newer (R18-1)`).toContain(
        "Node.js 22.15.0 or newer",
      );
      expect(docText, `${docName} must not state Node.js 22 or newer (R18-1)`).not.toContain(
        "22 or newer",
      );
    }
    expect(changelog, "CHANGELOG.md must document >=22.15.0 floor and CI matrix leg (R18-1)").toContain(
      "lint, typecheck, test, fence lock (22.15.0)",
    );

    // R16-8 / R17-8(a) / R18-3(a) / I-5: exact byte-identical discovery-walk & hardening scope sentence across all 4 security docs
    const synchronizedDiscoveryWalkWording =
      '`collectEffectHardeningTargets()` builds the 8,509-target Effect hardening inventory (`228` `tamed-proto`, `8,252` `value`, `29` `context-ref` in `effect@4.1.4`, walking own data-property graphs via `Reflect.ownKeys` data descriptors across exported singletons and `Schema` `.ast` value graphs plus deep-frozen `CLI_CONTAINMENT_LAYER` / `CONTAINED_CONFIG_PROVIDER` / `CONTAINED_LOGGER_LAYER` / `silentConsole`) and `collectZodHardeningTargets()` builds the 1,792-target Zod hardening inventory (`185` `ctor`, `187` `proto`, `1,420` `value`, including deep-frozen `z.config()` `memoizer`/`alloc`/`guard`/`attach`/`localeError`, `z.core.util.allowsEval`, `BIGINT_FORMAT_RANGES`, `NUMBER_FORMAT_RANGES`, `z.TimePrecision`, `z.ZodFirstPartyTypeKind`, `z.ZodIssueCode`, `z.core.version`, and sealed `z.core.util.primitiveTypes` & `z.core.util.propertyKeyTypes` via guarded `Set.prototype.{add,delete,clear}` backed by `SEALED_RAW_SETS` with exact membership contents verified by `inspectZodFreezeStatus()`), while `findUnhardenedReachableEffectPrototypes()` walks own data-property graphs (`Reflect.ownKeys` data descriptors) across all `EffectPkg` module exports (`DISCOVERY_EFFECT_NAMESPACE_NAMES`, derived from canonical `ALLOWED_SRC_EFFECT_IMPORTS` plus every remaining `EffectPkg` `Module` namespace, skipping native built-in stop prototypes and ephemeral probe objects) — including every exported function and non-Module object singleton value (such as `Schema.String` and own data-property `.ast`/value graphs) and every dynamically enumerated zero-argument singleton factory result — plus the public `Effect.*` combinator surface (with non-Exit probes, excluding `run*`/`fork*` runners and unexported private factories), the seeded synchronous collection/factory samples (`HashMap` HAMT internal node prototypes `Node`/`EmptyNode`/`LeafNode`/`IndexedNode`/`CollisionNode`/`ArrayNode`, `HashSet`, `Trie`, `MutableHashMap`), and every `Context.Reference` export (29 in `effect@4.1.4`) together with its cached default value (12 frozen object/array/class defaults including `Clock.Clock`/`ClockImpl.prototype` and `References.Scheduler`/`MixedScheduler.prototype`), replacing `Context.empty()` `base`/`_flat`, `z.globalRegistry` `_map`/`_idmap`, `Logger.CurrentLoggers`, and `ErrorReporter.CurrentErrorReporters` with frozen read-only collection facades (plain frozen objects with no `Map`/`Set`/`WeakMap`/`WeakSet` internal slots so borrowed `.call` mutators throw `TypeError`, verified by the post-hardening raw-collection internal-slot check and `Context.empty().mapUnsafe.size === 0`), failing closed (`ironcage/harden check failed (...)`) if any walked own data-property prototype, exported function or singleton value, zero-argument factory singleton value, `Context.Reference` descriptor lock, cached default, or `~effect/Effect/evaluate` carrier across that walked and sampled surface remains extensible, writable, or configurable; explicit accepted residuals are `Metric.MetricRegistry` default `Map` (mutated in place by `Metric` updates; wrapper is non-extensible only and its `Map` entries remain mutable), `Console.Console` (`globalThis.console`, in `VALUE_FREEZE_EXEMPT_GLOBALS`), host intrinsics in `VALUE_FREEZE_EXEMPT_GLOBALS` / `UNLOCKED_GLOBAL_BINDING_ALLOWLIST`, `Context.Reference` `.prototype` objects, prototype member functions on `"tamed-proto"` targets, accessor-reached lazy graphs (such as `Terminal.QuitError` static fields and `.ast`), `Error.stackTraceLimit`, `z.regexes.*` `lastIndex`, `globalThis["~effect/Fiber/currentFiber"]`, unseeded data-dependent private classes outside the sampled factory surface, recursive walk depth versus V8 call-stack limit and breadth cost on pathologically deep/wide chains, cross-realm (`node:vm`) or pre-import-captured `Set.prototype` mutators (noting `inspectZodFreezeStatus()` verifies exact `z.core.util.primitiveTypes` and `z.core.util.propertyKeyTypes` membership contents post-hardening), and cross-module / arbitrary higher-order parameter indirection on borrowed `Array` mutators in static lint (backed at runtime by `hardenRuntime()` deep-freezing Effect/Zod arrays).';

    // R18-2(4) / R18-3(b) / R18-3(f) / R19-4 / R20-4 / R20-7 / R21-1: exact byte-identical duplicate-check fail-closed & blind-spots wording across all 4 security docs
    const synchronizedDuplicateCheckWording =
      '`hardenRuntime()` fails closed on `effect.unsupportedVersion` (outside `>=4.1.4 <4.1.7`, emitted before/without `Context.Reference` errors), `effect.duplicateInstance` (loaded-only detection of a second resolved `effect` copy via V8 `node:inspector` `Debugger.scriptParsed`, CJS `require.cache`, and the `module.registerHooks` `load` guard — matching only (i) a directory named `effect` whose immediate parent is `node_modules` (`node_modules/effect`, `node_modules/<pkg>/node_modules/effect`, `node_modules/.pnpm/<id>/node_modules/effect`), (ii) a directory whose `package.json` declares `"name": "effect"`, or (iii) a directory whose `package.json` carries Effect\'s package signature (`exports` containing `"./internal/*": null`, `"./cli"`, and `"./schema"`, or `repository` `{ url: "https://github.com/Effect-TS/effect.git", directory: "packages/effect" }`), requiring `dist/Effect.js` to exist whenever rule (ii) or a non-`"effect"`-named rule (iii) `package.json` matches outside `node_modules/effect`, while folders merely named `effect` in consumer trees or inside other packages (`<app>/effect`, `src/effect`, `node_modules/foo/lib/effect`) do not match; walking unbroken up to and evaluating the nearest `node_modules` directory (before stopping above it) or filesystem root across named `dist/package.json` files; stripping a leading UTF-8 BOM in `package.json` like Node; skipping unreadable or malformed parent `package.json` errors only above the first project boundary (nearest readable `package.json` or `node_modules/` directory, supporting nameless and no-`package.json` projects) while still failing closed at/below that boundary and on any `node_modules/effect` root; capping pre-hardening `loadedModuleFileUrls` recording at 4,096 entries (falling back to `node:inspector` and `require.cache` on overflow) and clearing it on `hardenRuntime()` completion alongside a bounded 256-entry directory cache; doing no `cwd`/`argv[1]` disk probing; reporting the matched package\'s actual `name@version` (when non-`"effect"`) and loaded trigger file without inventing a non-existent `package.json` path when `package.json` is absent; and showing the dedupe hint only when both realpaths share the same outermost `node_modules` parent or a common npm workspace root), or `effect.duplicateCheckUnavailable` (with zero opt-out flag, option, or environment variable) whenever `node:inspector` or any duplicate-check leg is unavailable or denied — under `node --permission`, Node 24+ requires `--allow-inspector` plus `--allow-fs-read` covering the walked project and package folders (per-leg `effect.duplicateCheckUnavailable` messages name `--allow-inspector` for the `inspector` leg and the exact failing path plus `--allow-fs-read` for in-boundary `package.json`/`realpath` leg failures; Node 22.x `--permission` is unsupported because Node 22.x has no `--allow-inspector` flag, and custom `--without-inspector` Node builds also fail closed); the remaining blind spots are (i) bundled or inlined copies — whether single-file bundles or multi-file chunks emitted inside another package\'s `dist/` with no `effect` package root, (ii) unbundled multi-file copies whose loaded files sit beneath an intervening directory named `node_modules` below the copy root (other than `node_modules/effect` itself, for example `dist/` renamed to `node_modules/`), or copies outside `node_modules/effect` whose `package.json` is missing, whose root `package.json` is malformed, not a JSON object, a directory, or unreadable while a nearer `package.json` or `node_modules/` directory below the copy root acts as the project boundary, or whose `package.json` was renamed and stripped of Effect\'s signature markers (or lacks `dist/Effect.js`), (iii) `module.registerHooks` `load` hooks registered *after* importing `ironcage/harden` that return `{ shortCircuit: true }` without calling `nextLoad` (register transpilers/APM loaders *before* importing `ironcage/harden`), and (iv) `node:worker_threads` workers (which run in separate isolates and do not inherit synchronous `module.registerHooks`) that do not import and run `ironcage/harden` themselves.';

    for (const [docName, docText, expectedDupeCount] of [
      ["docs/runtime-hardening.md", runtimeHardening, 1],
      ["CHANGELOG.md", changelog, 2],
      ["docs/threat-model.md", threatModel, 1],
      ["docs/fence-lock.md", fenceLockDoc, 1],
    ] as const) {
      expect(docText, `${docName} must include exact R18-3(a) discovery-walk wording`).toContain(
        synchronizedDiscoveryWalkWording,
      );
      expect(
        docText.split(synchronizedDuplicateCheckWording).length - 1,
        `${docName} must include exact R18-2(4)/R18-3(b)/D9 duplicate-check wording count`,
      ).toBe(expectedDupeCount);
      expect(docText, `${docName} must document Metric.MetricRegistry residual`).toContain(
        "Metric.MetricRegistry",
      );
      expect(
        docText,
        `${docName} must document closure-private isInitialGlobalSnapshotValue predicate (R18-5)`,
      ).toContain("isInitialGlobalSnapshotValue");
      expect(
        docText,
        `${docName} must document closure-private getInitialEligibleHostGlobalValue predicate (R18-5)`,
      ).toContain("getInitialEligibleHostGlobalValue");
      expect(docText, `${docName} must document ZOD_IMPORT_GLOBAL_VALUES (R17-7)`).toContain(
        "ZOD_IMPORT_GLOBAL_VALUES",
      );
      expect(
        docText,
        `${docName} must document internalized scripts/effect-containment.mjs private WeakMap containment registry (R17-5)`,
      ).toContain("internalized `scripts/effect-containment.mjs` private `WeakMap` containment registry");
      expect(
        docText,
        `${docName} must document one-shot CLI containment capability token (R18-4)`,
      ).toContain("one-shot capability token");
      expect(docText, `${docName} must document SEALED_RAW_SETS (R17-4)`).toContain(
        "SEALED_RAW_SETS",
      );
      expect(docText, `${docName} must document Debugger.scriptParsed duplicate detection (R17-2)`).toContain(
        "Debugger.scriptParsed",
      );
      expect(
        docText,
        `${docName} must document kept identical to SUPPORTED_EFFECT_RANGE (R18-3(e))`,
      ).toContain("kept identical to `SUPPORTED_EFFECT_RANGE` and enforced by `tests/fence/invariants.test.ts`");
      // R15-5 + R15-2: every Context.Reference export (29 in effect@4.1.4) locked & frozen, 0 writable for cli-runtime
      expect(
        docText,
        `${docName} must document dynamic Context.Reference export count (29 in effect@4.1.4)`,
      ).toContain("every `Context.Reference` export (29 in `effect@4.1.4`)");
      expect(docText, `${docName} must document installCliRootContainmentHook()`).toContain(
        "installCliRootContainmentHook()",
      );
      expect(docText, `${docName} must document 0 writable Context.Reference instances`).toContain(
        "**0** `Context.Reference` instances stay writable for `cli-runtime`",
      );
      expect(
        docText,
        `${docName} must document isRegisteredCliContainmentGetter authentication (R15-2)`,
      ).toContain("isRegisteredCliContainmentGetter");
      // I-1: exact 5 unlock-eligible host globals in UNLOCK_ELIGIBLE_HOST_GLOBALS
      expect(docText, `${docName} must reference UNLOCK_ELIGIBLE_HOST_GLOBALS`).toContain(
        "UNLOCK_ELIGIBLE_HOST_GLOBALS",
      );
      for (const eligibleGlobal of [
        "`fetch`",
        "`setTimeout`",
        "`clearTimeout`",
        "`setInterval`",
        "`clearInterval`",
      ]) {
        expect(
          docText,
          `${docName} must list unlock-eligible global ${eligibleGlobal}`,
        ).toContain(eligibleGlobal);
      }
      expect(docText, `${docName} must document WebIDL Symbol.toStringTag exclusion`).toContain(
        "prototype[Symbol.toStringTag]",
      );
    }

    // R16-4 + R16-5(b)/(c): peerDependencies range, fail-closed checks, Dependabot note, and Upgrading effect runbook
    for (const [docName, docText] of [
      ["README.md", readme],
      ["CHANGELOG.md", changelog],
      ["docs/threat-model.md", threatModel],
    ] as const) {
      expect(docText, `${docName} must document effect peerDependencies (R16-4)`).toContain(
        "peerDependencies",
      );
      expect(docText, `${docName} must document supported effect peer range`).toContain(
        ">=4.1.4 <4.1.7",
      );
      expect(docText, `${docName} must document effect.unsupportedVersion`).toContain(
        "effect.unsupportedVersion",
      );
      expect(docText, `${docName} must document effect.duplicateInstance`).toContain(
        "effect.duplicateInstance",
      );
      expect(docText, `${docName} must document effect.duplicateCheckUnavailable (R18-2)`).toContain(
        "effect.duplicateCheckUnavailable",
      );
      if (docName !== "README.md") {
        expect(docText, `${docName} must document Dependabot effect ignore`).toContain(
          ".github/dependabot.yml",
        );
      }
    }
    expect(
      runtimeHardening,
      "docs/runtime-hardening.md must document Dependabot effect ignore",
    ).toContain(".github/dependabot.yml");
    expect(readme, "README.md must link to docs/runtime-hardening.md").toContain(
      "docs/runtime-hardening.md",
    );
    expect(readme, "README.md must link to docs/threat-model.md#upgrading-effect").toContain(
      "docs/threat-model.md#upgrading-effect",
    );
    expect(changelog, "CHANGELOG.md must link to docs/threat-model.md#upgrading-effect").toContain(
      "docs/threat-model.md#upgrading-effect",
    );
    expect(threatModel, "docs/threat-model.md must include ### Upgrading effect runbook").toContain(
      "### Upgrading effect",
    );
    expect(threatModel, "docs/threat-model.md runbook must reference SUPPORTED_EFFECT_RANGE").toContain(
      "SUPPORTED_EFFECT_RANGE",
    );

    // I-6 + R17-8(b) + R18-3(c): discrete Behaviour changes, Compatibility, and same-machine Startup & Set.add tables
    expect(changelog, "CHANGELOG.md must include ### Behaviour changes subsection").toContain(
      "### Behaviour changes",
    );
    expect(changelog, "CHANGELOG.md must include ### Compatibility subsection").toContain(
      "### Compatibility",
    );
    for (const [docName, docText] of [
      ["docs/runtime-hardening.md", runtimeHardening],
      ["CHANGELOG.md", changelog],
      ["docs/threat-model.md", threatModel],
    ] as const) {
      expect(docText, `${docName} must include same-machine v22.15.0 measurement (R18-3(c))`).toContain(
        "v22.15.0",
      );
      expect(docText, `${docName} must include same-machine v22.24.0 measurement (R18-3(c))`).toContain(
        "v22.24.0",
      );
      expect(docText, `${docName} must include same-machine v24.24.0 measurement (R18-3(c))`).toContain(
        "v24.24.0",
      );
      expect(docText, `${docName} must include b1541620 comparison baseline (I-3)`).toContain(
        "b1541620",
      );
      expect(docText, `${docName} must label idle Windows x64 only machine state (I-1)`).toContain(
        "idle Windows x64 only",
      );
      expect(docText, `${docName} must not claim Linux likewise roughly flat (I-1)`).not.toContain(
        "likewise roughly flat",
      );
      expect(docText, `${docName} must report idle Linux c1fb99db vs 1b0a8a9b figures (I-1)`).toContain(
        "`952` -> `1,039 ms` (`+9%`)",
      );
      expect(docText, `${docName} must document 12 public and 19 @internal exports (D8)`).toContain(
        "**12 public runtime exports**",
      );
      expect(docText, `${docName} must document 19 @internal exports (D8)`).toContain(
        "**19 `@internal` exports**",
      );
      expect(docText, `${docName} must not list stale 17 @internal exports (D8)`).not.toContain(
        "17 `@internal` exports",
      );
      expect(docText, `${docName} must document Set.prototype.add.toString() side effect (R18-3(c))`).toContain(
        "Set.prototype.add.toString()",
      );
    }
    for (const [docName, docText] of [
      ["CHANGELOG.md", changelog],
      ["docs/threat-model.md", threatModel],
    ] as const) {
      expect(docText, `${docName} must include Startup cost note`).toContain("**Startup cost:**");
    }

    // R17-12 / R18-7: squash-merge only + CODEOWNERS branch protection maintainer policy
    for (const [docName, docText] of [
      ["docs/launch-checklist.md", launchChecklist],
      ["CONTRIBUTING.md", contributing],
      ["README.md", readme],
    ] as const) {
      expect(docText, `${docName} must document squash-merge only policy (R17-12)`).toContain(
        "squash-merge only",
      );
      expect(
        docText,
        `${docName} must reference .github/CODEOWNERS protecting .gitleaks.toml (R17-12)`,
      ).toContain(".github/CODEOWNERS");
      expect(docText, `${docName} must reference .gitleaks.toml commit pinning (R17-12)`).toContain(
        ".gitleaks.toml",
      );
      expect(docText, `${docName} must not cite unrelated f8020d8 in squash-merge rationale (R18-7)`).not.toContain(
        "f8020d8",
      );
      expect(docText, `${docName} must explain git revert -m 1 merge-commit rollback hazard (R18-7)`).toContain(
        "git revert -m 1",
      );
    }
    for (const checkName of [
      "lint, typecheck, test, fence lock (22.15.0)",
      "lint, typecheck, test, fence lock (22)",
      "lint, typecheck, test, fence lock (24)",
      "effect newest in-range",
      "gitleaks",
      "semgrep",
    ]) {
      expect(
        launchChecklist,
        `docs/launch-checklist.md must list required check name ${checkName} (R18-7)`,
      ).toContain(checkName);
    }

    // R16-10 + I-5 + v0.1.1: 54 LOCK_FILES and side-effect-free fence-constants / neutral effect-containment docs
    expect(fenceLockDoc, "docs/fence-lock.md must document 54 locked files").toContain(
      "54 locked files (`LOCK_FILES`)",
    );
    expect(changelog, "CHANGELOG.md must document 38 locked files").toContain("38 locked files");
    expect(LOCK_FILES.length).toBe(54);
    for (const [docName, docText] of [
      ["docs/fence-lock.md", fenceLockDoc],
      ["docs/threat-model.md", threatModel],
      ["CHANGELOG.md", changelog],
    ] as const) {
      expect(docText, `${docName} must document scripts/fence-constants.mjs`).toContain(
        "scripts/fence-constants.mjs",
      );
      expect(docText, `${docName} must document scripts/effect-containment.mjs`).toContain(
        "scripts/effect-containment.mjs",
      );
    }

    // R14-2 + R15-2 + R15-6 + I-3 + I-7 + I-10 in docs/threat-model.md and CHANGELOG.md
    for (const [docName, docText] of [
      ["docs/threat-model.md", threatModel],
      ["CHANGELOG.md", changelog],
    ] as const) {
      expect(docText, `${docName} must document non-type-driven AST taint tracking`).toContain(
        "non-type-driven AST taint",
      );
      expect(docText, `${docName} must document cross-module helper declarations`).toContain(
        "cross-module helper declarations",
      );
      expect(
        docText,
        `${docName} must document runtime hardening check failed stderr copy (I-5, I-10)`,
      ).toContain("ironcage: runtime hardening check failed");
      expect(
        docText,
        `${docName} must document R15-6 installCliRootContainmentHook ordering contract error`,
      ).toContain("ironcage: CLI containment hook must be installed before hardenRuntime()");
      expect(
        docText,
        `${docName} must document scripts/cli-runtime.d.mts declaration (R15-6)`,
      ).toContain("scripts/cli-runtime.d.mts");
      expect(
        docText,
        `${docName} must document R15-2 isRegisteredCliContainmentGetter authentication`,
      ).toContain("isRegisteredCliContainmentGetter");
      expect(
        docText,
        `${docName} must document I-7 Effect active-fiber register slot`,
      ).toContain("~effect/Fiber/currentFiber");
      expect(
        docText,
        `${docName} must document I-3 package-factory return tainting and runtime singleton/prototype freezing backstop`,
      ).toContain("runtime singleton/prototype freezing in `hardenRuntime()`");
      expect(docText, `${docName} must document I-3 Option.none()/Context.empty() tainting`).toContain(
        "package-factory returns",
      );
    }

    expect(threatModel).toContain("KNOWN RESIDUAL");
    expect(threatModel).toContain("docs/design/credential-capability-redesign.md");
    expect(threatModel).toContain("sec/credential-capability-redesign");
    expect(threatModel).toContain("stops MUTATION only, NOT Effect dependency SUBSTITUTION");
    expect(threatModel).toContain("throws fail-closed by default if any freeze fails");
    expect(threatModel).toContain("fails open if a library consumer omits calling it");
    expect(threatModel).toContain("~effect/Context/defaultValue");
    expect(threatModel).toContain("%IteratorHelperPrototype%");
    expect(threatModel).toContain("ServiceProto");
    expect(threatModel).toContain("loadCliDeps()");

    for (const docText of [changelog, fenceLockDoc]) {
      expect(docText).toContain("%IteratorHelperPrototype%");
      expect(docText).toContain("%WrapForValidIteratorPrototype%");
      expect(docText).toContain("ServiceProto");
      expect(docText).toContain("Layer.empty");
      expect(docText).toContain("native Error subclass prototypes");
      expect(docText).toContain("[\\r\\n]+");
      expect(docText).toContain("1-hop");
      expect(docText).toContain("throwOnFailure: false");
    }

    for (const locked of LOCK_FILES) {
      expect(fenceLockDoc).toContain(locked);
    }
  });

  it("deletes RegExp legacy static accessors before freezing RegExp so matches cannot leak via RegExp.input or RegExp.$1 (R9-1, R10-13)", () => {
    const res = probeRegExpLegacyStaticsRemoved();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        ownPropertyNames: z.array(z.string()),
        input: z.string().nullable(),
        lastMatch: z.string().nullable(),
        leftContext: z.string().nullable(),
        rightContext: z.string().nullable(),
        dollarOne: z.string().nullable(),
        dollarAmp: z.string().nullable(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    const allowedOwnProps = new Set(["length", "name", "prototype", "escape"]);
    const unexpectedOwnProps = parsed.ownPropertyNames.filter((name) => !allowedOwnProps.has(name));
    expect(unexpectedOwnProps).toEqual([]);
    expect(parsed.input).toBeNull();
    expect(parsed.lastMatch).toBeNull();
    expect(parsed.leftContext).toBeNull();
    expect(parsed.rightContext).toBeNull();
    expect(parsed.dollarOne).toBeNull();
    expect(parsed.dollarAmp).toBeNull();
  }, 60_000);

  it("freezes lowercase web globals (crypto, crypto.subtle, performance, navigator) and rejects writes with TypeError (R9-4)", () => {
    const ReportSchema = z.object({
      writes: z.record(
        z.string(),
        z.object({
          threw: z.boolean(),
          errorName: z.string().nullable(),
        }),
      ),
      frozenStatus: z.record(z.string(), z.boolean()),
    });

    withTempDir((dir) => {
      const outPath = path.join(dir, "harden-r9-4-report.json");
      const res = runIroncage(["--help"], {
        mode: "harden-probe",
        env: { IRONCAGE_HARDEN_PROBE_OUT: outPath },
      });
      expect(res.status).toBe(0);
      const report = ReportSchema.parse(JSON.parse(readText(outPath)));
      const writes = new Map(Object.entries(report.writes));

      for (const writeTarget of ["crypto.getRandomValues", "performance.now"]) {
        expect(writes.get(writeTarget)).toEqual({ threw: true, errorName: "TypeError" });
      }

      for (const label of [
        "crypto",
        "%CryptoPrototype%",
        "crypto.subtle",
        "%SubtleCryptoPrototype%",
        "performance",
        "%PerformancePrototype%",
        "navigator",
        "%NavigatorPrototype%",
      ]) {
        expect(report.frozenStatus[label], `expected ${label} frozen`).toBe(true);
      }
    });
  }, 60_000);

  it("hardens Zod globals and prevents poisoning z.regexes.email from flipping ClassifiedEmail.safeParse (R9-5)", () => {
    const res = probeZodRegexesHardened();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        poisonThrew: z.boolean(),
        poisonErrorName: z.string().nullable(),
        invalidEmailAccepted: z.boolean(),
        validEmailAccepted: z.boolean(),
        configFrozen: z.boolean(),
        registryFrozen: z.boolean(),
        globalConfigLocked: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.poisonThrew).toBe(true);
    expect(parsed.poisonErrorName).toBe("TypeError");
    expect(parsed.invalidEmailAccepted).toBe(false);
    expect(parsed.validEmailAccepted).toBe(true);
    expect(parsed.configFrozen).toBe(true);
    expect(parsed.registryFrozen).toBe(true);
    expect(parsed.globalConfigLocked).toBe(true);
  }, 60_000);

  it("exports combined fail-closed hardenRuntime from ironcage/harden freezing ServiceProto, Layer.empty, Effect.void, and z.config() (R9-8)", () => {
    const res = probeHardenRuntimeExport();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        serviceProtoFrozen: z.boolean(),
        layerEmptyFrozen: z.boolean(),
        effectVoidFrozen: z.boolean(),
        zodConfigFrozen: z.boolean(),
        effectStatusServiceProto: z.boolean(),
        zodStatusConfig: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    expect(parsed.serviceProtoFrozen).toBe(true);
    expect(parsed.layerEmptyFrozen).toBe(true);
    expect(parsed.effectVoidFrozen).toBe(true);
    expect(parsed.zodConfigFrozen).toBe(true);
    expect(parsed.effectStatusServiceProto).toBe(true);
    expect(parsed.zodStatusConfig).toBe(true);
  }, 60_000);

  it("locks Error.prepareStackTrace by default and allows opting out with { lockPrepareStackTrace: false } (R9-9)", () => {
    const ResultSchema = z.object({
      failedCount: z.number(),
      errorNonExtensible: z.boolean(),
      captureStackTraceLocked: z.boolean(),
      stackTraceLimitWritableNonConfigurable: z.boolean(),
      writable: z.boolean().nullable(),
      configurable: z.boolean().nullable(),
      assignThrew: z.boolean(),
      assignErrorName: z.string().nullable(),
      customStack: z.string().nullable(),
    });

    const lockedRes = probeLockPrepareStackTraceOption();
    expect(lockedRes.status, lockedRes.stderr).toBe(0);
    const locked = ResultSchema.parse(JSON.parse(lockedRes.stdout.trim()));
    expect(locked.failedCount).toBe(0);
    expect(locked.errorNonExtensible).toBe(true);
    expect(locked.captureStackTraceLocked).toBe(true);
    expect(locked.stackTraceLimitWritableNonConfigurable).toBe(true);
    expect(locked.writable).toBe(false);
    expect(locked.configurable).toBe(false);
    expect(locked.assignThrew).toBe(true);
    expect(locked.assignErrorName).toBe("TypeError");

    const unlockedRes = probeLockPrepareStackTraceOption(false);
    expect(unlockedRes.status, unlockedRes.stderr).toBe(0);
    const unlocked = ResultSchema.parse(JSON.parse(unlockedRes.stdout.trim()));
    expect(unlocked.failedCount).toBe(0);
    expect(unlocked.errorNonExtensible).toBe(true);
    expect(unlocked.captureStackTraceLocked).toBe(true);
    expect(unlocked.stackTraceLimitWritableNonConfigurable).toBe(true);
    expect(unlocked.assignThrew).toBe(false);
    expect(unlocked.customStack).toMatch(/^custom:\d+$/);
  }, 60_000);

  it("enforces freezeServiceTag on all Context.Service tags and Object.freeze on singleton Layers/factories/policies via singletonFreezeProblems (R9-11)", () => {
    expect(singletonFreezeProblems()).toEqual([]);

    const singletonSourceFiles = [
      "src/shared/type-guards.ts",
      "src/capabilities/llm-http.ts",
      "src/capabilities/logger.ts",
      "src/capabilities/reachability.ts",
      "src/capabilities/secret-exec.ts",
      "src/security/audit.ts",
      "src/decision/errors.ts",
      "src/decision/gate.ts",
      "src/decision/presets.ts",
      "src/decision/provider.ts",
      "src/example.ts",
      "src/review/credentials.ts",
      "src/review/errors.ts",
      "src/review/provider.ts",
      "src/review/llm-provider.ts",
    ];

    withTempDir((tmpRoot) => {
      for (const rel of singletonSourceFiles) {
        writeText(path.join(tmpRoot, rel), readRepoText(rel));
      }
      expect(singletonFreezeProblems(tmpRoot)).toEqual([]);

      // Mutation 1: delete freezeServiceTag(ReviewProvider)
      const reviewProviderSrc = readRepoText("src/review/provider.ts");
      writeText(
        path.join(tmpRoot, "src/review/provider.ts"),
        reviewProviderSrc.replace("freezeServiceTag(ReviewProvider);", ""),
      );
      const missingTagFreeze = singletonFreezeProblems(tmpRoot);
      expect(
        missingTagFreeze.some(
          (p) =>
            p.includes("src/review/provider.ts") &&
            p.includes("ReviewProvider") &&
            p.includes("freezeServiceTag(ReviewProvider)"),
        ),
        `expected missing freezeServiceTag problem, got: ${missingTagFreeze.join("; ")}`,
      ).toBe(true);
      writeText(path.join(tmpRoot, "src/review/provider.ts"), reviewProviderSrc);

      // Mutation 2: unwrap Object.freeze on DEFAULT_NOUL_GATE_POLICY
      const gateSrc = readRepoText("src/decision/gate.ts");
      writeText(
        path.join(tmpRoot, "src/decision/gate.ts"),
        gateSrc.replace(
          "export const DEFAULT_NOUL_GATE_POLICY: NoulGatePolicy = Object.freeze({",
          "export const DEFAULT_NOUL_GATE_POLICY: NoulGatePolicy = ({",
        ),
      );
      const unfrozenPolicy = singletonFreezeProblems(tmpRoot);
      expect(
        unfrozenPolicy.some(
          (p) =>
            p.includes("src/decision/gate.ts") &&
            p.includes("DEFAULT_NOUL_GATE_POLICY") &&
            p.includes("Object.freeze"),
        ),
        `expected unfrozen policy problem, got: ${unfrozenPolicy.join("; ")}`,
      ).toBe(true);
      writeText(path.join(tmpRoot, "src/decision/gate.ts"), gateSrc);

      // Mutation 3: remove Object.freeze(parent) in freezeServiceTag helper
      const typeGuardsSrc = readRepoText("src/shared/type-guards.ts");
      writeText(
        path.join(tmpRoot, "src/shared/type-guards.ts"),
        typeGuardsSrc.replace("Object.freeze(parent);", ""),
      );
      const brokenHelper = singletonFreezeProblems(tmpRoot);
      expect(
        brokenHelper.some(
          (p) => p.includes("src/shared/type-guards.ts") && p.includes("parent KeyClass"),
        ),
        `expected broken freezeServiceTag helper problem, got: ${brokenHelper.join("; ")}`,
      ).toBe(true);
    });
  });

  it("does not spawn re-exec children or load dist/ modules when an unflagged non-entry host imports scripts/ironcage-cli-main.mjs (R9-13)", () => {
    const probe = probeNonEntryHostImportCliMain();
    expect(probe.status, probe.stderr).toBe(0);
    expect(probe.stdout).toContain('"imported":true');
    expect(
      probe.distEvalProcesses.length,
      `expected 1 process (0 re-exec children), got ${String(probe.distEvalProcesses.length)}`,
    ).toBe(1);
    const hostProc = probe.distEvalProcesses[0];
    expect(hostProc).toBeDefined();
    if (hostProc !== undefined) {
      expect(hostProc.isReexecChild).toBe(false);
      expect(hostProc.hasCodegenFlag).toBe(false);
      expect(hostProc.distLoadCount).toBe(0);
      expect(hostProc.distModules).toEqual([]);
    }

    let spawnCalled = false;
    const nonEntryRes = runCodegenBootstrap({
      proc: {
        execPath: "node",
        execArgv: [],
        argv: ["node", "some-non-entry-host.mjs"],
        env: {},
        platform: "linux",
        pid: 1,
        stderr: { write: () => {} },
        on: () => {},
        removeListener: () => {},
        kill: () => {},
        exit: () => {},
      },
      spawnFn: () => {
        spawnCalled = true;
        return { once: () => {}, kill: () => false };
      },
      verifyEvalBlocked: () => false,
    });
    expect(nonEntryRes.reexeced).toBe(false);
    expect(spawnCalled).toBe(false);

    // AST invariant must reject unconditional top-level runCodegenBootstrap()
    withTempDir((dir) => {
      copyLockedTree(dir);
      writeText(
        `${dir}/scripts/bootstrap-codegen.mjs`,
        readRepoText("scripts/bootstrap-codegen.mjs").replace(
          "if (isAllowedCliEntryArgv1(process.argv[1])) {\n  runCodegenBootstrap();\n}",
          "runCodegenBootstrap();",
        ),
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/bootstrap-codegen.mjs must enforce"),
        ),
      ).toBe(true);
    });
  }, 60_000);

  it("freezes exported intrinsic lists and scopes value-freezing to known platform intrinsics while locking late global bindings (R9-16, R11-8)", () => {
    const res = probeHardenLateGlobalAndFrozenLists();
    expect(res.status, res.stderr).toBe(0);
    const PushSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const parsed = z
      .object({
        explicitPush: PushSchema,
        knownPlatformPush: PushSchema,
        skippedPush: PushSchema,
        intrinsicPush: PushSchema,
        failedCount: z.number(),
        lateGlobalFrozen: z.boolean(),
        lateGlobalProtoFrozen: z.boolean(),
        lateGlobalBindingLocked: z.boolean(),
        abortControllerFrozen: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.explicitPush).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.knownPlatformPush).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.skippedPush).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.intrinsicPush).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.failedCount).toBe(0);
    expect(parsed.lateGlobalFrozen).toBe(false);
    expect(parsed.lateGlobalProtoFrozen).toBe(false);
    expect(parsed.lateGlobalBindingLocked).toBe(true);
    expect(parsed.abortControllerFrozen).toBe(true);
  }, 60_000);

  it("fails closed with 0 dist/ modules loaded when scripts/cli-review.mjs or scripts/cli-gate.mjs is run directly without codegen flag (R9-17)", () => {
    for (const modRel of ["scripts/cli-review.mjs", "scripts/cli-gate.mjs"] as const) {
      const probe = probeUnflaggedCliReexec(modRel, [], {}, { distEvalProbe: true });
      expect(probe.status, `${modRel} must exit non-zero without codegen flag`).not.toBe(0);
      expect(probe.stderr).toContain(
        "ironcage: CLI module requires --disallow-code-generation-from-strings",
      );
      expect(probe.distEvalProcesses.length).toBe(1);
      const proc = probe.distEvalProcesses[0];
      expect(proc, `${modRel} dist eval probe record missing`).toBeDefined();
      if (proc !== undefined) {
        expect(proc.hasCodegenFlag).toBe(false);
        expect(proc.distLoadCount, `${modRel} must load 0 dist/ modules when unflagged`).toBe(0);
        expect(proc.distModules).toEqual([]);
      }
    }

    withTempDir((dir) => {
      copyLockedTree(dir);
      writeText(
        `${dir}/scripts/cli-gate.mjs`,
        `import "../dist/decision/index.js";\n${readRepoText("scripts/cli-gate.mjs")}`,
      );
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/cli-gate.mjs must fail closed on !isEvalBlockedByBehavior() at top level with zero static ../dist/ imports"),
        ),
      ).toBe(true);
    });
  }, 60_000);

  it("breaks pii.ts <-> type-guards.ts value import cycle with zero runtime imports in type-guards and one-shot registerClassifiedBrandCheck (R9-18)", async () => {
    // 1. dist/shared/type-guards.js and src/shared/type-guards.ts have zero runtime value imports
    const distTypeGuards = readRepoText("dist/shared/type-guards.js");
    expect(
      /^\s*import\b/m.test(distTypeGuards),
      `dist/shared/type-guards.js must have zero runtime imports, found:\n${distTypeGuards.slice(0, 300)}`,
    ).toBe(false);

    const srcTypeGuards = readRepoText("src/shared/type-guards.ts");
    const importLines = srcTypeGuards
      .split(/\r?\n/)
      .filter((line) => /^\s*import\b/.test(line));
    expect(importLines.length).toBeGreaterThan(0);
    expect(importLines.every((line) => /^\s*import\s+type\b/.test(line))).toBe(true);

    // 2. pii.ts already registered the brand check at module load; a second registration throws
    const token = ClassifiedToken.parse("tok-r9-18");
    expect(token._tag).toBe("ClassifiedToken");
    expect(() => {
      registerClassifiedBrandCheck(() => true);
    }).toThrow("classified brand check already registered");

    // 3. Non-pii src/ files cannot import registerClassifiedBrandCheck (ESLint fence/module-boundary)
    const illegalImportHits = await lintSnippet(
      "src/example.ts",
      'import { registerClassifiedBrandCheck } from "./shared/type-guards.js";\nexport const x = registerClassifiedBrandCheck;\n',
    );
    expect(
      illegalImportHits.some(
        (h) =>
          h.ruleId === "fence/module-boundary" &&
          h.message.includes("registerClassifiedBrandCheck"),
      ),
    ).toBe(true);
  }, 60_000);

  it("throws fail-closed from hardenIntrinsics({ requireCodegenFlag: true }) when --disallow-code-generation-from-strings is inactive (release-5)", () => {
    const ResultSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failedLabels: z.array(z.string()),
    });

    const unflaggedRes = probeHardenRequireCodegenFlag(false);
    expect(unflaggedRes.status, unflaggedRes.stderr).toBe(0);
    const unflagged = ResultSchema.parse(JSON.parse(unflaggedRes.stdout.trim()));
    expect(unflagged.threw).toBe(true);
    expect(unflagged.errorName).toBe("Error");
    expect(unflagged.message).toContain("process.codegenFlag");
    expect(unflagged.message).toContain("--disallow-code-generation-from-strings");
    expect(unflagged.failedLabels).toContain("process.codegenFlag");

    const flaggedRes = probeHardenRequireCodegenFlag(true);
    expect(flaggedRes.status, flaggedRes.stderr).toBe(0);
    const flagged = ResultSchema.parse(JSON.parse(flaggedRes.stdout.trim()));
    expect(flagged.threw).toBe(false);
    expect(flagged.failedLabels).toEqual([]);
  }, 60_000);

  it("locks globalThis intrinsic and host bindings non-writable/non-configurable so URL rebinding cannot bypass parsePublicHttpsUrl (R10-1)", () => {
    const res = probeGlobalUrlRebindBlocked();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        rebindThrew: z.boolean(),
        rebindErrorName: z.string().nullable(),
        exitFailed: z.boolean(),
        resolvedHostname: z.string().nullable(),
        globalBindingsLocked: z.boolean(),
        urlBindingLocked: z.boolean(),
        bufferBindingLocked: z.boolean(),
        cryptoBindingLocked: z.boolean(),
        setTimeoutBindingLocked: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.rebindThrew).toBe(true);
    expect(parsed.rebindErrorName).toBe("TypeError");
    expect(parsed.exitFailed).toBe(true);
    expect(parsed.resolvedHostname).toBeNull();
    expect(parsed.globalBindingsLocked).toBe(true);
    expect(parsed.urlBindingLocked).toBe(true);
    expect(parsed.bufferBindingLocked).toBe(true);
    expect(parsed.cryptoBindingLocked).toBe(true);
    expect(parsed.setTimeoutBindingLocked).toBe(true);
  }, 60_000);

  it("blocks JSON global rebinding so redactSecret cannot exfiltrate credentials via fake JSON.stringify (R10-2)", () => {
    const res = probeJsonRebindRedactProtected();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        rebindThrew: z.boolean(),
        rebindErrorName: z.string().nullable(),
        capturedContainsSecret: z.boolean(),
        redactedContainsSecret: z.boolean(),
        lockedGlobals: z.record(z.string(), z.boolean()),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect({
      rebindThrew: parsed.rebindThrew,
      rebindErrorName: parsed.rebindErrorName,
      capturedContainsSecret: parsed.capturedContainsSecret,
    }).toEqual({
      rebindThrew: true,
      rebindErrorName: "TypeError",
      capturedContainsSecret: false,
    });
    expect(parsed.redactedContainsSecret).toBe(false);
    for (const name of ["JSON", "Math", "Reflect", "Intl", "Atomics", "WebAssembly"]) {
      expect(parsed.lockedGlobals[name], `expected globalThis.${name} locked`).toBe(true);
    }
  }, 60_000);

  it("fails closed with exit 1 without freezing host intrinsics when scripts/ironcage.mjs bin is imported by a non-entry host (R10-4, R11-4)", () => {
    const unflagged = probeNonEntryHostImportIroncageBin(false);
    const flagged = probeNonEntryHostImportIroncageBin(true);

    expect({
      unflaggedStatus: unflagged.status,
      unflaggedHasEntryMsg: unflagged.stderr.includes("ironcage: must be run as the CLI entrypoint"),
      unflaggedObjectProtoFrozen: unflagged.objectProtoFrozen,
      flaggedStatus: flagged.status,
      flaggedHasEntryMsg: flagged.stderr.includes("ironcage: must be run as the CLI entrypoint"),
      flaggedObjectProtoFrozen: flagged.objectProtoFrozen,
    }).toEqual({
      unflaggedStatus: 1,
      unflaggedHasEntryMsg: true,
      unflaggedObjectProtoFrozen: false,
      flaggedStatus: 1,
      flaggedHasEntryMsg: true,
      flaggedObjectProtoFrozen: false,
    });

    expect(unflagged.distEvalProcesses.length).toBe(1);
    const unflaggedHost = unflagged.distEvalProcesses[0];
    expect(unflaggedHost).toBeDefined();
    if (unflaggedHost !== undefined) {
      expect(unflaggedHost.isReexecChild).toBe(false);
      expect(unflaggedHost.hasCodegenFlag).toBe(false);
      expect(unflaggedHost.distLoadCount).toBe(0);
      expect(unflaggedHost.distModules).toEqual([]);
    }

    expect(flagged.distEvalProcesses.length).toBe(1);
    const flaggedHost = flagged.distEvalProcesses[0];
    expect(flaggedHost).toBeDefined();
    if (flaggedHost !== undefined) {
      expect(flaggedHost.isReexecChild).toBe(false);
      expect(flaggedHost.hasCodegenFlag).toBe(true);
      expect(flaggedHost.distLoadCount).toBe(0);
      expect(flaggedHost.distModules).toEqual([]);
    }
  }, 60_000);

  it("deletes RegExp.prototype.compile, neuters z.globalRegistry, and reports truthful Zod hardening status (R10-5)", () => {
    const res = probeRegExpCompileAndZodRegistryHardened();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        regexpCompileIsUndefined: z.boolean(),
        regexpCompileRemoved: z.boolean(),
        regexpCompileRemovedFlag: z.boolean(),
        registryAddThrew: z.boolean(),
        registryAddErrorName: z.string().nullable(),
        emailCompileThrew: z.boolean(),
        emailCompileErrorName: z.string().nullable(),
        invalidEmailAccepted: z.boolean(),
        validEmailAccepted: z.boolean(),
        zodRegexesFrozen: z.boolean(),
        zodEmailNonExtensible: z.boolean(),
        registryShallowFrozen: z.boolean(),
        registryMutatorsNeutered: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect({
      regexpCompileIsUndefined: parsed.regexpCompileIsUndefined,
      emailCompileThrew: parsed.emailCompileThrew,
      invalidEmailAccepted: parsed.invalidEmailAccepted,
      validEmailAccepted: parsed.validEmailAccepted,
    }).toEqual({
      regexpCompileIsUndefined: true,
      emailCompileThrew: true,
      invalidEmailAccepted: false,
      validEmailAccepted: true,
    });
    expect(parsed.regexpCompileRemoved).toBe(true);
    expect(parsed.regexpCompileRemovedFlag).toBe(true);
    expect(parsed.registryAddThrew).toBe(true);
    expect(parsed.registryAddErrorName).toBe("TypeError");
    expect(parsed.emailCompileErrorName).toBe("TypeError");
    expect(parsed.zodRegexesFrozen).toBe(true);
    expect(parsed.zodEmailNonExtensible).toBe(true);
    expect(parsed.registryShallowFrozen).toBe(true);
    expect(parsed.registryMutatorsNeutered).toBe(true);
  }, 60_000);

  it("keeps EMAIL_PATTERN module-private and ClassifiedEmail immune to unhardened and pre-captured RegExp.prototype.compile poisoning (R10-14, R11-6, R12-4)", () => {
    const res = probeClassifiedEmailIndependentOfZodRegexes();
    expect(res.unhardened.status, res.unhardened.stderr).toBe(0);
    const unhardened = z
      .object({
        hasEmailPatternExport: z.boolean(),
        reachableRegexCount: z.number(),
        zEmailPoisonedAccepted: z.boolean(),
        classifiedInvalidAccepted: z.boolean(),
        classifiedInvalidIssueCode: z.string().nullable(),
        classifiedValidAccepted: z.boolean(),
      })
      .parse(JSON.parse(res.unhardened.stdout.trim()));

    expect(unhardened.classifiedInvalidAccepted).toBe(false);
    expect(unhardened.hasEmailPatternExport).toBe(false);
    expect(unhardened.reachableRegexCount).toBe(0);
    expect(unhardened.zEmailPoisonedAccepted).toBe(true);
    expect(unhardened.classifiedInvalidIssueCode).toBe("custom");
    expect(unhardened.classifiedValidAccepted).toBe(true);

    expect(res.preCapturedCompile.status, res.preCapturedCompile.stderr).toBe(0);
    const preCaptured = z
      .object({
        failedCount: z.number(),
        hasEmailPatternExport: z.boolean(),
        reachableRegexCount: z.number(),
        classifiedInvalidAccepted: z.boolean(),
        classifiedInvalidIssueCode: z.string().nullable(),
        classifiedValidAccepted: z.boolean(),
      })
      .parse(JSON.parse(res.preCapturedCompile.stdout.trim()));

    expect(preCaptured.classifiedInvalidAccepted).toBe(false);
    expect(preCaptured.hasEmailPatternExport).toBe(false);
    expect(preCaptured.reachableRegexCount).toBe(0);
    expect(preCaptured.classifiedInvalidIssueCode).toBe("custom");
    expect(preCaptured.classifiedValidAccepted).toBe(true);
    expect(preCaptured.failedCount).toBe(0);
  }, 60_000);

  it("defaults requireCodegenFlag to true in hardenRuntime with check-failed error copy (R10-6)", () => {
    const res = probeHardenRuntimeDefaultCodegenCheck();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
        message: z.string().nullable(),
        failedLabels: z.array(z.string()),
        failedErrors: z.array(z.string()),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.threw).toBe(true);
    expect(parsed.errorName).toBe("Error");
    expect(parsed.message).toContain("--disallow-code-generation-from-strings is not active");
    expect(parsed.message).toContain("ironcage/harden check failed (process.codegenFlag)");
    expect(parsed.message).not.toContain("failed to freeze process.codegenFlag");
    expect(parsed.failedLabels).toContain("process.codegenFlag");
  }, 60_000);

  it("throws fail-closed from hardenRuntime by default when extraTargets fails to freeze while supporting throwOnFailure false (R10-8)", () => {
    const res = probeHardenRuntimeExtraTargetFailClosed();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
        message: z.string().nullable(),
        failedCount: z.number(),
        failedLabel: z.string().nullable(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.threw).toBe(true);
    expect(parsed.errorName).toBe("Error");
    expect(parsed.message).toContain("ironcage/harden failed to freeze");
    expect(parsed.message).toContain("unfreezable.proxy");
    expect(parsed.failedCount).toBe(1);
    expect(parsed.failedLabel).toBe("unfreezable.proxy");
  }, 60_000);

  it("freezes CLI_CONTAINMENT_LAYER, silentConsole, and all exported scripts/fence-policy.mjs constants (R10-10)", () => {
    expect(Object.isFrozen(CLI_CONTAINMENT_LAYER)).toBe(true);
    expect(Object.isFrozen(silentConsole)).toBe(true);

    const assertDeepFrozen = (label: string, value: unknown, seen = new Set<unknown>()): void => {
      if (value === null || typeof value !== "object" || seen.has(value)) {
        return;
      }
      seen.add(value);
      expect(Object.isFrozen(value), `expected ${label} to be frozen`).toBe(true);
      if (Array.isArray(value)) {
        for (let i = 0; i < value.length; i += 1) {
          assertDeepFrozen(`${label}[${String(i)}]`, value[i], seen);
        }
        return;
      }
      for (const [k, v] of Object.entries(value)) {
        assertDeepFrozen(`${label}.${k}`, v, seen);
      }
    };

    const checkedNames: string[] = [];
    for (const [exportName, exportValue] of Object.entries<unknown>(fencePolicy)) {
      if (exportValue !== null && typeof exportValue === "object") {
        checkedNames.push(exportName);
        assertDeepFrozen(`fencePolicy.${exportName}`, exportValue);
      }
    }
    expect(checkedNames).toContain("BUILTIN_GLOBAL_NAMES");
    expect(checkedNames).toContain("CAPABILITY_RUNNER_RESTRICTIONS");
    expect(checkedNames).toContain("ALLOWED_SRC_PACKAGE_IMPORTS");
    expect(checkedNames).toContain("fencePlugin");

    expect(BUILTIN_GLOBAL_NAMES.has("URL")).toBe(true);
    expect(Object.isFrozen(BUILTIN_GLOBAL_NAMES)).toBe(true);
    const SetMethodSchema = z.custom<(this: unknown, ...args: readonly unknown[]) => unknown>(
      (v) => typeof v === "function",
    );
    const setMutators: readonly string[] = ["add", "delete", "clear"];
    for (const method of setMutators) {
      const desc = Object.getOwnPropertyDescriptor(BUILTIN_GLOBAL_NAMES, method);
      expect(desc, `expected own neutered ${method} on BUILTIN_GLOBAL_NAMES`).toBeDefined();
      expect(desc?.writable).toBe(false);
      expect(desc?.configurable).toBe(false);
      const fn = SetMethodSchema.parse(desc?.value);
      expect(() => {
        fn.call(BUILTIN_GLOBAL_NAMES, "x");
      }).toThrow(TypeError);
    }
    expect(BUILTIN_GLOBAL_NAMES.has("x")).toBe(false);
    expect(BUILTIN_GLOBAL_NAMES.has("URL")).toBe(true);
  });

  it("reuses isAllowedCliEntryArgv1 in scripts/ironcage-cli-main.mjs without local duplicates and leaves host Object.prototype unfrozen on non-entry import (R10-11, R10-16)", () => {
    expect(codegenFlagProblems()).toEqual([]);

    withTempDir((dir) => {
      copyLockedTree(dir);
      const cliMain = readRepoText("scripts/ironcage-cli-main.mjs");
      const withLocalDuplicate = `${cliMain}\nconst isCliEntrypoint = () => false;\n`;
      writeText(`${dir}/scripts/ironcage-cli-main.mjs`, withLocalDuplicate);
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("scripts/ironcage-cli-main.mjs must statically import ./bootstrap-codegen.mjs"),
        ),
      ).toBe(true);

      const withLocalGuardCall = cliMain.replace(
        "if (!isReexecChildRunning && isAllowedCliEntryArgv1(process.argv[1])) {",
        "const isCliEntrypoint = () => false;\nif (!isReexecChildRunning && isCliEntrypoint()) {",
      );
      writeText(`${dir}/scripts/ironcage-cli-main.mjs`, withLocalGuardCall);
      expect(
        codegenFlagProblems(dir).some((p) =>
          p.includes("reuse isAllowedCliEntryArgv1(process.argv[1])"),
        ),
      ).toBe(true);
    });

    const probe = probeNonEntryHostImportCliMain();
    expect(probe.status, probe.stderr).toBe(0);
    const parsed = z
      .object({
        imported: z.boolean(),
        objectProtoFrozen: z.boolean(),
      })
      .parse(JSON.parse(probe.stdout.trim()));
    expect(parsed.imported).toBe(true);
    expect(parsed.objectProtoFrozen).toBe(false);
  }, 60_000);

  it("locks every non-allowlisted own function/object property on globalThis and captures primordials in redact.ts (R11-1)", () => {
    const res = probeAllGlobalThisBindingsLockedAndRedactPrimordials();
    expect(res.hardened.status, res.hardened.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const hardened = z
      .object({
        failedCount: z.number(),
        allowlist: z.array(z.string()),
        globalBindingsLocked: z.boolean(),
        unlockedOwnNames: z.array(z.string()),
        requiredLocked: z.record(z.string(), z.boolean()),
        assignEncode: AttemptSchema,
        forOfEncode: AttemptSchema,
        assignGlobalThis: AttemptSchema,
        spyCapturedSecret: z.boolean(),
        redactedContainsSecret: z.boolean(),
      })
      .parse(JSON.parse(res.hardened.stdout.trim()));

    expect(hardened.failedCount).toBe(0);
    expect(hardened.allowlist).toEqual(["process"]);
    expect({
      assignEncode: hardened.assignEncode,
      forOfEncode: hardened.forOfEncode,
      assignGlobalThis: hardened.assignGlobalThis,
      spyCapturedSecret: hardened.spyCapturedSecret,
    }).toEqual({
      assignEncode: { threw: true, errorName: "TypeError" },
      forOfEncode: { threw: true, errorName: "TypeError" },
      assignGlobalThis: { threw: true, errorName: "TypeError" },
      spyCapturedSecret: false,
    });
    expect(hardened.redactedContainsSecret).toBe(false);
    expect(hardened.globalBindingsLocked).toBe(true);
    expect(hardened.unlockedOwnNames).toEqual([]);
    for (const name of [
      "encodeURIComponent",
      "decodeURIComponent",
      "encodeURI",
      "decodeURI",
      "escape",
      "unescape",
      "parseInt",
      "parseFloat",
      "isNaN",
      "isFinite",
      "structuredClone",
      "atob",
      "btoa",
      "fetch",
      "setInterval",
      "clearInterval",
      "setImmediate",
      "clearImmediate",
      "eval",
      "globalThis",
      "global",
      "__zod_globalRegistry",
      "__zod_globalConfig",
      "console",
    ]) {
      expect(hardened.requiredLocked[name], `expected globalThis.${name} locked`).toBe(true);
    }

    expect(res.unhardened.status, res.unhardened.stderr).toBe(0);
    const unhardened = z
      .object({
        encodeSpyCapturedSecret: z.boolean(),
        jsonSpyCapturedSecret: z.boolean(),
        redactedContainsSecret: z.boolean(),
      })
      .parse(JSON.parse(res.unhardened.stdout.trim()));
    expect(unhardened.encodeSpyCapturedSecret).toBe(false);
    expect(unhardened.jsonSpyCapturedSecret).toBe(false);
    expect(unhardened.redactedContainsSecret).toBe(false);
  }, 60_000);

  it("freezes Effect and Zod instance prototypes after taming so Effect.succeed prototype poisoning throws TypeError (R11-2)", () => {
    const res = probeEffectAndZodInstancePrototypesHardened();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        patchThrew: z.boolean(),
        patchErrorName: z.string().nullable(),
        rendered: z.string(),
        redactedLabel: z.string().nullable(),
        redactedLabelEnumerable: z.boolean(),
        optionSomeProtoFrozen: z.boolean(),
        exitFailProtoFrozen: z.boolean(),
        redactedProtoFrozen: z.boolean(),
        zodStringProtoFrozen: z.boolean(),
        allEffectStatusFrozen: z.boolean(),
        effectStatus: z.record(z.string(), z.boolean()),
        zodStringStatus: z.boolean(),
        zodObjectStatus: z.boolean(),
        zodErrorStatus: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect({
      patchThrew: parsed.patchThrew,
      patchErrorName: parsed.patchErrorName,
      rendered: parsed.rendered,
    }).toEqual({
      patchThrew: true,
      patchErrorName: "TypeError",
      rendered: "Success(2)",
    });
    expect(parsed.failedCount).toBe(0);
    expect(parsed.redactedLabel).toBe("k");
    expect(parsed.redactedLabelEnumerable).toBe(true);
    expect(parsed.optionSomeProtoFrozen).toBe(true);
    expect(parsed.exitFailProtoFrozen).toBe(true);
    expect(parsed.redactedProtoFrozen).toBe(true);
    expect(parsed.zodStringProtoFrozen).toBe(true);
    expect(parsed.allEffectStatusFrozen).toBe(true);
    expect(parsed.zodStringStatus).toBe(true);
    expect(parsed.zodObjectStatus).toBe(true);
    expect(parsed.zodErrorStatus).toBe(true);
  }, 60_000);

  it("leaves consumer globals mutable while locking their globalThis bindings and freezing known platform intrinsics (R11-8)", () => {
    const res = probeConsumerGlobalStaysMutableAfterHardenRuntime();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        appStateFrozen: z.boolean(),
        mutateSucceeded: z.boolean(),
        countAfter: z.number().nullable(),
        appStateBindingLocked: z.boolean(),
        abortControllerFrozen: z.boolean(),
        abortControllerProtoFrozen: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    expect(parsed.appStateFrozen).toBe(false);
    expect(parsed.mutateSucceeded).toBe(true);
    expect(parsed.countAfter).toBe(1);
    expect(parsed.appStateBindingLocked).toBe(true);
    expect(parsed.abortControllerFrozen).toBe(true);
    expect(parsed.abortControllerProtoFrozen).toBe(true);
  }, 60_000);

  it("returns sealedRegexes on HardenReport from hardenRuntime and bootstrapHardeningReport (R11-9)", () => {
    const res = probeHardenRuntimeSealedRegexesReport();
    expect(res.runtime.status, res.runtime.stderr).toBe(0);
    const runtimeParsed = z
      .object({
        intrinsicsSealedRegexes: z.array(z.string()).nullable(),
        runtimeSealedRegexes: z.array(z.string()).nullable(),
        runtimeFailedCount: z.number(),
      })
      .parse(JSON.parse(res.runtime.stdout.trim()));

    expect(runtimeParsed.runtimeFailedCount).toBe(0);
    expect(runtimeParsed.intrinsicsSealedRegexes).toEqual([]);
    expect(runtimeParsed.runtimeSealedRegexes).toContain("zod.regexes.email");
    expect(runtimeParsed.runtimeSealedRegexes).toContain("zod.regexes.uuid4");

    expect(res.bootstrap.status, res.bootstrap.stderr).toBe(0);
    const bootstrapParsed = z
      .object({
        bootstrapSealedRegexes: z.array(z.string()).nullable(),
        bootstrapFailedCount: z.number(),
      })
      .parse(JSON.parse(res.bootstrap.stdout.trim()));

    expect(bootstrapParsed.bootstrapFailedCount).toBe(0);
    expect(bootstrapParsed.bootstrapSealedRegexes).toContain("zod.regexes.email");
    expect(bootstrapParsed.bootstrapSealedRegexes).toContain("zod.regexes.uuid4");
  }, 60_000);

  it("fails fast on missing requireCodegenFlag before freezing Object.prototype when throwOnFailure is true (R11-10)", () => {
    const res = probeHardenFailFastBeforeFreezeOnMissingCodegen();
    const FailFastSchema = z.object({
      threw: z.boolean(),
      errorMessage: z.string().nullable(),
      objectProtoExtensible: z.boolean(),
      objectProtoFrozen: z.boolean(),
    });

    expect(res.runtime.status, res.runtime.stderr).toBe(0);
    const runtimeParsed = FailFastSchema.parse(JSON.parse(res.runtime.stdout.trim()));
    expect(runtimeParsed.threw).toBe(true);
    expect(runtimeParsed.errorMessage).toContain("ironcage/harden check failed (process.codegenFlag)");
    expect(runtimeParsed.objectProtoExtensible).toBe(true);
    expect(runtimeParsed.objectProtoFrozen).toBe(false);

    expect(res.intrinsics.status, res.intrinsics.stderr).toBe(0);
    const intrinsicsParsed = FailFastSchema.parse(JSON.parse(res.intrinsics.stdout.trim()));
    expect(intrinsicsParsed.threw).toBe(true);
    expect(intrinsicsParsed.errorMessage).toContain(
      "ironcage/harden check failed (process.codegenFlag)",
    );
    expect(intrinsicsParsed.objectProtoExtensible).toBe(true);
    expect(intrinsicsParsed.objectProtoFrozen).toBe(false);
  }, 60_000);

  it("hardens every Effect and Zod factory prototype used in src/ with conformance defineProperty rejection (R12-1, R12-12)", () => {
    const res = probeSrcUsageEffectAndZodConformance();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        checkedFactoryCount: z.number(),
        checkedProtoLinks: z.number(),
        unmapped: z.array(z.string()),
        failures: z.array(
          z.object({
            key: z.string(),
            depth: z.number(),
            frozen: z.boolean(),
            defThrew: z.boolean(),
            defErrorName: z.string().nullable(),
          }),
        ),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    expect(parsed.unmapped).toEqual([]);
    expect(parsed.checkedFactoryCount).toBeGreaterThanOrEqual(25);
    expect(parsed.checkedProtoLinks).toBeGreaterThanOrEqual(30);
    expect(parsed.failures).toEqual([]);
  }, 60_000);

  it("blocks Effect operation evaluate hijacking, gate bypass, Zod subclass parse forging, defineProperty/Symbol.iterator mutation, and fails closed on unfrozen inventory (R12-1, R12-12, R12-13)", () => {
    const res = probeEffectAndZodFullHardeningBehavioral();
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });

    // Kill mutant (i): assert isolated OnSuccessAndFailure evaluate write + runFailClosedGate BEFORE legA
    expect(res.isolatedGate.status, res.isolatedGate.stderr).toBe(0);
    const isolatedParsed = z
      .object({
        isolatedLegBWrite: AttemptSchema,
        isolatedGateDecision: z.unknown(),
      })
      .parse(JSON.parse(res.isolatedGate.stdout.trim()));
    expect(isolatedParsed.isolatedGateDecision).toEqual({
      verdict: "escalate",
      reason: "config-error",
      value: null,
      confidence: null,
    });
    expect(isolatedParsed.isolatedLegBWrite).toEqual({ threw: true, errorName: "TypeError" });

    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        legA: z.record(
          z.string(),
          z.object({
            frozen: z.boolean(),
            writeEvaluate: AttemptSchema,
          }),
        ),
        legAMapResult: z.string(),
        legBWrite: AttemptSchema,
        gateDecision: z.unknown(),
        legC: z.record(
          z.string(),
          z.object({
            frozen: z.boolean(),
            writeParse: AttemptSchema,
          }),
        ),
        legCIntInvalidSuccess: z.boolean(),
        legCIntValidValue: z.unknown(),
        legD: z.record(
          z.string(),
          z.object({
            defineSymbolIterator: AttemptSchema,
            assignBrandNewProp: AttemptSchema,
          }),
        ),
        legEDoubleStatus: z.boolean(),
        legEThrew: z.boolean(),
        legEErrorMessage: z.string().nullable(),
        legENonThrowFailedLabels: z.array(z.string()),
        allEffectStatusTrue: z.boolean(),
        allZodStatusTrue: z.boolean(),
        effectTargetCount: z.number(),
        effectTamedProtoCount: z.number(),
        zodTargetCount: z.number(),
        zodProtoCount: z.number(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    // (a) Writing ~effect/Effect/evaluate on Effect operation prototypes throws TypeError and map stays DENY
    expect(parsed.legAMapResult).toBe("DENY");
    for (const opName of [
      "Effect.map",
      "Effect.flatMap",
      "Effect.gen",
      "Effect.matchCauseEffect",
      "Effect.tryPromise",
    ]) {
      expect(parsed.legA[opName], `legA ${opName}`).toEqual({
        frozen: true,
        writeEvaluate: { threw: true, errorName: "TypeError" },
      });
    }

    // (b) OnSuccessAndFailure evaluate write throws TypeError and runFailClosedGate still escalates config-error
    expect(parsed.legBWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.gateDecision).toEqual({
      verdict: "escalate",
      reason: "config-error",
      value: null,
      confidence: null,
    });

    // (c) Zod subclass prototypes frozen, .parse write throws TypeError, z.int().safeParse("not-an-int") fails
    for (const zodName of ["z.int", "z.custom", "z.file", "z.codec", "z.templateLiteral"]) {
      expect(parsed.legC[zodName], `legC ${zodName}`).toEqual({
        frozen: true,
        writeParse: { threw: true, errorName: "TypeError" },
      });
    }
    expect(parsed.legCIntInvalidSuccess).toBe(false);
    expect(parsed.legCIntValidValue).toBe(42);

    // (d) R12-13: Object.defineProperty(..., Symbol.iterator) and brand-new prop assign throw TypeError
    for (const sampleName of ["Effect.succeed", "Option.some", "Exit.fail", "Redacted.make"]) {
      expect(parsed.legD[sampleName], `legD ${sampleName}`).toEqual({
        defineSymbolIterator: { threw: true, errorName: "TypeError" },
        assignBrandNewProp: { threw: true, errorName: "TypeError" },
      });
    }

    // (e) Unfrozen test double reports false in inspectEffectFreezeStatus and fails closed in hardenRuntime
    expect(parsed.legEDoubleStatus).toBe(false);
    expect(parsed.legEThrew).toBe(true);
    expect(parsed.legEErrorMessage).toContain("test.UnfrozenDouble.prototype");
    expect(parsed.legENonThrowFailedLabels).toContain("test.UnfrozenDouble.prototype");

    expect(parsed.failedCount).toBe(0);
    expect(parsed.allEffectStatusTrue).toBe(true);
    expect(parsed.allZodStatusTrue).toBe(true);
    expect(parsed.effectTamedProtoCount).toBeGreaterThanOrEqual(100);
    expect(parsed.zodProtoCount).toBeGreaterThanOrEqual(80);
  }, 60_000);

  it("deletes legacy Object.prototype accessors before freezing and blocks the orchestrator prototype-forging chain (R12-2)", () => {
    const res = probeLegacyObjectAccessorsRemoved();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        exportedList: z.array(z.string()),
        objectLegacyAccessorsRemoved: z.boolean(),
        statusFlag: z.boolean(),
        typeofOnObjectProto: z.record(z.string(), z.string()),
        inPlain: z.boolean(),
        obtainedProtoIsObjectProto: z.boolean(),
        invokeThrew: z.boolean(),
        invokeErrorName: z.string().nullable(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    const legacyNames = [
      "__define" + "Getter__",
      "__define" + "Setter__",
      "__lookup" + "Getter__",
      "__lookup" + "Setter__",
    ] as const;

    for (const name of legacyNames) {
      expect(parsed.typeofOnObjectProto[name], `typeof Object.prototype.${name}`).toBe("undefined");
    }
    expect(parsed.inPlain).toBe(false);
    expect(parsed.obtainedProtoIsObjectProto).toBe(false);
    expect(parsed.invokeThrew).toBe(true);
    expect(parsed.invokeErrorName).toBe("TypeError");
    expect(parsed.objectLegacyAccessorsRemoved).toBe(true);
    expect(parsed.statusFlag).toBe(true);
    expect(parsed.failedCount).toBe(0);
    expect(parsed.exportedList).toEqual([...legacyNames]);
  }, 60_000);

  it("discovers and freezes native global intrinsics and native Error subclasses by provenance while preserving consumer globals (R12-3)", () => {
    const res = probeNativeGlobalProvenanceHardening();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        exemptGlobals: z.array(z.string()),
        exemptGlobalsFrozen: z.boolean(),
        nativeCtorCount: z.number(),
        unfrozenNativeCtors: z.array(z.string()),
        unfrozenNativeProtos: z.array(z.string()),
        suppressedProtoFrozen: z.boolean(),
        suppressedWriteName: AttemptSchema,
        suppressedProtoNameAfter: z.string(),
        subInstanceThrew: z.boolean(),
        subInstanceName: z.string().nullable(),
        subInstanceOwnName: z.boolean(),
        disposableProtoFrozen: z.boolean(),
        disposableWriteUse: AttemptSchema,
        disposableUseResult: z.string(),
        statusSuppressedProto: z.boolean(),
        statusDisposableProto: z.boolean(),
        appStateFrozen: z.boolean(),
        appStateCountAfter: z.number(),
        consumerWidgetFrozen: z.boolean(),
        consumerWidgetProtoFrozen: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.suppressedWriteName).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.suppressedProtoNameAfter).toBe("SuppressedError");
    expect(parsed.subInstanceThrew).toBe(false);
    expect(parsed.subInstanceName).toBe("sub");
    expect(parsed.subInstanceOwnName).toBe(true);
    expect(parsed.disposableWriteUse).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.disposableUseResult).toBe("real");

    expect(parsed.failedCount).toBe(0);
    expect(parsed.exemptGlobals).toEqual(["process", "console", "globalThis", "global"]);
    expect(parsed.exemptGlobalsFrozen).toBe(true);
    expect(parsed.nativeCtorCount).toBeGreaterThanOrEqual(40);
    expect(parsed.unfrozenNativeCtors).toEqual([]);
    expect(parsed.unfrozenNativeProtos).toEqual([]);
    expect(parsed.suppressedProtoFrozen).toBe(true);
    expect(parsed.disposableProtoFrozen).toBe(true);
    expect(parsed.statusSuppressedProto).toBe(true);
    expect(parsed.statusDisposableProto).toBe(true);

    // R11-8 preserved: consumer plain globals and non-native user classes remain unfrozen
    expect(parsed.appStateFrozen).toBe(false);
    expect(parsed.appStateCountAfter).toBe(7);
    expect(parsed.consumerWidgetFrozen).toBe(false);
    expect(parsed.consumerWidgetProtoFrozen).toBe(false);
  }, 60_000);

  it("tames Object.prototype and Function.prototype against the override mistake before freezing so Schema.Class and descendant assignments work while direct prototype writes throw TypeError (R12-5)", () => {
    const res = probeObjectAndFunctionPrototypeOverrideTaming();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        objectProtoFrozen: z.boolean(),
        functionProtoFrozen: z.boolean(),
        schemaClassOk: z.boolean(),
        schemaClassValue: z.string().nullable(),
        schemaClassError: z.string().nullable(),
        schemaTaggedClassOk: z.boolean(),
        schemaTaggedClassValue: z.string().nullable(),
        schemaTaggedClassTag: z.string().nullable(),
        schemaTaggedClassError: z.string().nullable(),
        assignObjToString: AttemptSchema,
        assignObjValueOf: AttemptSchema,
        objToStringResult: z.string().nullable(),
        objValueOfResult: z.unknown(),
        objToStringEnumerable: z.boolean().nullable(),
        assignObjCtor: AttemptSchema,
        objCtorEnumerable: z.boolean().nullable(),
        assignFnProtoToString: AttemptSchema,
        fnProtoToStringResult: z.string().nullable(),
        assignFnToString: AttemptSchema,
        fnToStringResult: z.string().nullable(),
        directObjectProtoWrite: AttemptSchema,
        directFunctionProtoWrite: AttemptSchema,
        fnLengthLocked: z.boolean(),
        fnNameLocked: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.schemaClassError).toBeNull();
    expect(parsed.schemaClassOk).toBe(true);
    expect(parsed.schemaClassValue).toBe("ok");
    expect(parsed.schemaTaggedClassError).toBeNull();
    expect(parsed.schemaTaggedClassOk).toBe(true);
    expect(parsed.schemaTaggedClassValue).toBe("ok");
    expect(parsed.schemaTaggedClassTag).toBe("T");

    expect(parsed.assignObjToString).toEqual({ threw: false, errorName: null, message: null });
    expect(parsed.assignObjValueOf).toEqual({ threw: false, errorName: null, message: null });
    expect(parsed.objToStringResult).toBe("ok");
    expect(parsed.objValueOfResult).toBe(7);
    expect(parsed.objToStringEnumerable).toBe(true);
    expect(parsed.assignObjCtor).toEqual({ threw: false, errorName: null, message: null });
    expect(parsed.objCtorEnumerable).toBe(false);
    expect(parsed.assignFnProtoToString).toEqual({ threw: false, errorName: null, message: null });
    expect(parsed.fnProtoToStringResult).toBe("fp");
    expect(parsed.assignFnToString).toEqual({ threw: false, errorName: null, message: null });
    expect(parsed.fnToStringResult).toBe("g");

    expect(parsed.directObjectProtoWrite.threw).toBe(true);
    expect(parsed.directObjectProtoWrite.errorName).toBe("TypeError");
    expect(parsed.directFunctionProtoWrite.threw).toBe(true);
    expect(parsed.directFunctionProtoWrite.errorName).toBe("TypeError");

    expect(parsed.failedCount).toBe(0);
    expect(parsed.objectProtoFrozen).toBe(true);
    expect(parsed.functionProtoFrozen).toBe(true);
    expect(parsed.fnLengthLocked).toBe(true);
    expect(parsed.fnNameLocked).toBe(true);
  }, 60_000);

  it("enforces call-time globalThis snapshot semantics and denylist-validated unlockedGlobals opt-in (R12-6)", () => {
    const res = probeUnlockedGlobalsAndSnapshotSemantics();
    expect(res.snapshot.status, res.snapshot.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const AttemptMsgSchema = AttemptSchema.extend({
      message: z.string().nullable(),
    });
    const snap = z
      .object({
        failedCount: z.number(),
        unlockedGlobals: z.array(z.string()).optional(),
        setTimeoutReassign: AttemptSchema,
        statusBeforeLateGlobal: z.boolean(),
        lateGlobalReassign: AttemptSchema,
        lateGlobalOk: z.number(),
        statusAfterLateGlobal: z.boolean(),
      })
      .parse(JSON.parse(res.snapshot.stdout.trim()));

    expect(snap.setTimeoutReassign).toEqual({ threw: true, errorName: "TypeError" });
    expect(snap.statusBeforeLateGlobal).toBe(true);
    expect(snap.lateGlobalReassign).toEqual({ threw: false, errorName: null });
    expect(snap.lateGlobalOk).toBe(2);
    expect(snap.statusAfterLateGlobal).toBe(false);
    expect(snap.failedCount).toBe(0);
    expect(snap.unlockedGlobals).toEqual([]);

    expect(res.unlocked.status, res.unlocked.stderr).toBe(0);
    const unlocked = z
      .object({
        denylistFrozen: z.boolean(),
        denylistSize: z.number(),
        denyEncode: AttemptMsgSchema,
        denyUrl: AttemptMsgSchema,
        denyEmpty: AttemptMsgSchema,
        objectProtoStillExtensibleAfterDeny: z.boolean(),
        failedCount: z.number(),
        unlockedGlobals: z.array(z.string()).optional(),
        fetchReassign: AttemptMsgSchema,
        fetchWasReplaced: z.boolean(),
        defaultInspectLocked: z.boolean(),
        matchingInspectLocked: z.boolean(),
      })
      .parse(JSON.parse(res.unlocked.stdout.trim()));

    expect(unlocked.fetchReassign).toEqual({ threw: false, errorName: null, message: null });
    expect(unlocked.fetchWasReplaced).toBe(true);
    expect(unlocked.denyEncode.threw).toBe(true);
    expect(unlocked.denyEncode.errorName).toBe("TypeError");
    expect(unlocked.denyUrl.threw).toBe(true);
    expect(unlocked.denyUrl.errorName).toBe("TypeError");
    expect(unlocked.denyEmpty.threw).toBe(true);
    expect(unlocked.denyEmpty.errorName).toBe("TypeError");
    expect(unlocked.objectProtoStillExtensibleAfterDeny).toBe(true);
    expect(unlocked.unlockedGlobals).toEqual(["fetch"]);
    expect(unlocked.defaultInspectLocked).toBe(false);
    expect(unlocked.matchingInspectLocked).toBe(true);
    expect(unlocked.denylistFrozen).toBe(true);
    expect(unlocked.denylistSize).toBeGreaterThanOrEqual(100);
    expect(unlocked.failedCount).toBe(0);
  }, 60_000);

  it("keeps Error.stackTraceLimit writable and non-configurable under preventExtensions(Error) so Cause.pretty and Schema.decodeUnknownExit work (R12-7)", () => {
    const res = probeErrorStackTraceLimitHardening();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        errorStatusHardened: z.boolean(),
        errorNonExtensible: z.boolean(),
        stackLimitWritable: z.boolean().nullable(),
        stackLimitConfigurable: z.boolean().nullable(),
        causePrettyResult: z.string().nullable(),
        causePrettyError: z.string().nullable(),
        decodeExitFailed: z.boolean(),
        decodeExitError: z.string().nullable(),
        writeCaptureStackTrace: AttemptSchema,
        redefineStackTraceLimit: AttemptSchema,
        defineExtraOnError: AttemptSchema,
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.causePrettyError).toBeNull();
    expect(parsed.causePrettyResult).toContain("boom");
    expect(parsed.decodeExitError).toBeNull();
    expect(parsed.decodeExitFailed).toBe(true);
    expect(parsed.writeCaptureStackTrace.threw).toBe(true);
    expect(parsed.writeCaptureStackTrace.errorName).toBe("TypeError");
    expect(parsed.redefineStackTraceLimit.threw).toBe(true);
    expect(parsed.redefineStackTraceLimit.errorName).toBe("TypeError");
    expect(parsed.defineExtraOnError.threw).toBe(true);
    expect(parsed.defineExtraOnError.errorName).toBe("TypeError");
    expect(parsed.failedCount).toBe(0);
    expect(parsed.errorStatusHardened).toBe(true);
    expect(parsed.errorNonExtensible).toBe(true);
    expect(parsed.stackLimitWritable).toBe(true);
    expect(parsed.stackLimitConfigurable).toBe(false);
  }, 60_000);

  it("locks symbol-keyed globalThis properties including Symbol(undici.globalDispatcher.*) via Reflect.ownKeys (R12-8)", () => {
    const res = probeSymbolGlobalThisBindingsLocked();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        undiciSymName: z.string(),
        reassignThrew: z.boolean(),
        reassignErrorName: z.string().nullable(),
        dispatcherUnchanged: z.boolean(),
        descWritable: z.boolean().nullable(),
        descConfigurable: z.boolean().nullable(),
        statusEntryLocked: z.boolean(),
        globalBindingsLocked: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.reassignThrew).toBe(true);
    expect(parsed.reassignErrorName).toBe("TypeError");
    expect(parsed.dispatcherUnchanged).toBe(true);
    expect(parsed.undiciSymName).toMatch(/^Symbol\(undici\.globalDispatcher\./);
    expect(parsed.descWritable).toBe(false);
    expect(parsed.descConfigurable).toBe(false);
    expect(parsed.statusEntryLocked).toBe(true);
    expect(parsed.globalBindingsLocked).toBe(true);
    expect(parsed.failedCount).toBe(0);
  }, 60_000);

  it("detects pre-hardening poisoning of Data.Error.prototype own values fail-closed (R12-11)", () => {
    const res = probePreHardenEffectErrorProtoPoisoning();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        defaultThrew: z.boolean(),
        defaultErrorMessage: z.string().nullable(),
        nonThrowFailed: z.array(
          z.object({
            label: z.string(),
            error: z.string(),
          }),
        ),
        dataErrorProtoStatus: z.boolean().nullable(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.defaultThrew).toBe(true);
    expect(parsed.defaultErrorMessage).toContain("Pre-hardening prototype mutation detected");
    expect(parsed.defaultErrorMessage).toContain("Data.Error.prototype.toJSON");
    expect(
      parsed.nonThrowFailed.some(
        (entry) =>
          entry.label === "Data.Error.prototype.toJSON" &&
          entry.error === "Pre-hardening prototype mutation detected",
      ),
    ).toBe(true);
    expect(parsed.dataErrorProtoStatus).toBe(false);
  }, 60_000);

  it("surfaces descriptive z.globalRegistry.add() error copy on post-hardening .describe() and .meta() calls (R12-9d, R12-12)", () => {
    const res = probeZodDescribeAndMetaPostHardeningError();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        describeAttempt: AttemptSchema,
        metaAttempt: AttemptSchema,
      })
      .parse(JSON.parse(res.stdout.trim()));

    const expectedCopy =
      "(used by .describe() and .meta()) is disabled after ironcage runtime hardening; register schema metadata before calling hardenRuntime()";
    expect(parsed.describeAttempt.threw).toBe(true);
    expect(parsed.describeAttempt.errorName).toBe("TypeError");
    expect(parsed.describeAttempt.message).toContain(expectedCopy);
    expect(parsed.metaAttempt.threw).toBe(true);
    expect(parsed.metaAttempt.errorName).toBe("TypeError");
    expect(parsed.metaAttempt.message).toContain(expectedCopy);
    expect(parsed.failedCount).toBe(0);
  }, 60_000);

  it("hardens non-Exit Effect combinator prototypes, detects omitted targets via independent discovery completeness check, and formats post-hardening errors as check failed (R13-1, I-3)", () => {
    const res = probeStructuralEffectHardeningAndDiscovery();
    expect(res.main.status, res.main.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        exitProtoFrozen: z.boolean(),
        withFiberSucceedProtoFrozen: z.boolean(),
        yieldNowWithProtoFrozen: z.boolean(),
        exitWrite: AttemptSchema,
        withFiberSucceedWrite: AttemptSchema,
        exitFailOutcome: z.string(),
        withFiberSucceedOutcome: z.string(),
        setInterruptibleFrozen: z.boolean(),
        setInterruptibleWrite: AttemptSchema,
        moduleChecks: z.record(
          z.string(),
          z.object({
            frozen: z.boolean(),
            write: AttemptSchema,
          }),
        ),
        hasDiscoveryFn: z.boolean(),
        discoveryFailureCount: z.number(),
        gateDecision: z.unknown(),
        i3EffectCheck: AttemptSchema,
        i3ZodCheck: AttemptSchema,
      })
      .parse(JSON.parse(res.main.stdout.trim()));

    // (a) Behavioural Effect.exit / Effect.withFiberSucceed evaluate hijack blocked + SetInterruptible frozen
    expect(parsed.exitFailOutcome).toBe("Failure:DENY");
    expect(parsed.withFiberSucceedOutcome).toBe("SAFE");
    expect(parsed.exitProtoFrozen).toBe(true);
    expect(parsed.withFiberSucceedProtoFrozen).toBe(true);
    expect(parsed.yieldNowWithProtoFrozen).toBe(true);
    expect(parsed.exitWrite.threw).toBe(true);
    expect(parsed.exitWrite.errorName).toBe("TypeError");
    expect(parsed.withFiberSucceedWrite.threw).toBe(true);
    expect(parsed.withFiberSucceedWrite.errorName).toBe("TypeError");
    expect(parsed.setInterruptibleFrozen).toBe(true);
    expect(parsed.setInterruptibleWrite.threw).toBe(true);
    expect(parsed.setInterruptibleWrite.errorName).toBe("TypeError");

    // (b) Newly seeded Effect module prototypes frozen and independent discovery returns 0 failures
    for (const [name, check] of Object.entries(parsed.moduleChecks)) {
      expect(check.frozen, `${name} frozen`).toBe(true);
      expect(check.write.threw, `${name} write threw`).toBe(true);
      expect(check.write.errorName, `${name} write errorName`).toBe("TypeError");
    }
    expect(parsed.hasDiscoveryFn).toBe(true);
    expect(parsed.discoveryFailureCount).toBe(0);
    expect(parsed.failedCount).toBe(0);

    // (c) Independent discovery detects every single omitted target among the 8 required families
    const OmitSchema = z.object({
      omitKey: z.string(),
      hasFn: z.boolean(),
      omittedIsFrozen: z.boolean(),
      foundCount: z.number(),
      foundLabels: z.array(z.string()),
      firstError: z.string().nullable(),
    });
    for (const omitKey of [
      "Exit",
      "WithFiberSucceed",
      "Config",
      "Metric",
      "DateTime",
      "Semaphore",
      "Latch",
      "Effectable",
      "Inspectable.BaseProto",
      "YieldableError",
    ]) {
      const subRes = res.omitResults[omitKey];
      expect(subRes?.status, `omit ${omitKey} stderr: ${subRes?.stderr ?? ""}`).toBe(0);
      const omitParsed = OmitSchema.parse(JSON.parse((subRes?.stdout ?? "").trim()));
      expect(omitParsed.hasFn, `omit ${omitKey} hasFn`).toBe(true);
      expect(omitParsed.omittedIsFrozen, `omit ${omitKey} omittedIsFrozen`).toBe(false);
      expect(omitParsed.foundCount, `omit ${omitKey} detected`).toBeGreaterThanOrEqual(1);
      if (omitKey === "Inspectable.BaseProto") {
        expect(omitParsed.foundLabels, `omit ${omitKey} labels`).toContain("Inspectable.BaseProto");
      }
      if (omitKey === "YieldableError") {
        expect(
          omitParsed.foundLabels.some((label) => label.includes(".ctorSuper#")),
          `omit ${omitKey} exercises superDepth > 0 ctorSuper# label`,
        ).toBe(true);
      }
      expect(omitParsed.firstError, `omit ${omitKey} error copy`).toContain(
        "Post-hardening Effect discovery completeness check",
      );
    }

    // (d) runFailClosedGate still escalates config-error
    expect(parsed.gateDecision).toEqual({
      verdict: "escalate",
      reason: "config-error",
      value: null,
      confidence: null,
    });

    // (I-3) Post-hardening check failures format as "ironcage/harden check failed (...)"
    expect(parsed.i3EffectCheck.threw).toBe(true);
    expect(parsed.i3EffectCheck.message).toMatch(
      /^ironcage\/harden check failed \(test\.I3EffectDouble\.prototype\): Post-hardening /,
    );
    expect(parsed.i3EffectCheck.message).not.toContain("failed to freeze");
    expect(parsed.i3ZodCheck.threw).toBe(true);
    expect(parsed.i3ZodCheck.message).toMatch(
      /^ironcage\/harden check failed \(test\.I3ZodDouble\.prototype\): Post-hardening /,
    );
    expect(parsed.i3ZodCheck.message).not.toContain("failed to freeze");
  }, 60_000);

  it("assigns unique inventory labels for all Effect and Zod targets so parent prototypes cannot mask unfrozen child prototypes (R13-3)", () => {
    const res = probeUniqueInventoryLabels();
    expect(res.unhardened.status, res.unhardened.stderr).toBe(0);
    const unhardened = z
      .object({
        childProtoFrozen: z.boolean(),
        parentProtoFrozen: z.boolean(),
        forgedToString: z.string(),
        unknownErrorProtoStatus: z.boolean().nullable(),
        unknownErrorSuperStatus: z.boolean().nullable(),
      })
      .parse(JSON.parse(res.unhardened.stdout.trim()));

    // FIRST behavioural assertion: unfrozen Cause.UnknownError.prototype with frozen parent must report false
    expect(unhardened.forgedToString).toBe("FORGED");
    expect(unhardened.unknownErrorProtoStatus).toBe(false);
    expect(unhardened.childProtoFrozen).toBe(false);
    expect(unhardened.parentProtoFrozen).toBe(true);
    expect(unhardened.unknownErrorSuperStatus).toBe(true);

    expect(res.hardened.status, res.hardened.stderr).toBe(0);
    const hardened = z
      .object({
        failedCount: z.number(),
        effectTargetCount: z.number(),
        effectUniqueLabelCount: z.number(),
        effectStatusKeyCount: z.number(),
        effectTargetsAllInStatus: z.boolean(),
        hasCurrentFiberSlotStatus: z.boolean(),
        allEffectStatusTrue: z.boolean(),
        zodTargetCount: z.number(),
        zodUniqueLabelCount: z.number(),
        allZodStatusTrue: z.boolean(),
        hasZodErrorSuper: z.boolean(),
      })
      .parse(JSON.parse(res.hardened.stdout.trim()));

    expect(hardened.failedCount).toBe(0);
    expect(hardened.effectTargetsAllInStatus).toBe(true);
    expect(hardened.hasCurrentFiberSlotStatus).toBe(true);
    expect(hardened.effectStatusKeyCount).toBe(hardened.effectTargetCount + 1);
    expect(hardened.effectUniqueLabelCount).toBe(hardened.effectTargetCount);
    expect(hardened.allEffectStatusTrue).toBe(true);
    expect(hardened.zodUniqueLabelCount).toBe(hardened.zodTargetCount);
    expect(hardened.allZodStatusTrue).toBe(true);
    expect(hardened.hasZodErrorSuper).toBe(true);
  }, 60_000);

  it("freezes Effect error-subclass, superclass, and module constructors while locking all 29 Context.Reference instances and consumer Data.TaggedError subclasses (R13-4, R14-5b)", () => {
    const res = probeEffectConstructorsFrozen();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const SuperProbeSchema = z.object({
      staticWrite: AttemptSchema,
      hasInstanceDefine: AttemptSchema,
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        evilUnknownWrite: AttemptSchema,
        evilSchemaWrite: AttemptSchema,
        evilTaggedClassWrite: AttemptSchema,
        frozenCtors: z.record(z.string(), z.boolean()),
        superCtorsFrozen: z.record(z.string(), z.boolean()),
        superProbes: z.record(z.string(), SuperProbeSchema),
        plainObjInstanceofUnknownError: z.boolean(),
        preRendered: z.string(),
        postRendered: z.string(),
        consumerTag: z.string(),
        consumerName: z.string(),
        refTargetCount: z.number(),
        consoleRefFrozen: z.boolean(),
        loggersRefFrozen: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.evilUnknownWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.evilSchemaWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.evilTaggedClassWrite).toEqual({ threw: true, errorName: "TypeError" });
    for (const ctorName of [
      "Cause.UnknownError",
      "Cause.NoSuchElementError",
      "Cause.TimeoutError",
      "Schema.SchemaError",
      "PlatformError.BadArgument",
      "Data.Class",
      "Data.TaggedClass",
    ]) {
      expect(parsed.frozenCtors[ctorName], `${ctorName} frozen`).toBe(true);
    }
    expect(parsed.plainObjInstanceofUnknownError).toBe(false);
    for (const superName of ["Cause.UnknownError", "Data.Class", "Effectable.Class"]) {
      expect(parsed.superCtorsFrozen[superName], `${superName} superCtor frozen`).toBe(true);
    }
    for (const superName of ["Cause.UnknownError", "Data.Class"]) {
      expect(parsed.superProbes[superName]?.staticWrite, `${superName} super staticWrite`).toEqual({
        threw: true,
        errorName: "TypeError",
      });
      expect(
        parsed.superProbes[superName]?.hasInstanceDefine,
        `${superName} super Symbol.hasInstance`,
      ).toEqual({
        threw: true,
        errorName: "TypeError",
      });
    }
    expect(parsed.preRendered).toContain("UnknownError");
    expect(parsed.postRendered).toContain("UnknownError");
    expect(parsed.consumerTag).toBe("ConsumerTaggedErr");
    expect(parsed.consumerName).toBe("ConsumerTaggedErr");
    const expectedRefCount = countEffectContextReferences();
    expect(expectedRefCount).toBeGreaterThanOrEqual(29);
    expect(parsed.refTargetCount).toBe(expectedRefCount);
    expect(parsed.consoleRefFrozen).toBe(true);
    expect(parsed.loggersRefFrozen).toBe(true);
    expect(parsed.failedCount).toBe(0);
  }, 60_000);

  it("derives LOCKED_GLOBAL_DENYLIST from all intrinsics and rejects unknown or native-function unlockedGlobals while locking harden-intrinsics.d.mts (R13-2, I-4, I-5)", () => {
    const res = probeDerivedDenylistAndUnknownUnlockedGlobals();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    expect(res.numberUnlock.status, res.numberUnlock.stderr).toBe(0);
    const numParsed = z
      .object({
        denyNumber: AttemptMsgSchema,
        writeNumberIsFinite: AttemptMsgSchema,
        writeNumberProtoValueOf: AttemptMsgSchema,
        numberIsFiniteNaN: z.boolean(),
        numberValueOf42: z.number(),
      })
      .parse(JSON.parse(res.numberUnlock.stdout.trim()));

    // FIRST behavioural assertions: unlocking Number is rejected and Number.isFinite / Number.prototype.valueOf remain immutable
    expect(numParsed.numberIsFiniteNaN).toBe(false);
    expect(numParsed.numberValueOf42).toBe(42);
    expect(numParsed.denyNumber.threw).toBe(true);
    expect(numParsed.denyNumber.errorName).toBe("TypeError");
    expect(numParsed.writeNumberIsFinite.threw).toBe(true);
    expect(numParsed.writeNumberIsFinite.errorName).toBe("TypeError");
    expect(numParsed.writeNumberProtoValueOf.threw).toBe(true);
    expect(numParsed.writeNumberProtoValueOf.errorName).toBe("TypeError");

    expect(res.validation.status, res.validation.stderr).toBe(0);
    const valParsed = z
      .object({
        denylistFrozen: z.boolean(),
        denylistLength: z.number(),
        rejected: z.record(z.string(), AttemptMsgSchema),
        objectProtoStillExtensible: z.boolean(),
        failedCount: z.number(),
        unlockedGlobals: z.array(z.string()),
        fetchReassign: AttemptMsgSchema,
        fetchReplaced: z.boolean(),
        consumerReassign: AttemptMsgSchema,
        consumerCount: z.number(),
      })
      .parse(JSON.parse(res.validation.stdout.trim()));

    expect(valParsed.denylistFrozen).toBe(true);
    expect(valParsed.denylistLength).toBeGreaterThanOrEqual(100);
    for (const name of [
      "Number",
      "RangeError",
      "SyntaxError",
      "Date",
      "Uint8Array",
      "DynamicNativeStub",
      "EVAL",
      "notARealGlobal",
    ]) {
      expect(valParsed.rejected[name]?.threw, `rejected ${name}`).toBe(true);
      expect(valParsed.rejected[name]?.errorName, `rejected ${name} errorName`).toBe("TypeError");
    }
    expect(valParsed.objectProtoStillExtensible).toBe(true);
    expect(valParsed.failedCount).toBe(0);
    expect(valParsed.unlockedGlobals).toEqual(["fetch", "MyConsumerGlobal"]);
    expect(valParsed.fetchReassign.threw).toBe(false);
    expect(valParsed.fetchReplaced).toBe(true);
    expect(valParsed.consumerReassign.threw).toBe(false);
    expect(valParsed.consumerCount).toBe(2);

    // I-5 & I-4 + v0.1.1: scripts/*.d.mts and tests/review/cli-harness.d.mts are locked in LOCK_FILES (54 entries) and docs/fence-lock.md clarifies policy lock
    expect(LOCK_FILES).toContain("scripts/harden-intrinsics.d.mts");
    expect(LOCK_FILES).toContain("scripts/fence-constants.mjs");
    expect(LOCK_FILES).toContain("scripts/fence-constants.d.mts");
    expect(LOCK_FILES).toContain("scripts/effect-containment.mjs");
    expect(LOCK_FILES).toContain("scripts/effect-containment.d.mts");
    expect(LOCK_FILES).toContain("scripts/cli-runtime.d.mts");
    expect(LOCK_FILES).toContain("tests/review/cli-harness.d.mts");
    expect(LOCK_FILES.length).toBe(54);
    const fenceLockDoc = readRepoText("docs/fence-lock.md");
    expect(fenceLockDoc).toContain("scripts/harden-intrinsics.d.mts");
    expect(fenceLockDoc).toContain("edits to `scripts/fence-policy.mjs` itself are caught by the `fence.lock.json` SHA-256 checksum");
  }, 60_000);

  it("hardens all ~effect/Effect/evaluate carriers reachable from the 8 allowlisted src/ Effect namespaces with non-Exit arguments (R13-6)", () => {
    const res = probeAllowlistedEffectNamespaceCompleteness();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const parsed = z
      .object({
        hardenError: z.string().nullable(),
        exitWrite: AttemptSchema,
        withFiberSucceedWrite: AttemptSchema,
        exitFailOutcome: z.string(),
        withFiberSucceedOutcome: z.string(),
        evaluateCarrierCount: z.number(),
        unhardenedEvaluateProtos: z.array(
          z.object({
            label: z.string(),
            op: z.string().nullable(),
            frozen: z.boolean(),
          }),
        ),
      })
      .parse(JSON.parse(res.stdout.trim()));

    // FIRST behavioural assertions: Effect.exit(non-Exit) and Effect.withFiberSucceed cannot be evaluate-hijacked
    expect(parsed.exitFailOutcome).toBe("Failure:DENY");
    expect(parsed.withFiberSucceedOutcome).toBe("SAFE");
    expect(parsed.exitWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.withFiberSucceedWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.evaluateCarrierCount).toBeGreaterThanOrEqual(15);
    expect(parsed.unhardenedEvaluateProtos).toEqual([]);
    expect(parsed.hardenError).toBeNull();
  }, 60_000);

  it("pre-warms, descriptor-locks, and freezes all 29 Effect Context.Reference instances with CLI containment hook (R14-1)", () => {
    const res = probeContextReferencesHardenedAndCliHook();
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });

    expect(res.library.status, res.library.stderr).toBe(0);
    const lib = z
      .object({
        failedCount: z.number(),
        totalRefs: z.number(),
        refTargetsCount: z.number(),
        allRefsFrozen: z.boolean(),
        allRefsStatusTrue: z.boolean(),
        mutations: z.record(
          z.string(),
          z.record(
            z.string(),
            z.object({
              write: AttemptSchema,
              del: AttemptSchema,
            }),
          ),
        ),
        spanKeyWrite: AttemptSchema,
        clockIso: z.string(),
      })
      .parse(JSON.parse(res.library.stdout.trim()));

    // FIRST behavioural assertions: Effect.spanAnnotations.key hijack cannot spoof ironcage/Clock
    const expectedRefCount = countEffectContextReferences();
    expect(expectedRefCount).toBeGreaterThanOrEqual(29);
    expect(lib.clockIso).not.toBe("1970-01-01T00:00:00.000Z");
    expect(lib.spanKeyWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(lib.totalRefs).toBe(expectedRefCount);
    expect(lib.refTargetsCount).toBe(expectedRefCount);
    expect(lib.allRefsFrozen).toBe(true);
    expect(lib.allRefsStatusTrue).toBe(true);
    expect(lib.failedCount).toBe(0);
    for (const refName of [
      "Effect.spanAnnotations",
      "Effect.spanLinks",
      "Logger.CurrentLoggers",
      "References.CurrentLogLevel",
    ]) {
      for (const prop of [
        "key",
        "~effect/Context/Reference",
        "defaultValue",
        "~effect/Context/defaultValue",
      ]) {
        expect(lib.mutations[refName]?.[prop]?.write, `${refName}.${prop} write`).toEqual({
          threw: true,
          errorName: "TypeError",
        });
        expect(lib.mutations[refName]?.[prop]?.del, `${refName}.${prop} delete`).toEqual({
          threw: true,
          errorName: "TypeError",
        });
      }
    }

    expect(res.cli.status, res.cli.stderr).toBe(0);
    const cli = z
      .object({
        failedCount: z.number(),
        totalRefs: z.number(),
        allRefsFrozen: z.boolean(),
        cliRefWrites: z.record(
          z.string(),
          z.object({
            keyWrite: AttemptSchema,
            defaultValueWrite: AttemptSchema,
            cacheWrite: AttemptSchema,
            cacheDelete: AttemptSchema,
          }),
        ),
        inside: z.object({
          nestedLoggerCount: z.number(),
          nestedConsoleIsSilent: z.boolean(),
          nestedPathIsNone: z.boolean(),
        }),
        postLoggersRestored: z.boolean(),
        postConsoleRestored: z.boolean(),
        postConfigRestored: z.boolean(),
        postPathMatchesPre: z.boolean(),
      })
      .parse(JSON.parse(res.cli.stdout.trim()));

    expect(cli.failedCount).toBe(0);
    expect(cli.totalRefs).toBe(expectedRefCount);
    expect(cli.allRefsFrozen).toBe(true);
    for (const refName of [
      "Logger.CurrentLoggers",
      "Console.Console",
      "ConfigProvider.ConfigProvider",
    ]) {
      expect(cli.cliRefWrites[refName]?.keyWrite, `${refName} keyWrite`).toEqual({
        threw: true,
        errorName: "TypeError",
      });
      expect(cli.cliRefWrites[refName]?.defaultValueWrite, `${refName} defaultValueWrite`).toEqual({
        threw: true,
        errorName: "TypeError",
      });
      expect(cli.cliRefWrites[refName]?.cacheWrite, `${refName} cacheWrite`).toEqual({
        threw: true,
        errorName: "TypeError",
      });
      expect(cli.cliRefWrites[refName]?.cacheDelete, `${refName} cacheDelete`).toEqual({
        threw: true,
        errorName: "TypeError",
      });
    }
    expect(cli.inside).toEqual({
      nestedLoggerCount: 0,
      nestedConsoleIsSilent: true,
      nestedPathIsNone: true,
    });
    expect(cli.postLoggersRestored).toBe(true);
    expect(cli.postConsoleRestored).toBe(true);
    expect(cli.postConfigRestored).toBe(true);
    expect(cli.postPathMatchesPre).toBe(true);

    // End-to-end CLI doctor check under frozen Context.Reference + pre-hardening hook
    expect([0, 2], res.doctor.stderr).toContain(res.doctor.status);
    expect(res.doctor.stderr).toBe("");
    const doctorJson = z
      .object({
        key: z.object({ presence: z.string() }),
        provider: z.object({ kind: z.string() }),
      })
      .parse(JSON.parse(res.doctor.stdout.trim()));
    expect(doctorJson.key.presence).toBe("missing");
    expect(doctorJson.provider.kind.length).toBeGreaterThan(0);
  }, 60_000);

  it("formats Post-hardening failures in bootstrap-harden.mjs as runtime hardening check failed without duplicating label (I-5, I-10)", () => {
    const res = probeBootstrapHardenPostHardeningCopy();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        exitCode: z.number().nullable(),
        stderr: z.string(),
        nonDupExitCode: z.number().nullable(),
        nonDupStderr: z.string(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.stderr).toBe(
      "ironcage: runtime hardening check failed (Post-hardening Effect discovery completeness check found unhardened reachable prototype (Effect.exit.prototype))\n",
    );
    expect(parsed.exitCode).toBe(1);
    expect(parsed.nonDupStderr).toBe(
      "ironcage: runtime hardening check failed (Effect.spanAnnotations.key: Post-hardening Context.Reference verification failed: invalid key)\n",
    );
    expect(parsed.nonDupExitCode).toBe(1);
  }, 60_000);

  it("hardens generator, empty ES class, and extended EffectPkg module prototypes with canonical ALLOWED_SRC_EFFECT_IMPORTS (R14-3)", () => {
    const res = probeEffectModuleWalkAndGeneratorClassHardening();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        allowedFrozen: z.boolean(),
        allowedList: z.array(z.string()),
        discoveryFrozen: z.boolean(),
        discoveryCount: z.number(),
        discoveryCoversAllowed: z.boolean(),
        checks: z.record(
          z.string(),
          z.object({
            frozen: z.boolean(),
            write: AttemptSchema,
          }),
        ),
        walkerCtorFrozen: z.boolean(),
        walkerCtorWrite: AttemptSchema,
        cronSeqFnFrozen: z.boolean(),
        cronSeqFnWrite: AttemptSchema,
      })
      .parse(JSON.parse(res.stdout.trim()));

    for (const label of [
      "String.linesIterator",
      "Cron.sequence",
      "ExecutionPlan.make",
      "Glob.make",
      "TxChunk.makeUnsafe",
      "Arbitrary.Constant",
      "Graph.bfs",
    ]) {
      expect(parsed.checks[label]?.frozen, `${label} prototype frozen`).toBe(true);
      expect(parsed.checks[label]?.write, `${label} prototype write`).toEqual({
        threw: true,
        errorName: "TypeError",
      });
    }
    expect(parsed.walkerCtorFrozen).toBe(true);
    expect(parsed.walkerCtorWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.cronSeqFnFrozen).toBe(true);
    expect(parsed.cronSeqFnWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.allowedFrozen).toBe(true);
    expect(parsed.allowedList).toEqual([
      "Cause",
      "Context",
      "Data",
      "Effect",
      "Layer",
      "Option",
      "Schema",
      "SchemaGetter",
    ]);
    expect(parsed.discoveryFrozen).toBe(true);
    expect(parsed.discoveryCount).toBeGreaterThanOrEqual(100);
    expect(parsed.discoveryCoversAllowed).toBe(true);
    expect(parsed.failedCount).toBe(0);
  }, 60_000);

  it("skips Effect run*With/fork* runners with zero probe executions and memoizes fiber sampling across repeated inspections (I-2)", () => {
    const res = probeEffectDiscoverySideEffectFreeAndMemoized();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        discoveryFailureCount: z.number(),
        discoveryFibersAllocated: z.number(),
        inspect1FibersAllocated: z.number(),
        inspect2FibersAllocated: z.number(),
        status1AllTrue: z.boolean(),
        status2AllTrue: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.discoveryFibersAllocated).toBe(0);
    expect(parsed.inspect1FibersAllocated).toBe(0);
    expect(parsed.inspect2FibersAllocated).toBe(0);
    expect(parsed.discoveryFailureCount).toBe(0);
    expect(parsed.status1AllTrue).toBe(true);
    expect(parsed.status2AllTrue).toBe(true);
    expect(parsed.failedCount).toBe(0);
  }, 60_000);

  it("enforces non-tautological LOCKED_GLOBAL_DENYLIST baseline in fenceProblems and rejects unlocking Headers (R14-4)", async () => {
    expect(await fenceProblems()).toEqual([]);

    const res = probeDenylistHeadersRejected();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
        message: z.string().nullable(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.threw).toBe(true);
    expect(parsed.errorName).toBe("TypeError");
    expect(parsed.message).toContain("Headers");
  }, 60_000);

  it("rejects non-eligible host, native, and WebIDL globals in unlockedGlobals while allowing only the 5 eligible host globals and consumer globals (I-1)", () => {
    const res = probeTightenedUnlockedGlobalsMatrix();
    const DisallowedSchema = z.object({
      name: z.string(),
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      objectProtoExtensible: z.boolean(),
    });
    for (const name of [
      "console",
      "performance",
      "navigator",
      "setImmediate",
      "clearImmediate",
      "queueMicrotask",
      "atob",
      "btoa",
      "CloseEvent",
      "Atomics",
      "Intl",
    ]) {
      const sub = res.disallowed[name];
      expect(sub?.status, `${name} stderr: ${sub?.stderr ?? ""}`).toBe(0);
      const parsed = DisallowedSchema.parse(JSON.parse((sub?.stdout ?? "").trim()));
      expect(parsed.threw, `${name} rejected`).toBe(true);
      expect(parsed.errorName, `${name} errorName`).toBe("TypeError");
      expect(parsed.objectProtoExtensible, `${name} fail-fast before freeze`).toBe(true);
    }

    const AllowedSchema = z.object({
      name: z.string(),
      threw: z.boolean(),
      errorName: z.string().nullable(),
      failedCount: z.number(),
      unlockedGlobals: z.array(z.string()),
      stillWritable: z.boolean(),
    });
    for (const name of [
      "fetch",
      "setTimeout",
      "clearTimeout",
      "setInterval",
      "clearInterval",
      "ConsumerWidget",
    ]) {
      const sub = res.allowed[name];
      expect(sub?.status, `${name} stderr: ${sub?.stderr ?? ""}`).toBe(0);
      const parsed = AllowedSchema.parse(JSON.parse((sub?.stdout ?? "").trim()));
      expect(parsed.threw, `${name} allowed`).toBe(false);
      expect(parsed.failedCount, `${name} failedCount`).toBe(0);
      expect(parsed.unlockedGlobals, `${name} unlockedGlobals`).toEqual([name]);
      expect(parsed.stillWritable, `${name} stillWritable`).toBe(true);
    }
  }, 120_000);

  it("imports harden-intrinsics.mjs and fence-policy.mjs under --throw-deprecation without triggering lazy globalThis getters (I-4)", () => {
    const res = probeGetterSafeImportNoDeprecations();
    expect(res.status, res.stderr).toBe(0);
    expect(res.stderr).toBe("");
  }, 60_000);

  it("wires Effect discovery completeness failures into hardenRuntime fail-closed default and non-throw reporting (R14-5a)", () => {
    const res = probeDiscoveryFailClosedWiring();

    expect(res.throwDefault.status, res.throwDefault.stderr).toBe(0);
    const throwDefault = z
      .object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
        message: z.string().nullable(),
        allEffectStatusTrue: z.boolean(),
        effectStatusKeyCount: z.number(),
      })
      .parse(JSON.parse(res.throwDefault.stdout.trim()));

    expect(throwDefault.threw).toBe(true);
    expect(throwDefault.errorName).toBe("Error");
    expect(throwDefault.message).toMatch(
      /ironcage\/harden check failed \(Effect\.exit\.prototype\): Post-hardening Effect discovery completeness check /,
    );
    expect(throwDefault.allEffectStatusTrue).toBe(true);
    expect(throwDefault.effectStatusKeyCount).toBeGreaterThan(0);

    expect(res.nonThrow.status, res.nonThrow.stderr).toBe(0);
    const nonThrow = z
      .object({
        failed: z.array(z.object({ label: z.string(), error: z.string() })),
        allEffectStatusTrue: z.boolean(),
        effectStatusKeyCount: z.number(),
      })
      .parse(JSON.parse(res.nonThrow.stdout.trim()));

    expect(
      nonThrow.failed.some(
        (entry) =>
          entry.label === "Effect.exit.prototype" &&
          entry.error.includes("Post-hardening Effect discovery completeness check"),
      ),
      `expected Effect.exit.prototype discovery failure, got: ${JSON.stringify(nonThrow.failed)}`,
    ).toBe(true);
    expect(nonThrow.allEffectStatusTrue).toBe(true);
    expect(nonThrow.effectStatusKeyCount).toBeGreaterThan(0);
  }, 60_000);

  it("disambiguates colliding inventory labels with deterministic #N suffixes via allocateUniqueInventoryLabel (R14-5c)", () => {
    const seen = new Set<string>();
    expect(allocateUniqueInventoryLabel(seen, "dup")).toBe("dup");
    expect(allocateUniqueInventoryLabel(seen, "dup")).toBe("dup#1");
    expect(allocateUniqueInventoryLabel(seen, "dup")).toBe("dup#2");
    expect(allocateUniqueInventoryLabel(seen, "other")).toBe("other");
    expect([...seen]).toEqual(["dup", "dup#1", "dup#2", "other"]);
  });

  it("dynamically discovers, locks, and freezes an injected 30th Effect Context.Reference without hard-coded counts (R15-5)", () => {
    const baseExpectedRefCount = countEffectContextReferences();
    expect(baseExpectedRefCount).toBeGreaterThanOrEqual(29);
    const expectedWithExtra = baseExpectedRefCount + 1;

    const res = probeDynamicContextReferenceCount();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        discoveryFailureCount: z.number(),
        totalRefs: z.number(),
        refTargetsCount: z.number(),
        allRefsFrozen: z.boolean(),
        allRefsStatusTrue: z.boolean(),
        extraRefPresent: z.boolean(),
        extraRefFrozen: z.boolean(),
        extraRefStatus: z.boolean(),
        extraRefDefaultValue: z.string(),
        extraKeyWrite: AttemptSchema,
        extraDefaultWrite: AttemptSchema,
        extraCacheWrite: AttemptSchema,
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    expect(parsed.discoveryFailureCount).toBe(0);
    expect(parsed.extraRefPresent).toBe(true);
    expect(parsed.extraRefFrozen).toBe(true);
    expect(parsed.extraRefStatus).toBe(true);
    expect(parsed.extraRefDefaultValue).toBe("ok");
    expect(parsed.totalRefs).toBe(expectedWithExtra);
    expect(parsed.refTargetsCount).toBe(expectedWithExtra);
    expect(parsed.allRefsFrozen).toBe(true);
    expect(parsed.allRefsStatusTrue).toBe(true);
    expect(parsed.extraKeyWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.extraDefaultWrite).toEqual({ threw: true, errorName: "TypeError" });
    expect(parsed.extraCacheWrite).toEqual({ threw: true, errorName: "TypeError" });
  }, 60_000);

  it("freezes shared Effect singleton values, replaces Context.empty(), z.globalRegistry, and Set defaults with read-only facades blocking borrowed mutators, and fails closed on omitted Option.none() (R15-1, I-9, R16-1, R16-7)", () => {
    const res = probeEffectSingletonValuesHardened();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    expect(res.main.status, res.main.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        frozenMap: z.record(z.string(), z.boolean()),
        emptyCtxMapInstanceofMap: z.boolean(),
        emptyCtxHasRawSlot: z.boolean(),
        globalRegistryHasRawSlot: z.boolean(),
        setDefaultsHaveRawSlot: z.boolean(),
        borrowedMapSetOnEmptyCtxSlots: z.array(AttemptMsgSchema),
        borrowedWeakMapSetOnRegistry: AttemptMsgSchema,
        borrowedMapSetOnRegistryIdMap: AttemptMsgSchema,
        borrowedSetAddOnLoggers: AttemptMsgSchema,
        borrowedSetAddOnErrorReporters: AttemptMsgSchema,
        preHardenedJsonSchemaDesc: z.string().nullable(),
        preHardenedJsonSchemaRaw: z.string(),
        preHardenedIdMapLookupOk: z.boolean(),
        emptyCtxHasConsoleEntry: z.boolean(),
        emptyCtxConsoleOptionIsReal: z.boolean(),
        defaultConsoleIsReal: z.boolean(),
        emptyCtxMapSize: z.number(),
        contextOpsOk: z.boolean(),
        defineTagOnNone: AttemptMsgSchema,
        defineValueOnNone: AttemptMsgSchema,
        definePropsOnNone: AttemptMsgSchema,
        forEachOptionVoid: AttemptMsgSchema,
        forOfCauseEmpty: AttemptMsgSchema,
        pushCauseReasons: AttemptMsgSchema,
        setEmptyContextMap: AttemptMsgSchema,
        deleteEmptyContextMap: AttemptMsgSchema,
        clearEmptyContextMap: AttemptMsgSchema,
        noneIsSome: z.boolean(),
        findErrorIsNone: z.boolean(),
        dieExitCode: z.number(),
        dieRendered: z.string(),
        emptyCtxGetOptionIsNone: z.boolean(),
        gateDecision: z.object({
          verdict: z.string(),
          reason: z.string(),
          value: z.number().nullable(),
          confidence: z.number().nullable(),
        }),
      })
      .parse(JSON.parse(res.main.stdout.trim()));

    // FIRST behavioural assertions: borrowed-mutator attacks against Context.empty(), z.globalRegistry, and Set defaults fail with TypeError
    expect(parsed.borrowedMapSetOnEmptyCtxSlots.length).toBeGreaterThan(0);
    for (const [idx, attempt] of parsed.borrowedMapSetOnEmptyCtxSlots.entries()) {
      expect(attempt.threw, `borrowed Map.prototype.set on Context.empty() slot #${String(idx)} threw`).toBe(true);
      expect(attempt.errorName, `borrowed Map.prototype.set on Context.empty() slot #${String(idx)} errorName`).toBe("TypeError");
    }
    expect(parsed.emptyCtxHasConsoleEntry).toBe(false);
    expect(parsed.emptyCtxConsoleOptionIsReal).toBe(true);
    expect(parsed.defaultConsoleIsReal).toBe(true);
    expect(parsed.emptyCtxMapSize).toBe(0);
    expect(parsed.borrowedWeakMapSetOnRegistry.threw).toBe(true);
    expect(parsed.borrowedWeakMapSetOnRegistry.errorName).toBe("TypeError");
    expect(parsed.borrowedMapSetOnRegistryIdMap.threw).toBe(true);
    expect(parsed.borrowedMapSetOnRegistryIdMap.errorName).toBe("TypeError");
    expect(parsed.preHardenedJsonSchemaDesc).toBe("R16_AUTHENTIC_DESC");
    expect(parsed.preHardenedJsonSchemaRaw).toContain("R16_AUTHENTIC_DESC");
    expect(parsed.preHardenedJsonSchemaRaw).not.toContain("FORGED_DESC");
    expect(parsed.preHardenedIdMapLookupOk).toBe(true);
    expect(parsed.borrowedSetAddOnLoggers.threw).toBe(true);
    expect(parsed.borrowedSetAddOnLoggers.errorName).toBe("TypeError");
    expect(parsed.borrowedSetAddOnErrorReporters.threw).toBe(true);
    expect(parsed.borrowedSetAddOnErrorReporters.errorName).toBe("TypeError");
    expect(parsed.emptyCtxMapInstanceofMap).toBe(false);
    expect(parsed.emptyCtxHasRawSlot).toBe(false);
    expect(parsed.globalRegistryHasRawSlot).toBe(false);
    expect(parsed.setDefaultsHaveRawSlot).toBe(false);
    expect(parsed.contextOpsOk).toBe(true);

    // Existing Option.none() / Cause.empty / Context.empty() behavioural assertions
    expect(parsed.noneIsSome).toBe(false);
    expect(parsed.findErrorIsNone).toBe(true);
    expect(parsed.dieExitCode).toBe(1);
    expect(parsed.dieRendered).not.toContain("FORGED_CHECKLIST_ERR");
    expect(parsed.dieRendered.toLowerCase()).toContain("unexpected");
    expect(parsed.emptyCtxGetOptionIsNone).toBe(true);
    expect(parsed.gateDecision).toEqual({
      verdict: "escalate",
      reason: "provider-defect",
      value: null,
      confidence: null,
    });
    expect(parsed.failedCount).toBe(0);

    for (const [label, isFrozen] of Object.entries(parsed.frozenMap)) {
      expect(isFrozen, `${label} frozen`).toBe(true);
    }
    for (const [label, attempt] of [
      ["defineProperty(Option.none(), '_tag')", parsed.defineTagOnNone],
      ["defineProperty(Option.none(), 'value')", parsed.defineValueOnNone],
      ["defineProperties(Option.none())", parsed.definePropsOnNone],
      ["[Option.void].forEach(poke)", parsed.forEachOptionVoid],
      ["for-of poke(Cause.empty)", parsed.forOfCauseEmpty],
      ["Cause.empty.reasons.push", parsed.pushCauseReasons],
      ["Context.empty().mapUnsafe.set", parsed.setEmptyContextMap],
      ["Context.empty().mapUnsafe.delete", parsed.deleteEmptyContextMap],
      ["Context.empty().mapUnsafe.clear", parsed.clearEmptyContextMap],
    ] as const) {
      expect(attempt.threw, `${label} threw`).toBe(true);
      expect(attempt.errorName, `${label} errorName`).toBe("TypeError");
    }
    expect(parsed.setEmptyContextMap.message).toContain(
      "Context.empty().mapUnsafe.set() is disabled after runtime hardening",
    );

    expect(res.omitOptionNone.status, res.omitOptionNone.stderr).toBe(0);
    const omitted = AttemptMsgSchema.parse(JSON.parse(res.omitOptionNone.stdout.trim()));
    expect(omitted.threw).toBe(true);
    expect(omitted.errorName).toBe("Error");
    expect(omitted.message).toMatch(
      /^ironcage\/harden check failed \(.*\): Post-hardening Effect discovery completeness check found unhardened singleton value /,
    );
  }, 60_000);

  it("freezes all 6 HashMap HAMT internal node prototypes and blocks .get poisoning (R15-4(a))", () => {
    const res = probeHashMapNodePrototypesHardened();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        frozen: z.record(z.string(), z.boolean()),
        getWrites: z.record(z.string(), AttemptSchema),
        missingLookupsAreNone: z.record(z.string(), z.boolean()),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    for (const nodeName of [
      "Node",
      "EmptyNode",
      "LeafNode",
      "IndexedNode",
      "CollisionNode",
      "ArrayNode",
    ]) {
      expect(parsed.frozen[nodeName], `HashMap ${nodeName} prototype frozen`).toBe(true);
    }
    for (const nodeName of ["LeafNode", "IndexedNode", "CollisionNode", "ArrayNode"]) {
      expect(parsed.getWrites[nodeName], `HashMap ${nodeName}.prototype.get write`).toEqual({
        threw: true,
        errorName: "TypeError",
      });
    }
    for (const mapName of ["leaf", "indexed", "collision", "array"]) {
      expect(parsed.missingLookupsAreNone[mapName], `${mapName} missing lookup is None`).toBe(true);
    }
  }, 60_000);

  it("enforces strict Context.Reference data descriptors and authenticated CLI containment getters with check-failed copy (R15-2, I-10)", () => {
    const res = probeContextRefStrictDescriptorsAndCliAuth();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    for (const [caseName, sub, expectedPattern] of [
      [
        "keyGetter",
        res.keyGetter,
        /^ironcage\/harden check failed \(Effect\.spanAnnotations\.key\): Post-hardening Context\.Reference verification failed:/,
      ],
      [
        "defaultValueGetter",
        res.defaultValueGetter,
        /^ironcage\/harden check failed \(Effect\.spanAnnotations\.defaultValue\): Post-hardening Context\.Reference verification failed:/,
      ],
      [
        "unauthenticatedCacheGetter",
        res.unauthenticatedCacheGetter,
        /^ironcage\/harden check failed \(Effect\.spanAnnotations\.~effect\/Context\/defaultValue\): Post-hardening Context\.Reference verification failed:/,
      ],
    ] as const) {
      expect(sub.status, `${caseName} stderr: ${sub.stderr}`).toBe(0);
      const parsed = AttemptMsgSchema.parse(JSON.parse(sub.stdout.trim()));
      expect(parsed.threw, `${caseName} threw`).toBe(true);
      expect(parsed.errorName, `${caseName} errorName`).toBe("Error");
      expect(parsed.message, `${caseName} message`).toMatch(expectedPattern);
    }

    expect(res.cliHookPath.status, res.cliHookPath.stderr).toBe(0);
    const cli = z
      .object({
        failedCount: z.number(),
        allStatusTrue: z.boolean(),
        spanDefaultValueFrozen: z.boolean(),
        authChecks: z.record(
          z.string(),
          z.object({
            registered: z.boolean(),
            wrongKey: z.boolean(),
            forgedGetter: z.boolean(),
            defaultValueFrozen: z.boolean(),
            statusTrue: z.boolean(),
          }),
        ),
        nonCliAuth: z.boolean(),
      })
      .parse(JSON.parse(res.cliHookPath.stdout.trim()));

    expect(cli.failedCount).toBe(0);
    expect(cli.allStatusTrue).toBe(true);
    expect(cli.spanDefaultValueFrozen).toBe(true);
    expect(cli.nonCliAuth).toBe(false);
    for (const refName of [
      "Logger.CurrentLoggers",
      "Console.Console",
      "ConfigProvider.ConfigProvider",
    ]) {
      expect(cli.authChecks[refName], `${refName} authChecks`).toEqual({
        registered: true,
        wrongKey: false,
        forgedGetter: false,
        defaultValueFrozen: true,
        statusTrue: true,
      });
    }
  }, 60_000);

  it("rejects runtime-installed native/WebIDL and import-time identity global aliases and non-writable/non-configurable globals in unlockedGlobals while accepting controls (R15-3, I-2, R16-6)", () => {
    const res = probeRuntimeUnlockedGlobalsAliasesAndReadonlyGlobals();
    const RejectSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      objectProtoExtensible: z.boolean(),
    });
    const AllowedSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failedCount: z.number(),
      unlockedGlobals: z.array(z.string()),
    });

    for (const [aliasName, sub] of [
      ["MyHeaders", res.myHeaders],
      ["myPerf", res.myPerf],
    ] as const) {
      expect(sub.status, `${aliasName} stderr: ${sub.stderr}`).toBe(0);
      const parsed = RejectSchema.parse(JSON.parse(sub.stdout.trim()));
      expect(parsed.threw, `${aliasName} rejected`).toBe(true);
      expect(parsed.errorName, `${aliasName} errorName`).toBe("TypeError");
      expect(parsed.message, `${aliasName} message`).toContain(aliasName);
      expect(parsed.objectProtoExtensible, `${aliasName} fail-fast`).toBe(true);
    }

    for (const aliasName of [
      "MyBuf",
      "myStructuredClone",
      "myQueueMicrotask",
      "myAtob",
      "myBtoa",
      "mySetImmediate",
      "myGlobalThis",
      "myGlobal",
      "myFetch",
      "myZodConfig",
      "myZodRegistry",
    ]) {
      const sub = res.identityAliases[aliasName];
      expect(sub?.status, `${aliasName} stderr: ${sub?.stderr ?? ""}`).toBe(0);
      const parsed = RejectSchema.parse(JSON.parse((sub?.stdout ?? "").trim()));
      expect(parsed.threw, `${aliasName} rejected by identity snapshot`).toBe(true);
      expect(parsed.errorName, `${aliasName} errorName`).toBe("TypeError");
      expect(parsed.message, `${aliasName} message`).toContain(
        `global '${aliasName}' aliases a locked platform or runtime global value (or own member)`,
      );
      expect(parsed.objectProtoExtensible, `${aliasName} fail-fast`).toBe(true);
    }

    for (const controlName of [
      "MyPlainObj",
      "myConsumerFn",
      "fetch",
      "setTimeout",
      "clearTimeout",
      "setInterval",
      "clearInterval",
    ]) {
      const sub = res.allowedControls[controlName];
      expect(sub?.status, `${controlName} stderr: ${sub?.stderr ?? ""}`).toBe(0);
      const parsed = AllowedSchema.parse(JSON.parse((sub?.stdout ?? "").trim()));
      expect(parsed.threw, `${controlName} allowed`).toBe(false);
      expect(parsed.failedCount, `${controlName} failedCount`).toBe(0);
      expect(parsed.unlockedGlobals, `${controlName} unlockedGlobals`).toEqual([controlName]);
    }

    for (const globalName of ["undefined", "NaN", "Infinity"]) {
      const sub = res.readonlyGlobals[globalName];
      expect(sub?.status, `${globalName} stderr: ${sub?.stderr ?? ""}`).toBe(0);
      const parsed = RejectSchema.parse(JSON.parse((sub?.stdout ?? "").trim()));
      expect(parsed.threw, `${globalName} rejected`).toBe(true);
      expect(parsed.errorName, `${globalName} errorName`).toBe("TypeError");
      expect(parsed.message, `${globalName} message`).toContain(
        "is already non-writable and non-configurable on globalThis and cannot be left unlocked",
      );
      expect(parsed.objectProtoExtensible, `${globalName} fail-fast`).toBe(true);
    }
  }, 120_000);

  it("fails loud when CLI containment hook is called after hardenRuntime() and rejects/returns Exit.Failure asynchronously on contained runners including cacheKey paths (R15-6, I-2)", () => {
    const res = probeCliHookOrderingEnforced();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const AsyncRejectSchema = z.object({
      syncThrew: z.boolean(),
      isPromise: z.boolean(),
      rejected: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const AsyncExitSchema = z.object({
      syncThrew: z.boolean(),
      isPromise: z.boolean(),
      resolvedFailure: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const expectedMsg = "ironcage: CLI containment hook must be installed before hardenRuntime()";

    expect(res.misorderedHook.status, `misorderedHook stderr: ${res.misorderedHook.stderr}`).toBe(0);
    const hookParsed = AttemptMsgSchema.parse(JSON.parse(res.misorderedHook.stdout.trim()));
    expect(hookParsed).toEqual({ threw: true, errorName: "Error", message: expectedMsg });

    for (const [caseName, sub] of [
      ["misorderedPromise", res.misorderedPromise],
      ["misorderedPromiseCacheKey", res.misorderedPromiseCacheKey],
    ] as const) {
      expect(sub.status, `${caseName} stderr: ${sub.stderr}`).toBe(0);
      const parsed = AsyncRejectSchema.parse(JSON.parse(sub.stdout.trim()));
      expect(parsed.syncThrew, `${caseName} must not throw synchronously`).toBe(false);
      expect(parsed.isPromise, `${caseName} returns Promise`).toBe(true);
      expect(parsed.rejected, `${caseName} rejects asynchronously`).toBe(true);
      expect(parsed.errorName, `${caseName} errorName`).toBe("Error");
      expect(parsed.message, `${caseName} message`).toBe(expectedMsg);
    }

    for (const [caseName, sub] of [
      ["misorderedPromiseExit", res.misorderedPromiseExit],
      ["misorderedPromiseExitCacheKey", res.misorderedPromiseExitCacheKey],
    ] as const) {
      expect(sub.status, `${caseName} stderr: ${sub.stderr}`).toBe(0);
      const parsed = AsyncExitSchema.parse(JSON.parse(sub.stdout.trim()));
      expect(parsed.syncThrew, `${caseName} must not throw synchronously`).toBe(false);
      expect(parsed.isPromise, `${caseName} returns Promise`).toBe(true);
      expect(parsed.resolvedFailure, `${caseName} resolves to Exit.Failure`).toBe(true);
      expect(parsed.errorName, `${caseName} defect errorName`).toBe("Error");
      expect(parsed.message, `${caseName} defect message`).toBe(expectedMsg);
    }

    expect(res.shippedOrder.status, res.shippedOrder.stderr).toBe(0);
    const shipped = z
      .object({
        failedCount: z.number(),
        promiseVal: z.number(),
        exitOk: z.boolean(),
      })
      .parse(JSON.parse(res.shippedOrder.stdout.trim()));
    expect(shipped).toEqual({ failedCount: 0, promiseVal: 7, exitOk: true });
  }, 60_000);

  it("runs hardenRuntime() under --throw-deprecation with zero stderr and locks globalThis[~effect/Fiber/currentFiber] non-configurable writable (I-1, I-7)", () => {
    const res = probeHardenRuntimeUnderThrowDeprecation();
    expect(res.status, res.stderr).toBe(0);
    expect(res.stderr).toBe("");
    const parsed = z
      .object({
        failedCount: z.number(),
        globalBindingsLocked: z.boolean(),
        currentFiberStatus: z.boolean(),
        currentFiberDesc: z.object({
          hasValue: z.boolean(),
          writable: z.boolean().nullable(),
          enumerable: z.boolean().nullable(),
          configurable: z.boolean().nullable(),
        }),
        redefineThrew: z.boolean(),
        redefineErrorName: z.string().nullable(),
        fiberRan: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    expect(parsed.globalBindingsLocked).toBe(true);
    expect(parsed.currentFiberStatus).toBe(true);
    expect(parsed.currentFiberDesc).toEqual({
      hasValue: true,
      writable: true,
      enumerable: false,
      configurable: false,
    });
    expect(parsed.redefineThrew).toBe(true);
    expect(parsed.redefineErrorName).toBe("TypeError");
    expect(parsed.fiberRan).toBe(true);
  }, 60_000);

  it("freezes all 12 Context.Reference object/array defaults, tames ClockImpl/MixedScheduler prototypes, and wraps Set defaults in read-only facades on both library and CLI paths (R16-3)", () => {
    const res = probeContextReferenceDefaultsHardened();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    expect(res.library.status, res.library.stderr).toBe(0);
    const lib = z
      .object({
        failedCount: z.number(),
        clockAssignAttempt: AttemptMsgSchema,
        spanAnnotationsAssignAttempt: AttemptMsgSchema,
        clockProtoWriteAttempt: AttemptMsgSchema,
        twelveDefaults: z.record(z.string(), z.boolean()),
        clockProtoFrozen: z.boolean(),
        schedulerProtoFrozen: z.boolean(),
        metricRegistryNonExtensible: z.boolean(),
        timeoutFired: z.boolean(),
        sleepRes: z.string(),
        fiberInterrupted: z.boolean(),
        loggersFacadeOk: z.boolean(),
        reportersFacadeOk: z.boolean(),
      })
      .parse(JSON.parse(res.library.stdout.trim()));

    // FIRST behavioural assertions: mutating Clock or spanAnnotations default throws TypeError
    expect(lib.clockAssignAttempt.threw).toBe(true);
    expect(lib.clockAssignAttempt.errorName).toBe("TypeError");
    expect(lib.spanAnnotationsAssignAttempt.threw).toBe(true);
    expect(lib.spanAnnotationsAssignAttempt.errorName).toBe("TypeError");
    expect(lib.clockProtoWriteAttempt.threw).toBe(true);
    expect(lib.clockProtoWriteAttempt.errorName).toBe("TypeError");

    expect(lib.failedCount).toBe(0);
    expect(Object.keys(lib.twelveDefaults).length).toBe(12);
    for (const [name, isFrozen] of Object.entries(lib.twelveDefaults)) {
      expect(isFrozen, `${name} default frozen`).toBe(true);
    }
    expect(lib.clockProtoFrozen).toBe(true);
    expect(lib.schedulerProtoFrozen).toBe(true);
    expect(lib.metricRegistryNonExtensible).toBe(true);
    expect(lib.timeoutFired).toBe(true);
    expect(lib.sleepRes).toBe("slept");
    expect(lib.fiberInterrupted).toBe(true);
    expect(lib.loggersFacadeOk).toBe(true);
    expect(lib.reportersFacadeOk).toBe(true);

    expect(res.cli.status, res.cli.stderr).toBe(0);
    const cli = z
      .object({
        failedCount: z.number(),
        preLoggersFrozen: z.boolean(),
        preLoggersHasRawSlot: z.boolean(),
        thunkMatchesCached: z.boolean(),
        borrowedSetAddCli: AttemptMsgSchema,
        containedOk: z.boolean(),
        restoredSame: z.boolean(),
      })
      .parse(JSON.parse(res.cli.stdout.trim()));

    expect(cli.failedCount).toBe(0);
    expect(cli.borrowedSetAddCli.threw).toBe(true);
    expect(cli.borrowedSetAddCli.errorName).toBe("TypeError");
    expect(cli.preLoggersFrozen).toBe(true);
    expect(cli.preLoggersHasRawSlot).toBe(false);
    expect(cli.thunkMatchesCached).toBe(true);
    expect(cli.containedOk).toBe(true);
    expect(cli.restoredSame).toBe(true);
  }, 60_000);

  it("fails closed when a Context.Reference key or defaultValue is mutated prior to hardenRuntime() via import-time snapshot (I-3)", () => {
    const res = probeContextReferenceImportSnapshotTamper();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    for (const [name, sub, expectedSubstr] of [
      ["keyCollision", res.keyCollision, "Post-hardening Context.Reference verification failed:"],
      ["keyRenamed", res.keyRenamed, "does not match import-time baseline snapshot"],
      ["defaultValueSwapped", res.defaultValueSwapped, "swapped without authenticated CLI hook registration"],
    ] as const) {
      expect(sub.status, `${name} stderr: ${sub.stderr}`).toBe(0);
      const parsed = AttemptMsgSchema.parse(JSON.parse(sub.stdout.trim()));
      expect(parsed.threw, `${name} threw`).toBe(true);
      expect(parsed.errorName, `${name} errorName`).toBe("Error");
      expect(parsed.message, `${name} message`).toContain(expectedSubstr);
    }
  }, 60_000);

  it("freezes all EffectPkg module function singletons including Schema.* and .ast graphs and unifies zero-arity singleton enumeration (R16-2, I-4)", () => {
    const res = probeEffectModuleFunctionSingletonsHardened();
    expect(res.status, res.stderr).toBe(0);
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const parsed = z
      .object({
        failedCount: z.number(),
        discoveryFailureCount: z.number(),
        zeroArityCount: z.number(),
        missingZeroArityCount: z.number(),
        assignSchemaStringAst: AttemptMsgSchema,
        defineSchemaAstTag: AttemptMsgSchema,
        closurePokeSchemaString: AttemptMsgSchema,
        decodeForgedObjAttempt: AttemptMsgSchema,
        postPoisonStructRejectAttempt: AttemptMsgSchema,
        frozenFlags: z.record(z.string(), z.boolean()),
        legitimateOpsOk: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    // FIRST behavioural assertions: Schema.String and its .ast graph resist mutation and still reject non-strings
    expect(parsed.assignSchemaStringAst.threw, "Object.assign(Schema.String, { ast }) threw").toBe(
      true,
    );
    expect(parsed.assignSchemaStringAst.errorName).toBe("TypeError");
    expect(parsed.defineSchemaAstTag.threw, "Object.defineProperty(Schema.String.ast) threw").toBe(
      true,
    );
    expect(parsed.defineSchemaAstTag.errorName).toBe("TypeError");
    expect(
      parsed.closurePokeSchemaString.threw,
      "factory-returned closure poke(Schema.String) threw",
    ).toBe(true);
    expect(parsed.closurePokeSchemaString.errorName).toBe("TypeError");
    expect(
      parsed.decodeForgedObjAttempt.threw,
      "Schema.decodeUnknownSync(Schema.String)({ forged: true }) still throws after attempted poison",
    ).toBe(true);
    expect(
      parsed.postPoisonStructRejectAttempt.threw,
      "post-poison Schema.Struct still rejects non-string",
    ).toBe(true);

    expect(parsed.failedCount).toBe(0);
    expect(parsed.discoveryFailureCount).toBe(0);
    expect(parsed.zeroArityCount).toBeGreaterThanOrEqual(18);
    expect(parsed.missingZeroArityCount).toBe(0);
    for (const [label, isFrozen] of Object.entries(parsed.frozenFlags)) {
      expect(isFrozen, `${label} frozen`).toBe(true);
    }
    expect(parsed.legitimateOpsOk).toBe(true);
  }, 60_000);

  it("isolates leaf fence-constants and effect-containment modules from harden-intrinsics/cli-runtime and enforces one-shot registerCliContainmentHook (R16-10, I-5)", async () => {
    expect(await fenceProblems()).toEqual([]);
    expect(Object.isFrozen(DISCOVERY_EFFECT_NAMESPACE_NAMES)).toBe(true);
    const allowedEffectImports = ALLOWED_SRC_PACKAGE_IMPORTS.effect ?? [];
    expect(allowedEffectImports.length).toBeGreaterThan(0);
    for (const name of allowedEffectImports) {
      expect(DISCOVERY_EFFECT_NAMESPACE_NAMES).toContain(name);
    }

    // Structural source assertions
    expect(readRepoText("scripts/fence-policy.mjs")).not.toContain("harden-intrinsics");
    expect(readRepoText("scripts/fence-invariants.mjs")).not.toMatch(
      /from\s+["']\.\/harden-intrinsics\.mjs["']/,
    );
    expect(readRepoText("scripts/harden-intrinsics.mjs")).not.toContain("cli-runtime");

    // Runtime ESM register loader hook proof: importing fence-policy.mjs resolves neither harden-intrinsics.mjs nor effect
    const res = probeLeafModuleIsolationAndOneShotHookRegistration();
    expect(res.fencePolicyLoader.status, res.fencePolicyLoader.stderr).toBe(0);
    const loaderParsed = z
      .object({
        resolved: z.array(z.object({ specifier: z.string(), url: z.string() })),
      })
      .parse(JSON.parse(res.fencePolicyLoader.stdout.trim()));
    expect(loaderParsed.resolved.some((r) => r.url.includes("fence-constants.mjs"))).toBe(true);
    expect(
      loaderParsed.resolved.some(
        (r) => r.specifier.includes("harden-intrinsics") || r.url.includes("harden-intrinsics"),
      ),
    ).toBe(false);
    expect(
      loaderParsed.resolved.some(
        (r) =>
          r.specifier === "effect" ||
          r.specifier.startsWith("effect/") ||
          r.url.includes("/node_modules/effect/"),
      ),
    ).toBe(false);

    // Internalized CLI containment hook enforcement (no public registerCliContainmentHook)
    expect(res.noPublicRegister.status, res.noPublicRegister.stderr).toBe(0);
    const noPublicReg = z
      .object({ hasRegisterCliContainmentHook: z.boolean() })
      .parse(JSON.parse(res.noPublicRegister.stdout.trim()));
    expect(noPublicReg.hasRegisterCliContainmentHook).toBe(false);

    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    expect(res.postHardenInstall.status, res.postHardenInstall.stderr).toBe(0);
    const postHardenInst = AttemptMsgSchema.parse(JSON.parse(res.postHardenInstall.stdout.trim()));
    expect(postHardenInst.threw).toBe(true);
    expect(postHardenInst.errorName).toBe("Error");
    expect(postHardenInst.message).toContain(
      "CLI containment hook must be installed before hardenRuntime()",
    );
  }, 60_000);

  it("declares effect as peerDependencies >=4.1.4 <4.1.7 and fails closed on unsupportedVersion and duplicateInstance while allowing single-copy and unrelated dirs (R16-4)", () => {
    const pkg = z
      .object({
        dependencies: z.record(z.string(), z.string()),
        peerDependencies: z.record(z.string(), z.string()),
        devDependencies: z.record(z.string(), z.string()),
      })
      .parse(JSON.parse(readRepoText("package.json")));
    expect(pkg.dependencies["effect"]).toBeUndefined();
    expect(pkg.peerDependencies["effect"]).toBe(">=4.1.4 <4.1.7");
    expect(pkg.peerDependencies["effect"]).toBe(SUPPORTED_EFFECT_RANGE);
    expect(pkg.devDependencies["effect"]).toBe("4.1.4");

    const res = probeEffectPeerVersionAndDuplicateInstance();
    const CheckSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
    });

    expect(res.unsupportedVersion.status, res.unsupportedVersion.stderr).toBe(0);
    const unsupported = CheckSchema.parse(JSON.parse(res.unsupportedVersion.stdout.trim()));
    expect(unsupported.threw, "unsupported effect@4.2.0 throws").toBe(true);
    expect(unsupported.errorName).toBe("Error");
    expect(unsupported.message).toContain("ironcage/harden check failed (effect.unsupportedVersion)");
    expect(unsupported.message).toContain("installed effect@4.2.0");
    expect(unsupported.message).toContain(`outside supported peer range ${SUPPORTED_EFFECT_RANGE}`);
    expect(unsupported.message).toContain(`pin effect within "${SUPPORTED_EFFECT_RANGE}"`);
    expect(unsupported.message).toContain("docs/threat-model.md#upgrading-effect");

    expect(res.duplicateInstance.status, res.duplicateInstance.stderr).toBe(0);
    const duplicate = CheckSchema.parse(JSON.parse(res.duplicateInstance.stdout.trim()));
    expect(duplicate.threw, "duplicate effect instance throws").toBe(true);
    expect(duplicate.errorName).toBe("Error");
    expect(duplicate.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(duplicate.message).toContain("Post-hardening duplicate Effect instance detected");
    expect(duplicate.message).toContain("npm ls effect");

    expect(res.unrelatedDir.status, res.unrelatedDir.stderr).toBe(0);
    const unrelated = CheckSchema.parse(JSON.parse(res.unrelatedDir.stdout.trim()));
    expect(unrelated.threw).toBe(false);
    expect(unrelated.failed).toEqual([]);

    expect(res.repoSingleCopy.status, res.repoSingleCopy.stderr).toBe(0);
    const repoSingle = CheckSchema.parse(JSON.parse(res.repoSingleCopy.stdout.trim()));
    expect(repoSingle.threw).toBe(false);
    expect(repoSingle.failed).toEqual([]);

    expect(res.doctorUnrelated.status).toBe(2);
    expect(res.doctorUnrelated.stderr).not.toContain("runtime hardening check failed");
    expect(res.doctorUnrelated.stderr).not.toContain("effect.duplicateInstance");
    expect(res.doctorUnrelated.stderr).not.toContain("effect.unsupportedVersion");
  }, 60_000);

  it("includes installed/tested effect version and upgrade guidance in Context.Reference verification errors for hardenRuntime and bootstrap-harden CLI (R16-5a)", () => {
    const installedEffectVersion = z
      .object({ version: z.string() })
      .parse(JSON.parse(readRepoText("node_modules/effect/package.json"))).version;
    const res = probeContextRefActionableUpgradeError();
    expect(res.hardenRuntime.status, res.hardenRuntime.stderr).toBe(0);
    const parsed = z
      .object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
        message: z.string().nullable(),
      })
      .parse(JSON.parse(res.hardenRuntime.stdout.trim()));
    expect(parsed.threw).toBe(true);
    expect(parsed.errorName).toBe("Error");
    expect(parsed.message).toContain(
      "ironcage/harden check failed (Effect.spanAnnotations.~effect/Context/defaultValue): Post-hardening Context.Reference verification failed:",
    );
    expect(parsed.message).toContain(`installed effect@${installedEffectVersion}`);
    expect(parsed.message).toContain("tested effect@4.1.4");
    expect(parsed.message).toContain("docs/threat-model.md#upgrading-effect");

    expect(res.bootstrapHarden.status).toBe(1);
    expect(res.bootstrapHarden.stderr).toContain("ironcage: runtime hardening check failed (");
    expect(res.bootstrapHarden.stderr).toContain(`installed effect@${installedEffectVersion}`);
    expect(res.bootstrapHarden.stderr).toContain("tested effect@4.1.4");
    expect(res.bootstrapHarden.stderr).toContain("docs/threat-model.md#upgrading-effect");
  }, 60_000);

  it("derives isSupportedEffectVersion dynamically from the range string and exports SUPPORTED_EFFECT_RANGE (R17-1)", () => {
    expect(isSupportedEffectVersion("4.1.7", ">=4.1.4 <4.1.7")).toBe(false);
    expect(isSupportedEffectVersion("4.1.7", ">=4.1.4 <4.1.8")).toBe(true);
    expect(isSupportedEffectVersion("4.1.8", ">=4.1.4 <4.1.8")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4", ">=4.1.5 <4.1.7")).toBe(false);
    expect(isSupportedEffectVersion("4.1.5", ">=4.1.5 <4.1.7")).toBe(true);

    expect(SUPPORTED_EFFECT_RANGE).toBe(">=4.1.4 <4.1.7");

    // Default range (>=4.1.4 <4.1.7)
    expect(isSupportedEffectVersion("4.1.3")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4")).toBe(true);
    expect(isSupportedEffectVersion("4.1.5")).toBe(true);
    expect(isSupportedEffectVersion("4.1.6")).toBe(true);
    expect(isSupportedEffectVersion("4.1.6+build.1")).toBe(true);
    expect(isSupportedEffectVersion("4.1.7")).toBe(false);
    expect(isSupportedEffectVersion("4.2.0")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4-rc.1")).toBe(false);
    expect(isSupportedEffectVersion(null)).toBe(false);
    expect(isSupportedEffectVersion(414)).toBe(false);

    // Additional comparator forms and strict invalid-range rejection
    expect(isSupportedEffectVersion("4.1.6", "<=4.1.6 >4.1.3")).toBe(true);
    expect(isSupportedEffectVersion("4.1.3", "<=4.1.6 >4.1.3")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4", "=4.1.4 || 4.1.6")).toBe(true);
    expect(isSupportedEffectVersion("4.1.6", "=4.1.4 || 4.1.6")).toBe(true);
    expect(isSupportedEffectVersion("4.1.5", "=4.1.4 || 4.1.6")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4", "")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4", "   ")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4", ">=4.1.4 || invalid")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4", "^4.1.4")).toBe(false);
    expect(isSupportedEffectVersion("4.1.4", ">=4.1.4 || ")).toBe(false);
  });

  it("emits effect.unsupportedVersion only on fake 4.1.7/4.2.0 fixtures and accepts 4.1.6 fixture (R17-1, I-1)", () => {
    const NonThrowSchema = z.object({
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
      objectProtoFrozen: z.boolean(),
      zodConfigFrozen: z.boolean(),
    });
    const fixtures = probeEffectVersionRangeFixtures();

    for (const [ver, nonThrowRes, cliRes] of [
      ["4.1.7", fixtures.v417NonThrow, fixtures.v417Cli],
      ["4.2.0", fixtures.v420NonThrow, fixtures.v420Cli],
    ] as const) {
      expect(nonThrowRes.status, nonThrowRes.stderr).toBe(0);
      const parsed = NonThrowSchema.parse(JSON.parse(nonThrowRes.stdout.trim()));
      expect(parsed.objectProtoFrozen, `intrinsics hardened on ${ver}`).toBe(true);
      expect(parsed.zodConfigFrozen, `zod hardened on ${ver}`).toBe(true);
      expect(
        parsed.failed.map((f) => f.label),
        `effect@${ver} must emit effect.unsupportedVersion ONLY`,
      ).toEqual(["effect.unsupportedVersion"]);
      expect(parsed.failed[0]?.error).toContain(`installed effect@${ver}`);
      expect(parsed.failed[0]?.error).toContain(
        `is outside supported peer range ${SUPPORTED_EFFECT_RANGE}; pin effect within "${SUPPORTED_EFFECT_RANGE}" (tested against effect@4.1.4; see docs/threat-model.md#upgrading-effect)`,
      );

      expect(cliRes.status, `CLI must exit 1 on effect@${ver}`).toBe(1);
      expect(cliRes.stderr).toContain("effect.unsupportedVersion");
      expect(cliRes.stderr).toContain(`installed effect@${ver}`);
      expect(cliRes.stderr).toContain(`pin effect within "${SUPPORTED_EFFECT_RANGE}"`);
      expect(cliRes.stderr).not.toContain("Context.Reference");
      expect(cliRes.stderr).not.toContain("spanAnnotations");
    }

    // I-1: 4.1.6 fixture passes cleanly with failed: []
    expect(fixtures.v416NonThrow.status, fixtures.v416NonThrow.stderr).toBe(0);
    const v416 = NonThrowSchema.parse(JSON.parse(fixtures.v416NonThrow.stdout.trim()));
    expect(v416.objectProtoFrozen).toBe(true);
    expect(v416.zodConfigFrozen).toBe(true);
    expect(v416.failed).toEqual([]);
  }, 60_000);

  it("avoids cwd/argv[1] false positives on unloaded disk Effect copies and passes single-copy (R17-2)", () => {
    const res = probeEffectDuplicateNoFalsePositives();
    const CheckSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
    });

    // (1) cwd false positive: app + effect@4.1.4 in cA run from cB with unloaded node_modules/effect@4.1.4 on disk
    expect(res.cwdFalsePositiveHarden.status, res.cwdFalsePositiveHarden.stderr).toBe(0);
    const cwdHarden = CheckSchema.parse(JSON.parse(res.cwdFalsePositiveHarden.stdout.trim()));
    expect(cwdHarden.threw, "unloaded effect in cwd must not trigger duplicateInstance").toBe(
      false,
    );
    expect(cwdHarden.failed).toEqual([]);

    expect(res.cwdFalsePositiveCliHelp.status, res.cwdFalsePositiveCliHelp.stderr).toBe(0);
    expect(res.cwdFalsePositiveCliHelp.stderr).not.toContain("effect.duplicateInstance");

    // (4a) argv[1] external leg (green): entry script outside IRONCAGE_PACKAGE_ROOT with unloaded disk effect
    expect(res.argv1ExternalGreen.status, res.argv1ExternalGreen.stderr).toBe(0);
    const extGreen = CheckSchema.parse(JSON.parse(res.argv1ExternalGreen.stdout.trim()));
    expect(extGreen.threw, "external argv[1] with unloaded disk effect must pass").toBe(false);
    expect(extGreen.failed).toEqual([]);

    // (5) Single-copy case -> failed: []
    expect(res.singleCopyHarden.status, res.singleCopyHarden.stderr).toBe(0);
    const single = CheckSchema.parse(JSON.parse(res.singleCopyHarden.stdout.trim()));
    expect(single.threw).toBe(false);
    expect(single.failed).toEqual([]);
  }, 60_000);

  it("fails closed on loaded third-party nested, nested ironcage, and external argv[1] duplicate Effect copies via scriptParsed, require.cache, and load hooks (R17-2)", () => {
    const res = probeEffectDuplicateLoadedCopies();
    const CheckSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
    });

    // (2) Third-party nested copy: node_modules/pkg-x/node_modules/effect@4.1.4 loaded alongside root effect@4.1.4
    expect(res.thirdPartyNestedPreHarden.status, res.thirdPartyNestedPreHarden.stderr).toBe(0);
    const pkgXPreLines = res.thirdPartyNestedPreHarden.stdout.trim().split(/\r?\n/);
    const pkgXPre = CheckSchema.parse(JSON.parse(pkgXPreLines[pkgXPreLines.length - 1] ?? ""));
    expect(pkgXPre.threw, "third-party nested effect copy must fail closed").toBe(true);
    expect(pkgXPre.errorName).toBe("Error");
    expect(pkgXPre.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(pkgXPre.message).toContain(res.realPaths.pkgXRootEffectRealPath);
    expect(pkgXPre.message).toContain(res.realPaths.pkgXNestedEffectRealPath);
    expect(pkgXPre.message).toContain("(triggered by ");
    expect(pkgXPre.message).toContain("effect@4.1.4");
    expect(pkgXPre.message).toContain(
      "dedupe with 'npm ls effect', 'npm dedupe', or package.json overrides",
    );

    // (2b) Post-hardening lazy import blocked fail-closed by registerHooks.load before second copy executes
    expect(res.thirdPartyNestedPostHardenHook.status, res.thirdPartyNestedPostHardenHook.stderr).toBe(
      0,
    );
    expect(
      res.thirdPartyNestedPostHardenHook.stdout,
      "second Effect copy must not execute after hardeningCompleted",
    ).not.toContain("SECOND_EFFECT_EXECUTED");
    const pkgXPost = z
      .object({
        initialFailedCount: z.number(),
        threw: z.boolean(),
        errorName: z.string().nullable(),
        message: z.string().nullable(),
      })
      .parse(JSON.parse(res.thirdPartyNestedPostHardenHook.stdout.trim()));
    expect(pkgXPost.initialFailedCount).toBe(0);
    expect(pkgXPost.threw).toBe(true);
    expect(pkgXPost.errorName).toBe("Error");
    expect(pkgXPost.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(pkgXPost.message).toContain(res.realPaths.pkgXRootEffectRealPath);
    expect(pkgXPost.message).toContain(res.realPaths.pkgXNestedEffectRealPath);
    expect(pkgXPost.message).toContain("(triggered by ");

    // (2c) Pre-hardening CJS nested copy loaded via createRequire fails closed (isolated require.cache leg is verified separately in R18-2(c))
    expect(res.thirdPartyNestedCjsPreHarden.status, res.thirdPartyNestedCjsPreHarden.stderr).toBe(0);
    const pkgXCjs = CheckSchema.parse(JSON.parse(res.thirdPartyNestedCjsPreHarden.stdout.trim()));
    expect(pkgXCjs.threw, "pre-hardening CJS nested effect copy must fail closed").toBe(true);
    expect(pkgXCjs.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(pkgXCjs.message).toContain(res.realPaths.pkgXNestedEffectRealPath);

    // (3) Nested ironcage copy: consumer root effect@4.1.4 + node_modules/ironcage/node_modules/effect@4.1.4
    expect(res.nestedIroncageCopy.status, res.nestedIroncageCopy.stderr).toBe(0);
    const nested = CheckSchema.parse(JSON.parse(res.nestedIroncageCopy.stdout.trim()));
    expect(nested.threw, "nested ironcage effect copy must fail closed").toBe(true);
    expect(nested.errorName).toBe("Error");
    expect(nested.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(nested.message).toContain(res.realPaths.nestedIroncageEffectRealPath);
    expect(nested.message).toContain(res.realPaths.consumerEffectRealPath);
    expect(nested.message).toContain(
      "dedupe with 'npm ls effect', 'npm dedupe', or package.json overrides",
    );

    // (4b) argv[1] external leg (red): external entry loads second effect copy, omits dedupe hint for unrelated trees
    expect(res.argv1ExternalRed.status, res.argv1ExternalRed.stderr).toBe(0);
    const extRed = CheckSchema.parse(JSON.parse(res.argv1ExternalRed.stdout.trim()));
    expect(extRed.threw, "external argv[1] loading second effect copy must fail closed").toBe(true);
    expect(extRed.errorName).toBe("Error");
    expect(extRed.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(extRed.message).toContain(res.realPaths.repoEffectRealPath);
    expect(extRed.message).toContain(res.realPaths.extEffectRealPath);
    expect(extRed.message).not.toContain("npm ls effect");
    expect(extRed.message).not.toContain("npm dedupe");
  }, 90_000);

  it("deep-freezes >depth-12 Schema AST arrays/nodes without depth caps on library and bootstrap paths, fails closed on depth-14 discovery, and behaviourally freezes Pass-2 function singletons and nested graphs (R17-3, I-1)", () => {
    const res = probeDeepSingletonGraphHardened();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const BehaviouralSchema = z.object({
      failedCount: z.number(),
      splicePropSigs: AttemptMsgSchema,
      malformedDecode: AttemptMsgSchema,
      propSigsFrozen: z.boolean(),
      propSigsLength: z.number(),
      mutatePropSig0Name: AttemptMsgSchema,
      definePropSig0Name: AttemptMsgSchema,
      propSig0Frozen: z.boolean(),
      propSig0Name: z.string(),
      spliceIndexSigs: AttemptMsgSchema,
      pushIndexSigs: AttemptMsgSchema,
      indexSigsFrozen: z.boolean(),
      indexSigsLength: z.number(),
      legitimateOk: z.boolean(),
      targetCounts: z
        .object({
          total: z.number(),
          tamedProto: z.number(),
          value: z.number(),
          contextRef: z.number(),
        })
        .nullable(),
    });

    // (a) Pass-2 function-singleton behavioural freeze assertions under both hardenEffectPrimitives() and hardenRuntime() (I-1)
    const FnSingletonSchema = z.object({
      failedCount: z.number(),
      pipeAssign: AttemptMsgSchema,
      pipeDefine: AttemptMsgSchema,
      effectMapAssign: AttemptMsgSchema,
      effectMapDefine: AttemptMsgSchema,
      schemaDecodeAssign: AttemptMsgSchema,
      schemaDecodeDefine: AttemptMsgSchema,
      preGraphPush: AttemptMsgSchema,
      preGraphItemsLength: z.number(),
    });
    for (const [mode, childRes] of [
      ["hardenEffectPrimitives", res.fnSingletonsPrimitives],
      ["hardenRuntime", res.fnSingletonsRuntime],
    ] as const) {
      expect(childRes.status, `${mode}: ${childRes.stderr}`).toBe(0);
      const fnRes = FnSingletonSchema.parse(JSON.parse(childRes.stdout.trim()));
      expect(fnRes.failedCount, `${mode}: failedCount`).toBe(0);
      expect(fnRes.pipeAssign.threw, `${mode}: pipe.__injected = 1 must throw`).toBe(true);
      expect(fnRes.pipeAssign.errorName, `${mode}: pipeAssign errorName`).toBe("TypeError");
      expect(
        fnRes.pipeDefine.threw,
        `${mode}: Object.defineProperty(pipe, '__injected') must throw`,
      ).toBe(true);
      expect(fnRes.pipeDefine.errorName, `${mode}: pipeDefine errorName`).toBe("TypeError");
      expect(fnRes.effectMapAssign.threw, `${mode}: Effect.map.__injected = 1 must throw`).toBe(
        true,
      );
      expect(fnRes.effectMapAssign.errorName, `${mode}: effectMapAssign errorName`).toBe(
        "TypeError",
      );
      expect(
        fnRes.effectMapDefine.threw,
        `${mode}: Object.defineProperty(Effect.map, '__injected') must throw`,
      ).toBe(true);
      expect(fnRes.effectMapDefine.errorName, `${mode}: effectMapDefine errorName`).toBe(
        "TypeError",
      );
      expect(
        fnRes.schemaDecodeAssign.threw,
        `${mode}: Schema.decodeUnknownSync.__injected = 1 must throw`,
      ).toBe(true);
      expect(fnRes.schemaDecodeAssign.errorName, `${mode}: schemaDecodeAssign errorName`).toBe(
        "TypeError",
      );
      expect(
        fnRes.schemaDecodeDefine.threw,
        `${mode}: Object.defineProperty(Schema.decodeUnknownSync, '__injected') must throw`,
      ).toBe(true);
      expect(fnRes.schemaDecodeDefine.errorName, `${mode}: schemaDecodeDefine errorName`).toBe(
        "TypeError",
      );
      expect(
        fnRes.preGraphPush.threw,
        `${mode}: Array.prototype.push on pre-attached Effect.map.__r18PreGraph.items must throw`,
      ).toBe(true);
      expect(fnRes.preGraphPush.errorName, `${mode}: preGraphPush errorName`).toBe("TypeError");
      expect(
        fnRes.preGraphItemsLength,
        `${mode}: pre-attached graph items array length must stay 1`,
      ).toBe(1);
    }

    // (b) Behavioural assertions for both library and bootstrap-harden CLI paths
    for (const [mode, childRes] of [
      ["library", res.library],
      ["bootstrap", res.bootstrap],
    ] as const) {
      expect(childRes.status, `${mode}: ${childRes.stderr}`).toBe(0);
      const parsed = BehaviouralSchema.parse(JSON.parse(childRes.stdout.trim()));

      expect(
        parsed.malformedDecode.threw,
        `${mode}: malformed StandardSchemaV1FailureResult decode must be rejected after splice attempt`,
      ).toBe(true);
      expect(
        parsed.splicePropSigs.threw,
        `${mode}: splice on >depth-12 propertySignatures array must throw`,
      ).toBe(true);
      expect(parsed.splicePropSigs.errorName, `${mode}: splicePropSigs errorName`).toBe(
        "TypeError",
      );
      expect(parsed.propSigsFrozen, `${mode}: propertySignatures frozen`).toBe(true);
      expect(parsed.propSigsLength, `${mode}: propertySignatures length intact`).toBe(1);

      // Additional >depth-12 node #1: propertySignatures[0]
      expect(
        parsed.mutatePropSig0Name.threw,
        `${mode}: mutating propertySignatures[0].name must throw`,
      ).toBe(true);
      expect(parsed.mutatePropSig0Name.errorName).toBe("TypeError");
      expect(
        parsed.definePropSig0Name.threw,
        `${mode}: defineProperty on propertySignatures[0].name must throw`,
      ).toBe(true);
      expect(parsed.definePropSig0Name.errorName).toBe("TypeError");
      expect(parsed.propSig0Frozen, `${mode}: propertySignatures[0] frozen`).toBe(true);
      expect(parsed.propSig0Name, `${mode}: propertySignatures[0].name intact`).toBe("key");

      // Additional >depth-12 node #2: indexSignatures
      expect(
        parsed.spliceIndexSigs.threw,
        `${mode}: splice on >depth-12 indexSignatures array must throw`,
      ).toBe(true);
      expect(parsed.spliceIndexSigs.errorName).toBe("TypeError");
      expect(
        parsed.pushIndexSigs.threw,
        `${mode}: push on >depth-12 indexSignatures array must throw`,
      ).toBe(true);
      expect(parsed.pushIndexSigs.errorName).toBe("TypeError");
      expect(parsed.indexSigsFrozen, `${mode}: indexSignatures frozen`).toBe(true);
      expect(parsed.indexSigsLength, `${mode}: indexSignatures length intact`).toBe(0);

      // (b) Legitimate Schema usage after hardening
      expect(parsed.failedCount, `${mode}: failedCount`).toBe(0);
      expect(parsed.legitimateOk, `${mode}: legitimate Schema APIs work after hardening`).toBe(true);
      if (mode === "library") {
        expect(parsed.targetCounts).not.toBeNull();
        expect(parsed.targetCounts?.total).toBeGreaterThanOrEqual(8500);
      }
    }

    // (c) Discovery fails closed on a depth-14 extensible array with [singleton.valueGraphExtensible]
    expect(res.discoveryDepth14.status, res.discoveryDepth14.stderr).toBe(0);
    const disc = z
      .object({
        failed: z.array(z.object({ label: z.string(), error: z.string() })),
        leafStillExtensible: z.boolean(),
      })
      .parse(JSON.parse(res.discoveryDepth14.stdout.trim()));
    expect(disc.leafStillExtensible).toBe(true);
    const depth14Failure = disc.failed.find(
      (f) =>
        f.label.includes("__r17_3_depth14Chain") &&
        f.error.includes("[singleton.valueGraphExtensible]"),
    );
    expect(
      depth14Failure,
      `expected depth-14 discovery failure citing __r17_3_depth14Chain and [singleton.valueGraphExtensible], got: ${JSON.stringify(disc.failed)}`,
    ).toBeDefined();
    expect(depth14Failure?.label.endsWith(`.__r17_3_depth14Chain${".next".repeat(13)}`)).toBe(true);
  }, 90_000);

  it("deep-freezes Zod config/memoizer/constants and seals z.core.util Sets with guarded Set.prototype mutators (R17-4, I-4)", () => {
    const res = probeZodDeepFreezeAndSealedSets();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    expect(res.main.status, res.main.stderr).toBe(0);
    const parsed = z
      .object({
        setAddUnchangedAtImport: z.boolean(),
        setAddGuardedAfterHarden: z.boolean(),
        setProtoMeta: z.object({
          addName: z.string(),
          addLength: z.number(),
          deleteName: z.string(),
          deleteLength: z.number(),
          clearName: z.string(),
          clearLength: z.number(),
        }),
        failedCount: z.number(),
        assignMemoizerAlloc: AttemptMsgSchema,
        assignMemoizerGuard: AttemptMsgSchema,
        assignMemoizerAttach: AttemptMsgSchema,
        mutateAllowsEval: AttemptMsgSchema,
        allowsEvalValue: z.boolean(),
        directAddPrimitive: AttemptMsgSchema,
        borrowedAddPrimitive: AttemptMsgSchema,
        borrowedDeletePrimitive: AttemptMsgSchema,
        borrowedClearPrimitive: AttemptMsgSchema,
        borrowedAddPropKey: AttemptMsgSchema,
        borrowedDeletePropKey: AttemptMsgSchema,
        borrowedClearPropKey: AttemptMsgSchema,
        primitiveHasObject: z.boolean(),
        primitiveHasString: z.boolean(),
        propKeyHasObject: z.boolean(),
        propKeyHasString: z.boolean(),
        normalSetOk: z.boolean(),
        validParseSuccess: z.boolean(),
        invalidParseSuccess: z.boolean(),
        frozenConstants: z.record(z.string(), z.boolean()),
        allZodStatusTrue: z.boolean(),
        zodCounts: z.object({
          total: z.number(),
          ctor: z.number(),
          proto: z.number(),
          value: z.number(),
        }),
      })
      .parse(JSON.parse(res.main.stdout.trim()));

    // Behavioural assertions FIRST: memoizer assignment and Set.prototype borrowed mutators throw TypeError
    expect(
      parsed.assignMemoizerAlloc.threw,
      "assigning z.config().memoizer.alloc must throw after hardenRuntime()",
    ).toBe(true);
    expect(parsed.assignMemoizerAlloc.errorName).toBe("TypeError");
    expect(parsed.assignMemoizerGuard.threw).toBe(true);
    expect(parsed.assignMemoizerGuard.errorName).toBe("TypeError");
    expect(parsed.assignMemoizerAttach.threw).toBe(true);
    expect(parsed.assignMemoizerAttach.errorName).toBe("TypeError");
    expect(parsed.mutateAllowsEval.threw).toBe(true);
    expect(parsed.mutateAllowsEval.errorName).toBe("TypeError");
    expect(parsed.allowsEvalValue).toBe(false);

    for (const [label, attempt] of [
      ["z.core.util.primitiveTypes.add", parsed.directAddPrimitive],
      ["Set.prototype.add.call(primitiveTypes)", parsed.borrowedAddPrimitive],
      ["Set.prototype.delete.call(primitiveTypes)", parsed.borrowedDeletePrimitive],
      ["Set.prototype.clear.call(primitiveTypes)", parsed.borrowedClearPrimitive],
      ["Set.prototype.add.call(propertyKeyTypes)", parsed.borrowedAddPropKey],
      ["Set.prototype.delete.call(propertyKeyTypes)", parsed.borrowedDeletePropKey],
      ["Set.prototype.clear.call(propertyKeyTypes)", parsed.borrowedClearPropKey],
    ] as const) {
      expect(attempt.threw, `${label} threw`).toBe(true);
      expect(attempt.errorName, `${label} errorName`).toBe("TypeError");
      expect(attempt.message, `${label} message`).toContain("Cannot mutate hardened read-only Set");
    }

    expect(parsed.primitiveHasObject).toBe(false);
    expect(parsed.primitiveHasString).toBe(true);
    expect(parsed.propKeyHasObject).toBe(false);
    expect(parsed.propKeyHasString).toBe(true);

    // Guarded Set.prototype wrappers are NOT installed at module import time, preserve name/length, and keep normal Sets working
    expect(parsed.setAddUnchangedAtImport).toBe(true);
    expect(parsed.setAddGuardedAfterHarden).toBe(true);
    expect(parsed.setProtoMeta).toEqual({
      addName: "add",
      addLength: 1,
      deleteName: "delete",
      deleteLength: 1,
      clearName: "clear",
      clearLength: 0,
    });
    expect(parsed.normalSetOk).toBe(true);
    expect(parsed.validParseSuccess).toBe(true);
    expect(parsed.invalidParseSuccess).toBe(false);

    for (const [label, isFrozen] of Object.entries(parsed.frozenConstants)) {
      expect(isFrozen, `${label} frozen`).toBe(true);
    }
    expect(parsed.failedCount).toBe(0);
    expect(parsed.allZodStatusTrue).toBe(true);
    expect(parsed.zodCounts.total).toBeGreaterThanOrEqual(1700);
    expect(parsed.zodCounts.value).toBeGreaterThanOrEqual(1000);

    // Post-hardening Zod discovery fails closed on unfrozen objects and unsealed raw Sets
    expect(res.discovery.status, res.discovery.stderr).toBe(0);
    const disc = z
      .object({ failed: z.array(z.object({ label: z.string(), error: z.string() })) })
      .parse(JSON.parse(res.discovery.stdout.trim()));
    expect(
      disc.failed.some(
        (f) =>
          f.label.includes("__r17_4_unsealedSet") &&
          f.error.includes("unsealed mutable raw collection"),
      ),
      `expected discovery failure for __r17_4_unsealedSet, got: ${JSON.stringify(disc.failed)}`,
    ).toBe(true);
    expect(
      disc.failed.some(
        (f) =>
          f.label.includes("__r17_4_unfrozenObj") && f.error.includes("unhardened Zod value"),
      ),
      `expected discovery failure for __r17_4_unfrozenObj, got: ${JSON.stringify(disc.failed)}`,
    ).toBe(true);
  }, 60_000);

  it("internalizes CLI containment hook without public registerCliContainmentHook trust slot (R17-5)", () => {
    const res = probeInternalizedCliContainmentHook();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    expect(res.exportsCheck.status, res.exportsCheck.stderr).toBe(0);
    const exp = z
      .object({
        hasRegisterInPkg: z.boolean(),
        hasRegisterInFile: z.boolean(),
        unexportedThrew: z.boolean(),
        unexportedCode: z.string().nullable(),
      })
      .parse(JSON.parse(res.exportsCheck.stdout.trim()));
    expect(exp.hasRegisterInPkg, "ironcage/harden must not export registerCliContainmentHook").toBe(
      false,
    );
    expect(
      exp.hasRegisterInFile,
      "scripts/harden-intrinsics.mjs must not export registerCliContainmentHook",
    ).toBe(false);
    expect(exp.unexportedThrew).toBe(true);
    expect(exp.unexportedCode).toBe("ERR_PACKAGE_PATH_NOT_EXPORTED");

    expect(res.clockSpoof.status, res.clockSpoof.stderr).toBe(0);
    const spoof = AttemptMsgSchema.parse(JSON.parse(res.clockSpoof.stdout.trim()));
    expect(spoof.threw, "spoofed Clock.Clock accessor must fail closed").toBe(true);
    expect(spoof.errorName).toBe("Error");
    expect(spoof.message).toContain("Clock.Clock.~effect/Context/defaultValue");

    expect(res.postHardenInstall.status, res.postHardenInstall.stderr).toBe(0);
    const postInstall = AttemptMsgSchema.parse(JSON.parse(res.postHardenInstall.stdout.trim()));
    expect(postInstall.threw).toBe(true);
    expect(postInstall.errorName).toBe("Error");
    expect(postInstall.message).toContain(
      "CLI containment hook must be installed before hardenRuntime()",
    );

    expect(res.cliHelp.status, res.cliHelp.stderr).toBe(0);
    expect(res.cliDoctor.status, res.cliDoctor.stderr).toBe(2);
  }, 60_000);

  it("deep-freezes CLI_CONTAINMENT_LAYER, CONTAINED_CONFIG_PROVIDER, CONTAINED_LOGGER_LAYER, and silentConsole (R17-6)", () => {
    const res = probeDeepFrozenContainmentLayer();
    const AttemptMsgSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    expect(res.main.status, res.main.stderr).toBe(0);
    const parsed = z
      .object({
        failedCount: z.number(),
        sameAsContainedProvider: z.boolean(),
        poisonAttempt: AttemptMsgSchema,
        forgedIsFailure: z.boolean(),
        okVal: z.string(),
        frozenFlags: z.record(z.string(), z.boolean()),
        statusFlags: z.record(z.string(), z.boolean()),
        effectCounts: z.object({
          total: z.number(),
          tamedProto: z.number(),
          value: z.number(),
          contextRef: z.number(),
        }),
      })
      .parse(JSON.parse(res.main.stdout.trim()));

    expect(parsed.failedCount).toBe(0);
    expect(parsed.sameAsContainedProvider).toBe(true);
    expect(
      parsed.poisonAttempt.threw,
      "Object.assign on contained ConfigProvider must throw TypeError after hardenRuntime()",
    ).toBe(true);
    expect(parsed.poisonAttempt.errorName).toBe("TypeError");
    expect(
      parsed.forgedIsFailure,
      "Config.string('FORGED_KEY') must stay Failure after attempted containment poison",
    ).toBe(true);
    expect(parsed.okVal).toBe("ok-val");

    for (const [label, isFrozen] of Object.entries(parsed.frozenFlags)) {
      expect(isFrozen, `expected ${label} to be frozen`).toBe(true);
    }
    for (const [label, ok] of Object.entries(parsed.statusFlags)) {
      expect(ok, `expected inspectEffectFreezeStatus()['${label}'] to be true`).toBe(true);
    }
    expect(parsed.effectCounts.total).toBeGreaterThanOrEqual(8500);

    expect(res.discovery.status, res.discovery.stderr).toBe(0);
    const disc = z
      .object({ failed: z.array(z.object({ label: z.string(), error: z.string() })) })
      .parse(JSON.parse(res.discovery.stdout.trim()));
    expect(
      disc.failed.some(
        (f) =>
          f.label.includes("CONTAINED_CONFIG_PROVIDER.__r17_6_unfrozenChild") &&
          f.error.includes("unhardened singleton value"),
      ),
      `expected discovery failure for CONTAINED_CONFIG_PROVIDER.__r17_6_unfrozenChild, got: ${JSON.stringify(disc.failed)}`,
    ).toBe(true);
  }, 60_000);

  it("snapshots depth-1 platform globals while accepting pre-import consumer globals with cause-matched unlockedGlobals errors (R17-7, I-4)", () => {
    const res = probeDepth1PlatformUnlockedGlobalsAndEarlyConsumerGlobals();
    const EarlyAllowedSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failedCount: z.number(),
      unlockedGlobals: z.array(z.string()),
      stillUnfrozen: z.boolean(),
      stayedWritable: z.boolean(),
    });
    const RefusedSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      objectProtoExtensible: z.boolean(),
    });
    const PostAllowedSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failedCount: z.number(),
      unlockedGlobals: z.array(z.string()),
    });

    for (const [name, sub] of [
      ["EarlyConsumerConfig", res.earlyConsumerObj],
      ["earlyConsumerHelper", res.earlyConsumerFn],
    ] as const) {
      expect(sub.status, `${name} stderr: ${sub.stderr}`).toBe(0);
      const parsed = EarlyAllowedSchema.parse(JSON.parse(sub.stdout.trim()));
      expect(parsed.threw, `${name} must be accepted in unlockedGlobals (got: ${String(parsed.message)})`).toBe(false);
      expect(parsed.failedCount).toBe(0);
      expect(parsed.unlockedGlobals).toEqual([name]);
      expect(parsed.stillUnfrozen).toBe(true);
      expect(parsed.stayedWritable).toBe(true);
    }

    for (const aliasName of [
      "AliasGetBuiltin",
      "AliasBinding",
      "AliasBufAllocUnsafe",
      "AliasBufFrom",
      "AliasConsoleCtor",
      "AliasZodUtil",
    ]) {
      const sub = res.depth1Aliases[aliasName];
      expect(sub?.status, `${aliasName} stderr: ${sub?.stderr ?? ""}`).toBe(0);
      const parsed = RefusedSchema.parse(JSON.parse((sub?.stdout ?? "").trim()));
      expect(parsed.threw, `${aliasName} must be refused`).toBe(true);
      expect(parsed.errorName).toBe("TypeError");
      expect(parsed.message, `${aliasName} message`).toContain(
        `global '${aliasName}' aliases a locked platform or runtime global value (or own member)`,
      );
      expect(parsed.objectProtoExtensible, `${aliasName} fail-fast`).toBe(true);
    }

    expect(res.heuristicNative.status, res.heuristicNative.stderr).toBe(0);
    const heur = RefusedSchema.parse(JSON.parse(res.heuristicNative.stdout.trim()));
    expect(heur.threw).toBe(true);
    expect(heur.errorName).toBe("TypeError");
    expect(heur.message).toContain(
      "global 'MyRuntimeUrl' resolves to a native or WebIDL platform value",
    );
    expect(heur.objectProtoExtensible).toBe(true);

    expect(res.postImportPlain.status, res.postImportPlain.stderr).toBe(0);
    const postPlain = PostAllowedSchema.parse(JSON.parse(res.postImportPlain.stdout.trim()));
    expect(postPlain.threw).toBe(false);
    expect(postPlain.failedCount).toBe(0);
    expect(postPlain.unlockedGlobals).toEqual(["PostImportPlain"]);

    for (const eligible of [
      "fetch",
      "setTimeout",
      "clearTimeout",
      "setInterval",
      "clearInterval",
    ]) {
      const sub = res.eligibleHostGlobals[eligible];
      expect(sub?.status, `${eligible} stderr: ${sub?.stderr ?? ""}`).toBe(0);
      const parsed = PostAllowedSchema.parse(JSON.parse((sub?.stdout ?? "").trim()));
      expect(parsed.threw).toBe(false);
      expect(parsed.failedCount).toBe(0);
      expect(parsed.unlockedGlobals).toEqual([eligible]);
    }

    expect(res.throwDeprecation.status, res.throwDeprecation.stderr).toBe(0);
    expect(res.throwDeprecation.stderr).toBe("");
  }, 120_000);
});

describe("duplicate-Effect detection, bounded package.json walk, and CLI containment hardening (R18, R19)", () => {
  it("fails closed in assertRegisterHooksSupported, removes test-hook registry against vm spoof, and keeps reload closures isolated (R18-1, R20-8, A1)", () => {
    expect(() => {
      assertRegisterHooksSupported({});
    }).toThrow(Error);
    expect(() => {
      assertRegisterHooksSupported({});
    }).toThrow(/Node\.js >=22\.15\.0/);
    expect(() => {
      assertRegisterHooksSupported({});
    }).toThrow(/registerHooks/);

    let registerCalled = false;
    const stubMod = {
      registerHooks: (): unknown => {
        registerCalled = true;
        return null;
      },
    };
    expect(() => {
      assertRegisterHooksSupported(stubMod);
    }).not.toThrow();
    expect(registerCalled, "assertRegisterHooksSupported must not install any hook").toBe(false);

    const HookStateSchema = z.object({
      loadedModuleFileUrlsSize: z.number(),
      loadedModuleFileUrlsOverflowed: z.boolean(),
      dirToEffectPkgMetaCacheSize: z.number(),
    });
    const FailureSchema = z.object({ label: z.string(), error: z.string() });
    const probeRes = probeHardenIntrinsicsReloadR20();
    expect(probeRes.spoofAndReload.status, probeRes.spoofAndReload.stderr).toBe(0);
    const parsed = z
      .object({
        hasRegContainment: z.boolean(),
        hasRegHarden: z.boolean(),
        spoofResult: z.object({
          mutateCheck: z.string().nullable(),
          mutateInspect: z.string().nullable(),
        }),
        beforeState: HookStateSchema,
        beforeFrozen: z.boolean(),
        beforeDupes: z.array(FailureSchema),
        hardenFailedCount: z.number(),
        afterHarden1State: HookStateSchema,
        afterHarden2State: HookStateSchema,
        afterHarden2Frozen: z.boolean(),
        reloadDupes: z.array(FailureSchema),
      })
      .parse(JSON.parse(probeRes.spoofAndReload.stdout.trim()));

    expect(parsed.hasRegContainment).toBe(false);
    expect(parsed.hasRegHarden).toBe(false);
    expect(parsed.spoofResult).toEqual({ mutateCheck: "TypeError", mutateInspect: "TypeError" });
    expect(parsed.beforeFrozen).toBe(true);
    expect(parsed.beforeState.loadedModuleFileUrlsSize).toBeGreaterThan(0);
    expect(parsed.beforeState.dirToEffectPkgMetaCacheSize).toBeGreaterThanOrEqual(0);
    expect(parsed.beforeState.loadedModuleFileUrlsOverflowed).toBe(false);
    expect(parsed.beforeDupes.length).toBe(1);
    expect(parsed.beforeDupes[0]?.label).toBe("effect.duplicateInstance");
    expect(parsed.beforeDupes[0]?.error).not.toBe("FAKE");
    expect(parsed.hardenFailedCount).toBe(0);
    expect(parsed.afterHarden1State.loadedModuleFileUrlsSize).toBe(0);
    expect(parsed.afterHarden2Frozen).toBe(true);
    expect(parsed.afterHarden2State.loadedModuleFileUrlsSize).toBeGreaterThan(0);
    expect(parsed.reloadDupes.length).toBe(1);
    expect(parsed.reloadDupes[0]?.label).toBe("effect.duplicateInstance");
  }, 60_000);

  it("fails closed with effect.duplicateCheckUnavailable when --permission blocks node:inspector and passes/detects with --allow-inspector on Node 24+ (R18-2(a))", () => {
    const res = probeEffectDuplicateFailClosedInspector();
    const CheckSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
    });
    const remediation =
      "run without --permission, or pass --allow-inspector on Node 24+ (Node 22.x --permission restricts node:inspector with no allow flag)";

    // Single copy under --permission --allow-fs-read=* must fail closed
    expect(res.singleCopyDenied.status, res.singleCopyDenied.stderr).toBe(0);
    const singleDenied = CheckSchema.parse(JSON.parse(res.singleCopyDenied.stdout.trim()));
    expect(singleDenied.threw, "single copy must fail closed when inspector is denied").toBe(true);
    expect(singleDenied.errorName).toBe("Error");
    expect(singleDenied.message).toContain(
      "ironcage/harden check failed (effect.duplicateCheckUnavailable)",
    );
    expect(singleDenied.message).toContain("inspector");
    expect(singleDenied.message).toContain("ERR_ACCESS_DENIED");
    expect(singleDenied.message).toContain(remediation);

    // Nested copy loaded before ironcage/harden under --permission must fail closed
    expect(res.nestedCopyDenied.status, res.nestedCopyDenied.stderr).toBe(0);
    const nestedDenied = CheckSchema.parse(JSON.parse(res.nestedCopyDenied.stdout.trim()));
    expect(nestedDenied.threw, "nested copy must fail closed when inspector is denied").toBe(true);
    expect(nestedDenied.errorName).toBe("Error");
    expect(nestedDenied.message).toContain(
      "ironcage/harden check failed (effect.duplicateCheckUnavailable)",
    );
    expect(nestedDenied.message).toContain("inspector");
    expect(nestedDenied.message).toContain("ERR_ACCESS_DENIED");
    expect(nestedDenied.message).toContain(remediation);

    // CLI under --permission --allow-fs-read=* must exit non-zero with effect.duplicateCheckUnavailable
    expect(res.cliDenied.status, "CLI must exit non-zero when inspector is denied").toBe(1);
    expect(res.cliDenied.stderr).toContain("effect.duplicateCheckUnavailable");
    expect(res.cliDenied.stderr).toContain("inspector");
    expect(res.cliDenied.stderr).toContain(remediation);

    // Control without --permission passes
    expect(res.singleCopyNormal.status, res.singleCopyNormal.stderr).toBe(0);
    const singleNormal = CheckSchema.parse(JSON.parse(res.singleCopyNormal.stdout.trim()));
    expect(singleNormal.threw).toBe(false);
    expect(singleNormal.failed).toEqual([]);

    // On Node 24+ (whenever --allow-inspector is supported), verify --allow-inspector restores full detection
    if (res.supportsAllowInspector) {
      expect(res.singleCopyAllowInspector).not.toBeNull();
      expect(res.nestedCopyAllowInspector).not.toBeNull();
      const singleAllowRes = res.singleCopyAllowInspector;
      const nestedAllowRes = res.nestedCopyAllowInspector;
      if (singleAllowRes !== null && nestedAllowRes !== null) {
        expect(singleAllowRes.status, singleAllowRes.stderr).toBe(0);
        const singleAllow = CheckSchema.parse(JSON.parse(singleAllowRes.stdout.trim()));
        expect(singleAllow.threw).toBe(false);
        expect(singleAllow.failed).toEqual([]);

        expect(nestedAllowRes.status, nestedAllowRes.stderr).toBe(0);
        const nestedAllow = CheckSchema.parse(JSON.parse(nestedAllowRes.stdout.trim()));
        expect(nestedAllow.threw).toBe(true);
        expect(nestedAllow.errorName).toBe("Error");
        expect(nestedAllow.message).toContain(
          "ironcage/harden check failed (effect.duplicateInstance)",
        );
        expect(nestedAllow.message).toContain(res.realPaths.rootEffectRealPath);
        expect(nestedAllow.message).toContain(res.realPaths.nestedEffectRealPath);
      }
    }
  }, 150_000);

  it("detects renamed sub-package, nameless, no-package.json, and vendored effect copies pre- and post-hardening and bounds corrupt package.json failures (R18-2(b), R19-1, R19-2)", () => {
    const res = probeEffectDuplicateRenamedNamelessVendored();
    const PreSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
    });
    const PostSchema = z.object({
      initialFailedCount: z.number(),
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    const pkgJsonVariants = [
      [
        "subPkg (effect/dist/package.json)",
        res.subPkgPre,
        res.subPkgPost,
        res.realPaths.subEffectRealPath,
        res.realPaths.subEffectEntryRealPath,
      ],
      [
        "nameless (effect/package.json without name)",
        res.namelessPre,
        res.namelessPost,
        res.realPaths.namelessEffectRealPath,
        res.realPaths.namelessEffectEntryRealPath,
      ],
      [
        "nmVendored (node_modules/pkg-vendored/node_modules/effect)",
        res.nmVendoredPre,
        res.nmVendoredPost,
        res.realPaths.nmVendoredEffectRealPath,
        res.realPaths.nmVendoredEffectEntryRealPath,
      ],
      [
        "vendored (vendor/effect with Effect exports signature)",
        res.vendoredPre,
        res.vendoredPost,
        res.realPaths.vendoredEffectRealPath,
        res.realPaths.vendoredEffectEntryRealPath,
      ],
    ] as const;

    const variantParsed = pkgJsonVariants.map(
      ([label, preRes, postRes, expectedRealPath, expectedTriggerPath]) => {
        expect(preRes.status, `${label} pre stderr: ${preRes.stderr}`).toBe(0);
        const preLines = preRes.stdout.trim().split(/\r?\n/);
        const pre = PreSchema.parse(JSON.parse(preLines[preLines.length - 1] ?? ""));
        expect(postRes.status, `${label} post stderr: ${postRes.stderr}`).toBe(0);
        const postLines = postRes.stdout.trim().split(/\r?\n/);
        const post = PostSchema.parse(JSON.parse(postLines[postLines.length - 1] ?? ""));
        return {
          label,
          pre,
          post,
          postStdout: postRes.stdout,
          expectedRealPath,
          expectedTriggerPath,
        };
      },
    );

    expect(
      variantParsed.map((v) => ({
        label: v.label,
        preThrew: v.pre.threw,
        postThrew: v.post.threw,
        postBlockedExec: !v.postStdout.includes("SECOND_EFFECT_EXECUTED"),
      })),
      "all renamed/nameless/vendored variants must fail closed pre- and post-hardening",
    ).toEqual(
      pkgJsonVariants.map(([label]) => ({
        label,
        preThrew: true,
        postThrew: true,
        postBlockedExec: true,
      })),
    );

    for (const {
      label,
      pre,
      post,
      postStdout,
      expectedRealPath,
      expectedTriggerPath,
    } of variantParsed) {
      expect(pre.errorName).toBe("Error");
      expect(pre.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
      expect(pre.message).toContain(res.realPaths.rootEffectRealPath);
      expect(pre.message).toContain(expectedRealPath);
      expect(pre.message).toContain(`(triggered by ${expectedTriggerPath})`);

      expect(
        postStdout,
        `${label} post-hardening hook must block before second copy executes`,
      ).not.toContain("SECOND_EFFECT_EXECUTED");
      expect(post.initialFailedCount).toBe(0);
      expect(post.errorName).toBe("Error");
      expect(post.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
      expect(post.message).toContain(res.realPaths.rootEffectRealPath);
      expect(post.message).toContain(expectedRealPath);
      expect(post.message).toContain(`(triggered by ${expectedTriggerPath})`);
      if (label.startsWith("nmVendored") || label.startsWith("vendored")) {
        expect(pre.message).toContain("loaded vendored-effect@4.1.4 at ");
        expect(pre.message).not.toContain("loaded effect@4.1.4 at ");
        expect(post.message).toContain("loaded vendored-effect@4.1.4 at ");
        expect(post.message).not.toContain("loaded effect@4.1.4 at ");
      }
    }

    // Variant 2b: node_modules/pkg-nopkg/node_modules/effect/index.mjs with NO package.json at all
    const fabricatedNoPkgJsonPath = path.join(res.realPaths.noPkgEffectDirRealPath, "package.json");
    expect(res.noPkgPre.status, res.noPkgPre.stderr).toBe(0);
    const noPkgPreLines = res.noPkgPre.stdout.trim().split(/\r?\n/);
    const noPkgPre = PreSchema.parse(JSON.parse(noPkgPreLines[noPkgPreLines.length - 1] ?? ""));
    expect(noPkgPre.threw, "no-package.json nested effect copy must fail closed pre-hardening").toBe(
      true,
    );
    expect(noPkgPre.errorName).toBe("Error");
    expect(noPkgPre.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(noPkgPre.message).toContain(res.realPaths.rootEffectRealPath);
    expect(noPkgPre.message).toContain(
      `from ${res.realPaths.noPkgEffectDirRealPath} (no package.json; triggered by ${res.realPaths.noPkgEffectEntryRealPath})`,
    );
    expect(noPkgPre.message).not.toContain(fabricatedNoPkgJsonPath);

    expect(res.noPkgPost.status, res.noPkgPost.stderr).toBe(0);
    expect(res.noPkgPost.stdout).not.toContain("SECOND_EFFECT_EXECUTED");
    const noPkgPostLines = res.noPkgPost.stdout.trim().split(/\r?\n/);
    const noPkgPost = PostSchema.parse(JSON.parse(noPkgPostLines[noPkgPostLines.length - 1] ?? ""));
    expect(noPkgPost.initialFailedCount).toBe(0);
    expect(noPkgPost.threw, "no-package.json nested effect copy must fail closed post-hardening").toBe(
      true,
    );
    expect(noPkgPost.errorName).toBe("Error");
    expect(noPkgPost.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(noPkgPost.message).toContain(
      `from ${res.realPaths.noPkgEffectDirRealPath} (no package.json; triggered by ${res.realPaths.noPkgEffectEntryRealPath})`,
    );
    expect(noPkgPost.message).not.toContain(fabricatedNoPkgJsonPath);

    // In-range corrupt package.json fails closed with package.json leg + --allow-fs-read remediation (NOT --allow-inspector)
    expect(res.corruptInRangePre.status, res.corruptInRangePre.stderr).toBe(0);
    const corruptPre = PreSchema.parse(JSON.parse(res.corruptInRangePre.stdout.trim()));
    expect(corruptPre.threw, "in-range corrupt package.json pre-hardening must fail closed").toBe(
      true,
    );
    expect(corruptPre.message).toContain(
      "ironcage/harden check failed (effect.duplicateCheckUnavailable)",
    );
    expect(corruptPre.message).toContain("package.json leg failed");
    expect(corruptPre.message).toContain(res.realPaths.corruptInRangePkgRealPath);
    expect(corruptPre.message).toContain("--allow-fs-read");
    expect(corruptPre.message).not.toContain("--allow-inspector");

    expect(res.corruptInRangePost.status, res.corruptInRangePost.stderr).toBe(0);
    const corruptPost = PostSchema.parse(JSON.parse(res.corruptInRangePost.stdout.trim()));
    expect(corruptPost.initialFailedCount).toBe(0);
    expect(corruptPost.threw, "in-range corrupt package.json post-hardening must fail closed").toBe(
      true,
    );
    expect(corruptPost.message).toContain(
      "ironcage/harden check failed (effect.duplicateCheckUnavailable)",
    );
    expect(corruptPost.message).toContain("package.json leg failed");
    expect(corruptPost.message).toContain(res.realPaths.corruptInRangePkgRealPath);
    expect(corruptPost.message).toContain("--allow-fs-read");
    expect(corruptPost.message).not.toContain("--allow-inspector");

    // Above-project corrupt package.json above { "name": "child-ok" } stays GREEN pre- and post-hardening
    expect(res.corruptAboveProjectPre.status, res.corruptAboveProjectPre.stderr).toBe(0);
    const abovePre = PreSchema.parse(JSON.parse(res.corruptAboveProjectPre.stdout.trim()));
    expect(abovePre.threw, "above-project corrupt package.json must stay green pre-hardening").toBe(
      false,
    );
    expect(abovePre.failed).toEqual([]);

    expect(res.corruptAboveProjectPost.status, res.corruptAboveProjectPost.stderr).toBe(0);
    const abovePost = PostSchema.parse(JSON.parse(res.corruptAboveProjectPost.stdout.trim()));
    expect(abovePost.initialFailedCount).toBe(0);
    expect(abovePost.threw, "above-project corrupt package.json must stay green post-hardening").toBe(
      false,
    );

    // Control: single copy passes even with all unloaded variants on disk
    expect(res.singleControl.status, res.singleControl.stderr).toBe(0);
    const control = z
      .object({ failed: z.array(z.object({ label: z.string(), error: z.string() })) })
      .parse(JSON.parse(res.singleControl.stdout.trim()));
    expect(control.failed).toEqual([]);
  }, 180_000);

  it("does not false-positive on consumer directories or non-root dependency subdirs named effect (R19-1)", () => {
    const res = probeEffectDirectoryFalsePositivesR19();
    const AppSchema = z.object({
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
      helperOk: z.number(),
    });
    const DepSchema = z.object({
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
      preVal: z.string(),
      lateVal: z.string(),
    });

    const outcomes = [
      ["a1: consumer <tmp>/effect (no package.json)", res.consumerEffectDirNoPkg],
      ["a2: consumer <tmp>/effect (named package.json)", res.consumerEffectDirNamedPkg],
      ["b: dep node_modules/foo/lib/effect", res.depInternalLibEffectDir],
    ] as const;
    expect(
      outcomes.map(([label, r]) => ({ label, status: r.status })),
      "consumer effect dirs (a1, a2) and dependency internal lib/effect (b) must all exit 0 without false positives",
    ).toEqual(outcomes.map(([label]) => ({ label, status: 0 })));

    // (a1) Consumer app in <tmp>/a1/effect with NO package.json
    const noPkg = AppSchema.parse(JSON.parse(res.consumerEffectDirNoPkg.stdout.trim()));
    expect(noPkg.failed).toEqual([]);
    expect(noPkg.helperOk).toBe(42);

    // (a2) Consumer app in <tmp>/a2/effect with { "name": "my-effect-app", "type": "module" }
    const namedPkg = AppSchema.parse(JSON.parse(res.consumerEffectDirNamedPkg.stdout.trim()));
    expect(namedPkg.failed).toEqual([]);
    expect(namedPkg.helperOk).toBe(99);

    // (b) Dependency node_modules/foo with internal node_modules/foo/lib/effect/index.mjs pre- and post-hardening
    const dep = DepSchema.parse(JSON.parse(res.depInternalLibEffectDir.stdout.trim()));
    expect(dep.failed).toEqual([]);
    expect(dep.preVal).toBe("ok");
    expect(dep.lateVal).toBe("ok");
  }, 90_000);

  it("strips UTF-8 BOM, bounds package.json walks under least-privilege --allow-fs-read, and emits per-leg remediation (R19-2)", () => {
    const res = probeEffectDuplicateBomAndBoundedWalkR19();
    const GreenSchema = z.object({
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
    });
    const FailSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    // BOM case: consumer package.json saved with leading UTF-8 BOM passes cleanly
    expect(res.bomConsumer.status, `bomConsumer stderr: ${res.bomConsumer.stderr}`).toBe(0);
    const bom = GreenSchema.parse(JSON.parse(res.bomConsumer.stdout.trim()));
    expect(bom.failed).toEqual([]);

    // In-range corrupt package.json on all Nodes fails closed with package.json leg + SyntaxError + --allow-fs-read remediation
    expect(res.corruptInRange.status, res.corruptInRange.stderr).toBe(0);
    const corrupt = FailSchema.parse(JSON.parse(res.corruptInRange.stdout.trim()));
    expect(corrupt.threw).toBe(true);
    expect(corrupt.errorName).toBe("Error");
    expect(corrupt.message).toContain(
      "ironcage/harden check failed (effect.duplicateCheckUnavailable)",
    );
    expect(corrupt.message).toContain("package.json leg failed");
    expect(corrupt.message).toContain("SyntaxError");
    expect(corrupt.message).toContain(res.realPaths.corruptRangePkgRealPath);
    expect(corrupt.message).toContain(
      `; ensure ${res.realPaths.corruptRangePkgRealPath} is readable valid JSON, or under node --permission ensure --allow-fs-read covers ${res.realPaths.corruptRangePkgRealPath}`,
    );
    expect(corrupt.message).not.toContain("--allow-inspector");

    // On Node 24+ (--allow-inspector supported): verify least-privilege --allow-fs-read green & in-range denied package.json fail-closed
    if (res.supportsAllowInspector) {
      expect(res.node24LeastPrivilege).not.toBeNull();
      expect(res.node24InRangeDeniedPkg).not.toBeNull();
      const leastPrivRes = res.node24LeastPrivilege;
      const deniedRes = res.node24InRangeDeniedPkg;
      if (leastPrivRes !== null && deniedRes !== null) {
        expect(
          leastPrivRes.status,
          `node24LeastPrivilege stderr: ${leastPrivRes.stderr}`,
        ).toBe(0);
        const leastPriv = GreenSchema.parse(JSON.parse(leastPrivRes.stdout.trim()));
        expect(leastPriv.failed).toEqual([]);

        expect(
          deniedRes.status,
          `node24InRangeDeniedPkg stderr: ${deniedRes.stderr}`,
        ).toBe(0);
        const denied = FailSchema.parse(JSON.parse(deniedRes.stdout.trim()));
        expect(denied.threw).toBe(true);
        expect(denied.errorName).toBe("Error");
        expect(denied.message).toContain(
          "ironcage/harden check failed (effect.duplicateCheckUnavailable)",
        );
        expect(denied.message).toContain("package.json leg failed");
        expect(denied.message).toContain("ERR_ACCESS_DENIED");
        expect(denied.message).toContain(res.realPaths.deniedPkgRealPath);
        expect(denied.message).toContain(
          `; ensure ${res.realPaths.deniedPkgRealPath} is readable valid JSON, or under node --permission ensure --allow-fs-read covers ${res.realPaths.deniedPkgRealPath}`,
        );
        expect(denied.message).not.toContain("--allow-inspector");
      }
    }
  }, 120_000);

  it("verifies require.cache leg in isolation via checkEffectDuplicateInstancesForTest (R18-2(c))", () => {
    const res = probeEffectDuplicateIsolatedLegs();
    const LegSchema = z.object({
      isolatedFailures: z.array(z.object({ label: z.string(), error: z.string() })),
      emptyControlFailures: z.array(z.object({ label: z.string(), error: z.string() })),
    });

    expect(res.requireCacheIsolated.status, res.requireCacheIsolated.stderr).toBe(0);
    const parsed = LegSchema.parse(JSON.parse(res.requireCacheIsolated.stdout.trim()));
    expect(parsed.emptyControlFailures).toEqual([]);
    expect(parsed.isolatedFailures).toHaveLength(1);
    expect(parsed.isolatedFailures[0]?.label).toBe("effect.duplicateInstance");
    expect(parsed.isolatedFailures[0]?.error).toContain(res.realPaths.rootEffectRealPath);
    expect(parsed.isolatedFailures[0]?.error).toContain(res.realPaths.nestedEffectRealPath);
  }, 60_000);

  it("verifies loadedModuleFileUrls leg in isolation via checkEffectDuplicateInstancesForTest (R18-2(d))", () => {
    const res = probeEffectDuplicateIsolatedLegs();
    const LegSchema = z.object({
      isolatedFailures: z.array(z.object({ label: z.string(), error: z.string() })),
      emptyControlFailures: z.array(z.object({ label: z.string(), error: z.string() })),
    });

    expect(res.loadedUrlsIsolated.status, res.loadedUrlsIsolated.stderr).toBe(0);
    const parsed = LegSchema.parse(JSON.parse(res.loadedUrlsIsolated.stdout.trim()));
    expect(parsed.emptyControlFailures).toEqual([]);
    expect(parsed.isolatedFailures).toHaveLength(1);
    expect(parsed.isolatedFailures[0]?.label).toBe("effect.duplicateInstance");
    expect(parsed.isolatedFailures[0]?.error).toContain(res.realPaths.rootEffectRealPath);
    expect(parsed.isolatedFailures[0]?.error).toContain(res.realPaths.nestedEffectRealPath);
  }, 60_000);

  it("emits npm dedupe hint only for shared node_modules trees or workspaces ancestors, not plain ancestor package.json (R18-3(f))", () => {
    const res = probeEffectDuplicateWorkspaceDedupeHint();
    const HintSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });

    expect(res.plainAncestorPkg.status, res.plainAncestorPkg.stderr).toBe(0);
    const plain = HintSchema.parse(JSON.parse(res.plainAncestorPkg.stdout.trim()));
    expect(plain.threw).toBe(true);
    expect(plain.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(plain.message).not.toContain("npm ls effect");
    expect(plain.message).not.toContain("npm dedupe");

    expect(res.workspacesArrayAncestorPkg.status, res.workspacesArrayAncestorPkg.stderr).toBe(0);
    const wsArray = HintSchema.parse(JSON.parse(res.workspacesArrayAncestorPkg.stdout.trim()));
    expect(wsArray.threw).toBe(true);
    expect(wsArray.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(wsArray.message).toContain(
      "dedupe with 'npm ls effect', 'npm dedupe', or package.json overrides",
    );

    expect(res.workspacesObjectAncestorPkg.status, res.workspacesObjectAncestorPkg.stderr).toBe(0);
    const wsObj = HintSchema.parse(JSON.parse(res.workspacesObjectAncestorPkg.stdout.trim()));
    expect(wsObj.threw).toBe(true);
    expect(wsObj.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(wsObj.message).toContain(
      "dedupe with 'npm ls effect', 'npm dedupe', or package.json overrides",
    );

    expect(res.workspacesBomAncestorPkg.status, res.workspacesBomAncestorPkg.stderr).toBe(0);
    const wsBom = HintSchema.parse(JSON.parse(res.workspacesBomAncestorPkg.stdout.trim()));
    expect(wsBom.threw).toBe(true);
    expect(wsBom.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(wsBom.message).toContain(
      "dedupe with 'npm ls effect', 'npm dedupe', or package.json overrides",
    );
  }, 90_000);

  it("reconciles scripts/harden-intrinsics.d.mts runtime value exports 1-to-1 with scripts/harden-intrinsics.mjs and removes moved test seams (I-3, I-1)", () => {
    const runtimeKeys = Object.keys(hardenIntrinsicsModule).sort((a, b) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    const dtsText = readRepoText("scripts/harden-intrinsics.d.mts");
    const declaredKeys = Array.from(
      dtsText.matchAll(/^export\s+(?:const|function)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/gm),
      (m) => m[1] ?? "",
    ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    expect(declaredKeys).toEqual(runtimeKeys);
    expect(runtimeKeys).not.toContain("registerCliContainmentHook");
    expect(runtimeKeys).not.toContain("installEffectDuplicateLoadHook");
    expect(runtimeKeys).not.toContain("assertRegisterHooksSupported");
    expect(runtimeKeys).not.toContain("registerDuplicateCheckTestHooks");
    expect(runtimeKeys).toContain("checkEffectDuplicateInstancesForTest");
    expect(runtimeKeys).toContain("inspectDuplicateEffectHookStateForTest");
    const containmentKeys = Object.keys(effectContainmentModule);
    expect(containmentKeys).not.toContain("registerDuplicateCheckTestHooks");
    expect(containmentKeys).not.toContain("checkEffectDuplicateInstancesForTest");
    expect(containmentKeys).not.toContain("inspectDuplicateEffectHookStateForTest");
    expect(declaredKeys).toContain("SUPPORTED_EFFECT_RANGE");
    expect(declaredKeys).toContain("isSupportedEffectVersion");
    expect(declaredKeys).toContain("enumerateEffectZeroAritySingletons");
    expect(declaredKeys).toContain("hasRawCollectionInternalSlot");
    const lines = dtsText.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx] ?? "";
      const match = /^export\s+(?:const|function)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(line);
      if (match === null) {
        continue;
      }
      const prevLine = (lines[idx - 1] ?? "").trim();
      expect(
        prevLine.endsWith("*/"),
        `expected JSDoc comment immediately before export '${match[1] ?? ""}' in scripts/harden-intrinsics.d.mts`,
      ).toBe(true);
    }
  });

  it("issues one-shot CLI containment capability token, removes setActiveCliContainmentOverrides, and locks upgradeCliContainmentDefault post-hardening (R18-4)", () => {
    const res = probeCliContainmentCapabilityToken();
    expect(res.status, res.stderr).toBe(0);
    const AttemptSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const ParsedSchema = z.object({
      bootstrapFailedCount: z.number(),
      hasSetActiveExport: z.boolean(),
      typeofSetActive: z.string(),
      forgedApplied: z.boolean(),
      secondInstall: AttemptSchema,
      postHardenUpgrade: AttemptSchema,
      uncontainedSecretFailedClosed: z.boolean(),
      uncontainedSecretValue: z.string().nullable(),
      capturedLogs: z.array(z.string()),
      containedConsoleResult: z
        .object({
          consoleIsSilent: z.boolean(),
          configIsContained: z.boolean(),
        })
        .nullable(),
      containedConfigFailedClosed: z.boolean(),
      containedConfigValue: z.string().nullable(),
    });
    const parsed = ParsedSchema.parse(JSON.parse(res.stdout.trim()));
    expect(parsed.bootstrapFailedCount).toBe(0);
    expect(parsed.uncontainedSecretFailedClosed, "uncontained Config.string('SECRET') must fail closed without returning any forged value").toBe(true);
    expect(parsed.uncontainedSecretValue).toBeNull();
    expect(parsed.hasSetActiveExport).toBe(false);
    expect(parsed.typeofSetActive).toBe("undefined");
    expect(parsed.forgedApplied).toBe(false);
    expect(parsed.secondInstall.threw).toBe(true);
    expect(parsed.secondInstall.errorName).toBe("Error");
    expect(parsed.secondInstall.message).toBe(
      "ironcage: CLI containment capability has already been acquired",
    );
    expect(parsed.postHardenUpgrade.threw).toBe(true);
    expect(parsed.postHardenUpgrade.errorName).toBe("TypeError");
    expect(parsed.postHardenUpgrade.message).toBe(
      "ironcage: CLI containment defaults are locked after runtime hardening",
    );
    expect(parsed.capturedLogs).toEqual([]);
    expect(parsed.containedConsoleResult).toEqual({
      consoleIsSilent: true,
      configIsContained: true,
    });
    expect(parsed.containedConfigFailedClosed).toBe(true);
    expect(parsed.containedConfigValue).toBeNull();
  }, 60_000);

  it("keeps snapshot collections strictly closure-private with zero raw Set/Map exports pre- and post-hardening (R18-5)", () => {
    const res = probeClosurePrivateSnapshotCollections();
    const PhaseSchema = z.object({
      rawCollectionExports: z.array(z.string()),
      deletedSomething: z.array(z.string()),
      hasLegacySetExport: z.boolean(),
      hasLegacyMapExport: z.boolean(),
      snapshotFnType: z.string(),
      snapshotFnFrozen: z.boolean(),
      eligibleFnType: z.string(),
      eligibleFnFrozen: z.boolean(),
      bufferStillInSnapshot: z.boolean().nullable(),
      fetchStillEligible: z.boolean().nullable(),
      aliasRejected: z.boolean().nullable(),
      aliasErrorName: z.string().nullable(),
      aliasErrorMessage: z.string().nullable(),
    });

    expect(res.preHardening.status, res.preHardening.stderr).toBe(0);
    const pre = PhaseSchema.parse(JSON.parse(res.preHardening.stdout.trim()));
    expect(
      pre.bufferStillInSnapshot,
      "Set.prototype.delete.call must not delete Buffer from the closure-private snapshot",
    ).toBe(true);
    expect(
      pre.aliasRejected,
      "Buffer alias must still be rejected by unlockedGlobals after Set.prototype.delete attempts",
    ).toBe(true);
    expect(pre.aliasErrorName).toBe("TypeError");
    expect(pre.aliasErrorMessage).toBe(
      "ironcage/harden: global '__r18BufAlias' aliases a locked platform or runtime global value (or own member) and cannot be left unlocked",
    );
    expect(pre.rawCollectionExports).toEqual([]);
    expect(pre.deletedSomething).toEqual([]);
    expect(pre.hasLegacySetExport).toBe(false);
    expect(pre.hasLegacyMapExport).toBe(false);
    expect(pre.snapshotFnType).toBe("function");
    expect(pre.snapshotFnFrozen).toBe(true);
    expect(pre.eligibleFnType).toBe("function");
    expect(pre.eligibleFnFrozen).toBe(true);
    expect(pre.fetchStillEligible).toBe(true);

    expect(res.postHardening.status, res.postHardening.stderr).toBe(0);
    const post = PhaseSchema.parse(JSON.parse(res.postHardening.stdout.trim()));
    expect(post.rawCollectionExports).toEqual([]);
    expect(post.deletedSomething).toEqual([]);
    expect(post.hasLegacySetExport).toBe(false);
    expect(post.hasLegacyMapExport).toBe(false);
    expect(post.bufferStillInSnapshot).toBe(true);
    expect(post.fetchStillEligible).toBe(true);
  }, 60_000);

  it("rejects depth-2, accessor-backed, prototype-method, createRequire, and ESM/CJS node:* builtin aliases in unlockedGlobals under --throw-deprecation while accepting consumer controls (R18-6)", () => {
    const res = probeDeepUnlockedGlobalAliases();
    expect(res.aliases.status, res.aliases.stderr).toBe(0);
    const AliasEntrySchema = z.object({
      aliasName: z.string(),
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const AliasesSchema = z.object({
      warnings: z.array(z.string()),
      results: z.record(z.string(), AliasEntrySchema),
    });
    const parsedAliases = AliasesSchema.parse(JSON.parse(res.aliases.stdout.trim()));
    expect(parsedAliases.warnings).toEqual([]);
    const expectedLabels = [
      "process.stdout",
      "process.stderr",
      "process.stdin",
      "process.report",
      "process.report.getReport",
      "process.stdout.write",
      "process.chdir",
      "Buffer.prototype.write",
      "Buffer.prototype.writeUInt8",
      "Buffer.prototype.copy",
      "createRequire",
      "esm:node:fs",
      "esm:node:child_process",
      "esm:node:net",
      "esm:node:http",
      "esm:node:https",
      "esm:node:dns",
      "esm:node:inspector",
      "cjs:node:fs",
      "cjs:node:child_process",
      "cjs:node:net",
      "cjs:node:http",
      "cjs:node:https",
      "cjs:node:dns",
      "cjs:node:inspector",
      "myFetch",
    ];
    for (const label of expectedLabels) {
      const entry = parsedAliases.results[label];
      expect(entry, `missing probe entry for ${label}`).toBeDefined();
      expect(entry?.threw, `expected ${label} alias to be rejected`).toBe(true);
      expect(entry?.errorName, `expected TypeError for ${label}`).toBe("TypeError");
      expect(entry?.message, `expected documented alias error for ${label}`).toBe(
        `ironcage/harden: global '${entry?.aliasName ?? ""}' aliases a locked platform or runtime global value (or own member) and cannot be left unlocked`,
      );
    }

    expect(res.controls.status, res.controls.stderr).toBe(0);
    const ControlsSchema = z.object({
      warnings: z.array(z.string()),
      failedCount: z.number(),
      unlockedGlobals: z.array(z.string()),
      mutatedOk: z.boolean(),
    });
    const parsedControls = ControlsSchema.parse(JSON.parse(res.controls.stdout.trim()));
    expect(parsedControls.warnings).toEqual([]);
    expect(parsedControls.failedCount).toBe(0);
    expect(parsedControls.unlockedGlobals).toEqual([
      "__r18PreObj",
      "__r18PreFn",
      "__r18PreClass",
      "__r18PostObj",
      "__r18PostFn",
      "__r18PostClass",
      "fetch",
    ]);
    expect(parsedControls.mutatedOk).toBe(true);
  }, 60_000);

  it("verifies exact import-time Zod Set contents via bound Set.prototype.size/has and detects cross-realm vm poisoning (R18-3(c)(1))", () => {
    const res = probeZodSetContentsVerification();
    expect(res.postPoison.status, res.postPoison.stderr).toBe(0);
    const PostSchema = z.object({
      failedCount: z.number(),
      beforePrimitive: z.boolean(),
      beforePropertyKey: z.boolean(),
      afterPrimitivePoisonPrimitive: z.boolean(),
      afterPrimitivePoisonPropertyKey: z.boolean(),
      afterPropertyKeyPoisonPropertyKey: z.boolean(),
    });
    const post = PostSchema.parse(JSON.parse(res.postPoison.stdout.trim()));
    expect(post.failedCount).toBe(0);
    expect(post.beforePrimitive).toBe(true);
    expect(post.beforePropertyKey).toBe(true);
    expect(
      post.afterPrimitivePoisonPrimitive,
      "inspectZodFreezeStatus()['zod.core.util.primitiveTypes'] must flip to false after cross-realm Set.prototype.add poisoning",
    ).toBe(false);
    expect(post.afterPrimitivePoisonPropertyKey).toBe(true);
    expect(
      post.afterPropertyKeyPoisonPropertyKey,
      "inspectZodFreezeStatus()['zod.core.util.propertyKeyTypes'] must flip to false after cross-realm Set.prototype.add poisoning",
    ).toBe(false);

    expect(res.prePoison.status, res.prePoison.stderr).toBe(0);
    const PreSchema = z.object({
      threw: z.boolean(),
      errorName: z.string().nullable(),
      message: z.string().nullable(),
    });
    const pre = PreSchema.parse(JSON.parse(res.prePoison.stdout.trim()));
    expect(
      pre.threw,
      "hardenRuntime() must fail closed when z.core.util.primitiveTypes is poisoned before hardening",
    ).toBe(true);
    expect(pre.errorName).toBe("Error");
    expect(pre.message).toContain("zod.core.util.primitiveTypes");
  }, 60_000);

  it("clears non-empty pre-hardening loadedModuleFileUrls, caps pre-hardening URLs at 4,096, and bounds dirToEffectPkgMetaCache (R19-3, R20-6, I-1)", () => {
    const res = probeEffectDuplicateHookMemoryBoundedR19();
    expect(res.main.status, res.main.stderr).toBe(0);
    const HookStateSchema = z.object({
      loadedModuleFileUrlsSize: z.number(),
      loadedModuleFileUrlsOverflowed: z.boolean(),
      dirToEffectPkgMetaCacheSize: z.number(),
    });
    const ParsedSchema = z.object({
      failedCount: z.number(),
      preSum: z.number(),
      bustSum: z.number(),
      subdirSum: z.number(),
      beforeHarden: HookStateSchema,
      afterHarden: HookStateSchema,
      afterBust1: HookStateSchema,
      afterBust64: HookStateSchema,
      afterSubdirs: HookStateSchema,
    });
    const parsed = ParsedSchema.parse(JSON.parse(res.main.stdout.trim()));
    expect(parsed.failedCount).toBe(0);
    expect(parsed.preSum).toBe(5);
    expect(parsed.bustSum).toBe(64);
    expect(parsed.subdirSum).toBe((270 * 269) / 2);

    // Non-vacuous pre-hardening check (kills Mutant N): >= 5 URLs recorded before hardenRuntime(), then cleared to 0
    expect(parsed.beforeHarden.loadedModuleFileUrlsSize).toBeGreaterThanOrEqual(5);
    expect(parsed.beforeHarden.loadedModuleFileUrlsOverflowed).toBe(false);

    // After hardening + 64 ?bust=<i> imports + 270 subdir imports, loadedModuleFileUrlsSize stays 0
    // and both collections are cleared on hardening completion
    expect(
      {
        afterHardenLoaded: parsed.afterHarden.loadedModuleFileUrlsSize,
        afterHardenOverflowed: parsed.afterHarden.loadedModuleFileUrlsOverflowed,
        afterHardenCache: parsed.afterHarden.dirToEffectPkgMetaCacheSize,
        afterBust64Loaded: parsed.afterBust64.loadedModuleFileUrlsSize,
        afterSubdirsLoaded: parsed.afterSubdirs.loadedModuleFileUrlsSize,
      },
      "loadedModuleFileUrls must clear on hardenRuntime() and stay 0 across post-hardening dynamic imports",
    ).toEqual({
      afterHardenLoaded: 0,
      afterHardenOverflowed: false,
      afterHardenCache: 0,
      afterBust64Loaded: 0,
      afterSubdirsLoaded: 0,
    });

    // After 64 unique ?bust=<i> query-string dynamic imports of the same file, cache stays constant after the first import
    expect(parsed.afterBust64.dirToEffectPkgMetaCacheSize).toBe(
      parsed.afterBust1.dirToEffectPkgMetaCacheSize,
    );
    expect(parsed.afterBust64.dirToEffectPkgMetaCacheSize).toBeLessThanOrEqual(32);

    // After 270 unique subdirectory dynamic imports, dirToEffectPkgMetaCacheSize is capped at <= 256
    expect(parsed.afterSubdirs.dirToEffectPkgMetaCacheSize).toBeGreaterThan(10);
    expect(parsed.afterSubdirs.dirToEffectPkgMetaCacheSize).toBeLessThanOrEqual(256);

    // R20-6 cap: 4,110 pre-hardening imports without hardenRuntime() cap loadedModuleFileUrls at 4,096 and set overflow flag
    expect(res.cap.status, res.cap.stderr).toBe(0);
    const capState = HookStateSchema.parse(JSON.parse(res.cap.stdout.trim()));
    expect(capState.loadedModuleFileUrlsSize).toBe(4096);
    expect(capState.loadedModuleFileUrlsOverflowed).toBe(true);
  }, 120_000);

  const R20PreSchema = z.object({
    threw: z.boolean(),
    message: z.string().nullable(),
    failed: z.array(z.object({ label: z.string(), error: z.string() })),
  });
  const R20PostSchema = z.object({
    initialFailed: z.number(),
    threw: z.boolean(),
    message: z.string().nullable(),
  });
  const parseLastJson = (stdout: string): unknown => {
    const lines = stdout.trim().split(/\r?\n/);
    return JSON.parse(lines[lines.length - 1] ?? "");
  };
  type R20RunResult = { status: number; stdout: string; stderr: string };
  const expectR20Duplicate = (
    label: string,
    pair: { pre: R20RunResult; post: R20RunResult } | undefined,
    expectedPkgLabel?: string,
  ): void => {
    expect(pair, `${label} result missing`).toBeDefined();
    if (pair === undefined) return;
    expect(pair.pre.status, `${label} pre stderr: ${pair.pre.stderr}`).toBe(0);
    const pre = R20PreSchema.parse(parseLastJson(pair.pre.stdout));
    expect(pre.threw, `${label} pre must fail closed`).toBe(true);
    expect(pre.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    expect(pair.post.status, `${label} post stderr: ${pair.post.stderr}`).toBe(0);
    expect(pair.post.stdout, `${label} post must block before exec`).not.toContain(
      "SECOND_EFFECT_EXECUTED",
    );
    const post = R20PostSchema.parse(parseLastJson(pair.post.stdout));
    expect(post.initialFailed).toBe(0);
    expect(post.threw, `${label} post must fail closed`).toBe(true);
    expect(post.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    if (expectedPkgLabel !== undefined) {
      expect(pre.message).toContain(`loaded ${expectedPkgLabel} at `);
      expect(pre.message).not.toContain("loaded effect@4.1.4 at ");
      expect(post.message).toContain(`loaded ${expectedPkgLabel} at `);
      expect(post.message).not.toContain("loaded effect@4.1.4 at ");
    }
  };
  const expectR20Green = (
    label: string,
    pair: { pre: R20RunResult; post: R20RunResult } | undefined,
  ): void => {
    expect(pair, `${label} result missing`).toBeDefined();
    if (pair === undefined) return;
    expect(pair.pre.status, `${label} pre stderr: ${pair.pre.stderr}`).toBe(0);
    const pre = R20PreSchema.parse(parseLastJson(pair.pre.stdout));
    expect(pre.threw, `${label} pre must stay green: ${String(pre.message)}`).toBe(false);
    expect(pre.failed).toEqual([]);
    expect(pair.post.status, `${label} post stderr: ${pair.post.stderr}`).toBe(0);
    const post = R20PostSchema.parse(parseLastJson(pair.post.stdout));
    expect(post.initialFailed).toBe(0);
    expect(post.threw, `${label} post must stay green: ${String(post.message)}`).toBe(false);
  };

  it("walks unbroken past planted dist/package.json at vendor, evil/vendor, and evil/nm/fx (R20-1)", () => {
    const res = probeEffectDuplicateR20("r20-1");
    expectR20Duplicate("R20-1 vendor/effect", res.r20_1_vendorEffect);
    expectR20Duplicate("R20-1 nm/evil/vendor/effect", res.r20_1_nmEvilVendor);
    expectR20Duplicate("R20-1 nm/evil/nm/fx", res.r20_1_nmEvilNmFx);
  }, 120_000);

  it("enforces per-rule name/repository matching, realpath fallback, node_modules boundary, and BOM effect/package.json (R20-2)", () => {
    const res = probeEffectDuplicateR20("r20-2");
    expectR20Duplicate("R20-2 alias (Mutant D)", res.r20_2_aliasMutantD);
    expectR20Duplicate(
      "R20-2 repo signature (Mutant A + R20-5)",
      res.r20_2_repoMutantA,
      "fx-repo@4.1.4",
    );
    expectR20Green("R20-2 same junction control", res.r20_2_sameJunctionGreen);
    expectR20Duplicate("R20-2 store junction (Mutant E)", res.r20_2_storeJunctionMutantE);
    expectR20Green(
      "R20-2 outer effect above node_modules (Mutant F)",
      res.r20_2_outerEffectMutantF,
    );
    expect(res.r20_2_bomEffectMutantQ).toBeDefined();
    if (res.r20_2_bomEffectMutantQ !== undefined) {
      expect(res.r20_2_bomEffectMutantQ.status, res.r20_2_bomEffectMutantQ.stderr).toBe(0);
      expect(
        z
          .object({ failed: z.array(z.unknown()) })
          .parse(parseLastJson(res.r20_2_bomEffectMutantQ.stdout)).failed,
        "BOM effect/package.json must resolve cleanly (Mutant Q)",
      ).toEqual([]);
    }
  }, 150_000);

  it("skips parent package.json errors above nameless and no-package.json boundaries while failing closed in-range (R20-3)", () => {
    const res = probeEffectDuplicateR20("r20-3");
    for (const [label, r] of [
      ["R20-3 nameless malformed parent", res.r20_3_namelessMalformedParent],
      ["R20-3 no-pkg malformed parent", res.r20_3_noPkgMalformedParent],
      ["R20-3 named malformed parent", res.r20_3_namedMalformedParent],
    ] as const) {
      expect(r, `${label} missing`).toBeDefined();
      if (r !== undefined) {
        expect(r.status, `${label} stderr: ${r.stderr}`).toBe(0);
        const parsed = R20PreSchema.parse(parseLastJson(r.stdout));
        expect(parsed.threw, `${label} must stay green: ${String(parsed.message)}`).toBe(false);
        expect(parsed.failed).toEqual([]);
      }
    }
    expect(res.r20_3_inRangeCorrupt).toBeDefined();
    if (res.r20_3_inRangeCorrupt !== undefined) {
      expect(res.r20_3_inRangeCorrupt.status, res.r20_3_inRangeCorrupt.stderr).toBe(0);
      const inRange = R20PreSchema.parse(parseLastJson(res.r20_3_inRangeCorrupt.stdout));
      expect(inRange.threw, "in-range corrupt <app>/package.json must fail closed").toBe(true);
      expect(inRange.message).toContain("effect.duplicateCheckUnavailable");
      expect(inRange.message).toContain("package.json leg failed");
    }
    if (res.supportsAllowInspector) {
      for (const [label, r] of [
        ["R20-3 Node 24 --permission nameless", res.r20_3_permNameless],
        ["R20-3 Node 24 --permission no-pkg", res.r20_3_permNoPkg],
      ] as const) {
        expect(r, `${label} must run on Node 24+`).toBeTruthy();
        if (r !== null && r !== undefined) {
          expect(r.status, `${label} stderr: ${r.stderr}`).toBe(0);
          const parsed = R20PreSchema.parse(parseLastJson(r.stdout));
          expect(parsed.threw, `${label} must stay green: ${String(parsed.message)}`).toBe(false);
          expect(parsed.failed).toEqual([]);
        }
      }
    }
  }, 120_000);

  it("requires dist/Effect.js for non-effect signature matches so my-tool and my-dep stay green (R20-5)", () => {
    const res = probeEffectDuplicateR20("r20-5");
    expectR20Green("R20-5 my-tool & my-dep", res.r20_5_myToolAndMyDep);
  }, 90_000);

  it("requires dist/Effect.js for rule (ii) name=effect outside node_modules/effect (A2)", () => {
    const res = probeEffectDuplicateR20("a2");
    expectR20Green("A2 nested app without dist/Effect.js", res.a2_nestedAppGreen);
    expectR20Duplicate("A2 ancestor name=effect with dist/Effect.js", res.a2_ancestorWithDistDup);
  }, 90_000);

  it("evaluates package.json on a node_modules directory before stopping walk (A3)", () => {
    const res = probeEffectDuplicateR20("a3");
    expectR20Duplicate("A3 fake/node_modules Effect root", res.a3_nodeModulesRootDup);
  }, 90_000);

  it("loads ironcage/harden cleanly under --frozen-intrinsics and pre-frozen Error (A4)", () => {
    const res = probeEffectDuplicateR20("a4");
    for (const [label, r] of [
      ["--frozen-intrinsics bare", res.a4_frozenIntrinsicsBare],
      ["--frozen-intrinsics file URL", res.a4_frozenIntrinsicsFileUrl],
      ["pre-frozen Error", res.a4_frozenError],
    ] as const) {
      expect(r, `${label} missing`).toBeDefined();
      if (r !== undefined) {
        expect(r.status, `${label} stderr: ${r.stderr}`).toBe(0);
        expect(r.stderr).not.toContain("TypeError");
        expect(z.object({ ok: z.boolean() }).parse(parseLastJson(r.stdout)).ok).toBe(true);
      }
    }
  }, 60_000);

  it("blocks Object.prototype pollution from bypassing duplicate-Effect detection or ForTest overrides (F1)", () => {
    const F1Schema = z.object({
      forTestEmpty: z.array(z.string()).nullable(),
      forTestInherited: z.array(z.string()).nullable(),
      threw: z.boolean(),
      message: z.string().nullable(),
      failed: z.array(z.object({ label: z.string(), error: z.string() })),
    });
    const res = probeEffectDuplicateR20("f1");
    for (const [label, r, checkForTest] of [
      ["F1 non-enumerable Object.prototype pollution", res.f1_nonEnumPollution, true],
      ["F1 enumerable Object.prototype pollution", res.f1_enumPollution, true],
      ["F1 clean control", res.f1_cleanControl, false],
    ] as const) {
      expect(r, `${label} missing`).toBeDefined();
      if (r !== undefined) {
        expect(r.status, `${label} stderr: ${r.stderr}`).toBe(0);
        const parsed = F1Schema.parse(parseLastJson(r.stdout));
        expect(parsed.threw, `${label} must throw effect.duplicateInstance`).toBe(true);
        expect(parsed.message).toContain("ironcage/harden check failed (effect.duplicateInstance)");
        if (checkForTest) {
          expect(parsed.forTestEmpty).toContain("effect.duplicateInstance");
          expect(parsed.forTestInherited).toContain("effect.duplicateInstance");
        }
      }
    }
  }, 90_000);

  it("isolates checkEffectDuplicateInstancesForTest directory cache so negative lookups cannot unblock later duplicate imports (F3(a))", () => {
    const res = probeEffectDuplicateR20("f3");
    expect(res.f3a_cacheIsolation).toBeDefined();
    if (res.f3a_cacheIsolation !== undefined) {
      expect(res.f3a_cacheIsolation.status, res.f3a_cacheIsolation.stderr).toBe(0);
      expect(res.f3a_cacheIsolation.stdout).not.toContain("SECOND_EFFECT_EXECUTED");
      const parsed = z
        .object({
          initialFailedCount: z.number(),
          afterHardenCacheSize: z.number(),
          forTestFailures: z.array(z.unknown()),
          afterForTestCacheSize: z.number(),
          importThrew: z.boolean(),
          importMessage: z.string().nullable(),
        })
        .parse(parseLastJson(res.f3a_cacheIsolation.stdout));
      expect(parsed.initialFailedCount).toBe(0);
      expect(parsed.afterHardenCacheSize).toBe(0);
      expect(parsed.forTestFailures).toEqual([]);
      expect(parsed.afterForTestCacheSize).toBe(0);
      expect(parsed.importThrew, "late duplicate import after ForTest negative lookup must throw").toBe(true);
      expect(parsed.importMessage).toContain("ironcage/harden check failed (effect.duplicateInstance)");
    }
  }, 150_000);

  it("requires dist/Effect.js to be a regular file (following symlinks) and ignores directories at dist/Effect.js (F3(b))", () => {
    const res = probeEffectDuplicateR20("f3");
    expectR20Green("F3(b) directory at dist/Effect.js", res.f3b_dirMarker);
    expectR20Duplicate("F3(b) real file at dist/Effect.js", res.f3b_fileMarker);
    expectR20Duplicate(
      `F3(b) symlinked dist/Effect.js (${String(res.f3b_symlinkMode)})`,
      res.f3b_symlinkMarker,
    );
    expect(["file-symlink", "win32-dist-junction"]).toContain(res.f3b_symlinkMode);
  }, 150_000);
});
