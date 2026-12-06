import path from "node:path";
import { Config, ConfigProvider, Console, Effect, Layer, Logger, Option } from "effect";
import { describe, expect, it } from "vitest";
import { runReviewCommand } from "../../scripts/cli-review.mjs";
import {
  CLI_CONTAINMENT_LAYER,
  runContainedPromise,
  silentConsole,
} from "../../scripts/cli-runtime.mjs";
import {
  SecretExec,
  SecretExecError,
  type SecretExecRequest,
} from "../../src/capabilities/secret-exec.js";
import {
  runFastGatePreflight,
  runGateCommand,
  type GateCliContext,
} from "../../scripts/cli-gate.mjs";
import { ReviewProvider } from "../../src/review/provider.js";
import {
  DecisionProvider,
  DecisionProviderError,
  DIFF_SEVERITY_QUESTION_ID,
  PROMPT_INJECTION_QUESTION_ID,
} from "../../src/decision/index.js";
import {
  AUTHOR_MODEL_ENV,
  DECISION_BASE_URL_ENV,
  DECISION_CREDENTIAL_ENV,
  REVIEW_MODEL_ENV,
} from "../../src/review/env-names.js";
import {
  captureConsoleDefaultCalls,
  captureHostConsoleCalls,
  deleteRefDefaultCacheEntry,
  hasRefDefaultCacheEntry,
  omitSecretExecLayer,
  runIroncage,
  withTempDir,
  withTempDirAsync,
  writeText,
} from "../review/cli-harness.mjs";

const defaultExecLayer = Layer.succeed(SecretExec, {
  run: () => Effect.fail(new SecretExecError({ code: "spawn-failed" })),
});

const invalidPrefixFixture = "sk-wrong-prefix-for-gemini-fixture";
const validPrefixFixture = "AQ.ironcage-decision-cli-fixture-12345";

const makeCtx = (
  overrides: Partial<GateCliContext>,
): { readonly ctx: GateCliContext; readonly out: string[]; readonly err: string[] } => {
  const out: string[] = [];
  const err: string[] = [];
  const defaultExecLayer = Layer.succeed(SecretExec, {
    run: () => Effect.fail(new SecretExecError({ code: "spawn-failed" })),
  });
  const ctx: GateCliContext = {
    mode: "env",
    platform: "linux",
    helperPath: "",
    decisionEnvSecret: validPrefixFixture,
    providerEnvSecret: "",
    reviewProvider: "openai",
    decisionBaseUrl: "",
    secretExecLayer: defaultExecLayer,
    isStdinTty: true,
    writeOut: (text) => out.push(text),
    writeErr: (text) => err.push(text),
    ...overrides,
  };
  return { ctx, out, err };
};

const makeSpyConsole = (sink: string[]): Console.Console => {
  const noop = (): void => {};
  const record = (...args: readonly unknown[]): void => {
    sink.push(args.map((a) => String(a)).join(" "));
  };
  return {
    assert: noop,
    clear: noop,
    count: noop,
    countReset: noop,
    debug: record,
    dir: noop,
    dirxml: noop,
    error: record,
    group: noop,
    groupCollapsed: noop,
    groupEnd: noop,
    info: record,
    log: record,
    table: noop,
    time: noop,
    timeEnd: noop,
    timeLog: noop,
    trace: noop,
    warn: record,
  };
};

describe("ironcage gate CLI subprocess", () => {
  it("exits 2 on missing --policy, invalid policy JSON, or whitespace-only input", () => {
    withTempDir((dir) => {
      const badPolicy = path.join(dir, "bad.json");
      const validPolicy = path.join(dir, "policy.json");
      const emptyInput = path.join(dir, "empty.txt");
      writeText(badPolicy, "{not-json");
      writeText(validPolicy, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(emptyInput, "   \n  ");

      expect(runIroncage(["gate"], { env: {} }).status).toBe(2);
      expect(runIroncage(["gate", "--policy", badPolicy, "--input", emptyInput], { env: {} }).status).toBe(2);
      const emptyRes = runIroncage(
        ["gate", "--policy", validPolicy, "--input", emptyInput, "--key-source", "env"],
        { env: { [DECISION_CREDENTIAL_ENV]: validPrefixFixture } },
      );
      expect(emptyRes.status).toBe(2);
      expect(emptyRes.stderr).toContain("must not be empty");
    });
  }, 60_000);

  it("exits 2 on missing credential, bad key prefix (redacted), insecure URL, and review author collision", () => {
    withTempDir((dir) => {
      const validPolicy = path.join(dir, "policy.json");
      const inputFile = path.join(dir, "input.txt");
      const diffFile = path.join(dir, "sample.diff");
      writeText(validPolicy, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(inputFile, "drop table users;");
      writeText(diffFile, "diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -0,0 +1 @@\n+export const x = 1;\n");

      const missingCred = runIroncage(
        ["gate", "--policy", validPolicy, "--input", inputFile, "--key-source", "env"],
        { env: {} },
      );
      expect(missingCred.status).toBe(2);
      expect(missingCred.stderr).toContain("decision credential is missing");

      const badFormat = runIroncage(
        ["gate", "--policy", validPolicy, "--input", inputFile, "--key-source", "env"],
        { env: { [DECISION_CREDENTIAL_ENV]: invalidPrefixFixture } },
      );
      expect(badFormat.status).toBe(2);
      expect(badFormat.stderr).toContain("unexpected-prefix");
      expect(badFormat.stderr).not.toContain(invalidPrefixFixture);

      const insecureUrl = runIroncage(
        ["gate", "--policy", validPolicy, "--input", inputFile, "--key-source", "env"],
        {
          env: {
            [DECISION_CREDENTIAL_ENV]: validPrefixFixture,
            [DECISION_BASE_URL_ENV]: "http://insecure.example.com/v1beta",
          },
        },
      );
      expect(insecureUrl.status).toBe(2);
      expect(insecureUrl.stderr).toContain("https");

      const collision = runIroncage(
        ["review", "--diff", diffFile, "--fast-gate", "--key-source", "env"],
        {
          env: {
            [REVIEW_MODEL_ENV]: "same-model",
            [AUTHOR_MODEL_ENV]: "same-model",
          },
        },
      );
      expect(collision.status).toBe(2);
      expect(collision.stderr).toContain("IndependenceError");
    });
  }, 90_000);
});

describe("runGateCommand and runFastGatePreflight mocked provider paths", () => {
  it("returns exit 0 allow, 1 deny, 3 escalate and supports gemini IRONCAGE_API_KEY fallback", async () => {
    await withTempDirAsync(async (dir) => {
      const policyPath = path.join(dir, "policy.json");
      const inputPath = path.join(dir, "input.txt");
      writeText(policyPath, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(inputPath, "normal input");

      const allowRun = makeCtx({
        decisionEnvSecret: "",
        providerEnvSecret: validPrefixFixture,
        reviewProvider: "gemini",
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({ answers: { safe: { type: "noul", noul: 0.02, confidence: 0.96 } } }),
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath }, allowRun.ctx)).toBe(0);
      expect(allowRun.out.join("")).toContain('"verdict": "allow"');

      const denyRun = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({ answers: { safe: { type: "noul", noul: 0.95, confidence: 0.95 } } }),
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath }, denyRun.ctx)).toBe(1);

      const escalateRun = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () => Effect.fail(new DecisionProviderError({ details: "429" })),
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath }, escalateRun.ctx)).toBe(3);

      const checklistFiles = [
        { name: "version.yaml", text: "version: 1\n" },
        { name: "r1.yaml", text: "id: r1\nenforcement: reviewer\ndescription: >\n  Check.\nexample: |\n  const x = 1;\n" },
      ];
      const diffText = "diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -0,0 +1 @@\n+export const x = 1;\n";
      const fastDeny = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({
              answers: {
                [PROMPT_INJECTION_QUESTION_ID]: { type: "noul", noul: 0.95, confidence: 0.97 },
                "rule:r1": { type: "noul", noul: 0.02, confidence: 0.95 },
                [DIFF_SEVERITY_QUESTION_ID]: { type: "score", score: 0.1, probabilities: { "0": 1 }, confidence: 0.95 },
              },
            }),
        }),
      });
      const preflight = await runFastGatePreflight(diffText, checklistFiles, "sess-1", fastDeny.ctx);
      expect(preflight.ok && preflight.decision.verdict).toBe("deny");

      const fastAllow = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () =>
            Effect.succeed({
              answers: {
                [PROMPT_INJECTION_QUESTION_ID]: { type: "noul", noul: 0.01, confidence: 0.98 },
                "rule:r1": { type: "noul", noul: 0.01, confidence: 0.98 },
                [DIFF_SEVERITY_QUESTION_ID]: { type: "score", score: 0.05, probabilities: { "0": 1 }, confidence: 0.98 },
              },
            }),
        }),
      });
      const allowPreflight = await runFastGatePreflight(diffText, checklistFiles, "sess-2", fastAllow.ctx);
      expect(allowPreflight.ok && allowPreflight.decision.verdict).toBe("allow");

      const fastEscalate = makeCtx({
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: () => Effect.fail(new DecisionProviderError({ details: "timeout" })),
        }),
      });
      const escPreflight = await runFastGatePreflight(diffText, checklistFiles, "sess-3", fastEscalate.ctx);
      expect(escPreflight.ok && escPreflight.decision.verdict).toBe("escalate");
    });
  });

  it("reads piped stdin, rejects TTY without --input, and forwards policy.model", async () => {
    await withTempDirAsync(async (dir) => {
      const policyPath = path.join(dir, "model-policy.json");
      writeText(
        policyPath,
        JSON.stringify({
          model: "gemini-decision-custom",
          checks: [{ id: "safe", instructions: "Unsafe?" }],
        }),
      );

      const ttyRun = makeCtx({ isStdinTty: true });
      expect(await runGateCommand({ policyPath, inputPath: null }, ttyRun.ctx)).toBe(2);
      expect(ttyRun.err.join("")).toContain("gate input is required");

      const noStreamRun = makeCtx({ isStdinTty: false });
      expect(await runGateCommand({ policyPath, inputPath: null }, noStreamRun.ctx)).toBe(2);
      expect(noStreamRun.err.join("")).toContain("gate input is required");

      const hugePolicyPath = path.join(dir, "huge-policy.json");
      writeText(hugePolicyPath, "a".repeat(260_000));
      const hugePolicyRun = makeCtx({ isStdinTty: false });
      expect(await runGateCommand({ policyPath: hugePolicyPath, inputPath: null }, hugePolicyRun.ctx)).toBe(2);
      expect(hugePolicyRun.err.join("")).toContain("too-large");

      async function* hugePiped(): AsyncIterable<string> {
        yield await Promise.resolve("b".repeat(2_000_001));
      }
      const hugeInputRun = makeCtx({ isStdinTty: false, stdinStream: hugePiped() });
      expect(await runGateCommand({ policyPath, inputPath: null }, hugeInputRun.ctx)).toBe(2);
      expect(hugeInputRun.err.join("")).toContain("exceeds 2000000 bytes");

      const seenModels: (string | undefined)[] = [];
      const seenInputs: string[] = [];
      async function* piped(): AsyncIterable<string> {
        yield await Promise.resolve("piped gate payload");
      }
      const pipedRun = makeCtx({
        isStdinTty: false,
        stdinStream: piped(),
        providerLayer: Layer.succeed(DecisionProvider, {
          id: "mock",
          decide: (req) => {
            seenModels.push(req.model);
            if (typeof req.input === "string") {
              seenInputs.push(req.input);
            }
            return Effect.succeed({
              answers: { safe: { type: "noul", noul: 0.01, confidence: 0.99 } },
            });
          },
        }),
      });
      expect(await runGateCommand({ policyPath, inputPath: null }, pipedRun.ctx)).toBe(0);
      expect(seenModels).toEqual(["gemini-decision-custom"]);
      expect(seenInputs).toEqual(["piped gate payload"]);
    });
  });

  it("fails closed when secretExecLayer is missing and plumbs validated systemRoot through runGateCommand", async () => {
    await withTempDirAsync(async (dir) => {
      const policyPath = path.join(dir, "policy.json");
      const inputPath = path.join(dir, "input.txt");
      writeText(policyPath, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(inputPath, "normal input");

      const missingLayerCtx = omitSecretExecLayer(makeCtx({}).ctx);
      const missingOut: string[] = [];
      const missingErr: string[] = [];
      const missingGate = await runGateCommand(
        { policyPath, inputPath },
        {
          ...missingLayerCtx,
          writeOut: (t) => missingOut.push(t),
          writeErr: (t) => missingErr.push(t),
        },
      );
      expect(missingGate).toBe(2);
      expect(missingErr.join("")).toContain("no SecretExec layer wired");

      const preflightMissing = await runFastGatePreflight("diff --git a/a b/a", [], "s-1", {
        ...missingLayerCtx,
      });
      expect(preflightMissing).toEqual({
        ok: false,
        details: "no SecretExec layer wired in GateCliContext",
      });

      const seenCommands: string[] = [];
      const makeWinCtx = (systemRoot: string, windir: string) =>
        makeCtx({
          mode: "keychain",
          platform: "win32",
          decisionEnvSecret: "",
          systemRoot,
          windir,
          secretExecLayer: Layer.succeed(SecretExec, {
            run: (req: SecretExecRequest) => {
              seenCommands.push(req.command);
              return Effect.succeed({ exitCode: 0, stdout: `${validPrefixFixture}\n` });
            },
          }),
          providerLayer: Layer.succeed(DecisionProvider, {
            id: "mock",
            decide: () =>
              Effect.succeed({ answers: { safe: { type: "noul", noul: 0.01, confidence: 0.99 } } }),
          }),
        });

      expect(await runGateCommand({ policyPath, inputPath }, makeWinCtx("C:\\WINNT", "c:\\winnt").ctx)).toBe(0);
      expect(await runGateCommand({ policyPath, inputPath }, makeWinCtx("D:\\Win", "D:\\Win").ctx)).toBe(0);
      expect(seenCommands).toEqual([
        "C:\\WINNT\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ]);
    });
  });

  it("isolates CLI Effect runs from process.env ConfigProvider and silences Effect.log/Console (R5-2)", async () => {
    await withTempDirAsync(async (dir) => {
      const policyPath = path.join(dir, "policy.json");
      const inputPath = path.join(dir, "input.txt");
      writeText(policyPath, JSON.stringify({ checks: [{ id: "safe", instructions: "Unsafe?" }] }));
      writeText(inputPath, "safe payload");
      const out: string[] = [];
      const err: string[] = [];
      let leakedPath: Option.Option<string> = Option.some("not-reset");

      const probeLayer = Layer.succeed(DecisionProvider, {
        id: "containment-probe",
        decide: () =>
          Effect.gen(function* () {
            leakedPath = yield* Config.String("PATH").pipe(Effect.option);
            yield* Effect.logInfo("R5_2_EFFECT_LOG_MARKER");
            yield* Console.log("R5_2_CONSOLE_MARKER");
            return { answers: { safe: { type: "noul", noul: 0.01, confidence: 0.99 } } };
          }),
      });

      const { result: status, calls } = await captureConsoleDefaultCalls(Console.Console, () =>
        runGateCommand(
          { policyPath, inputPath },
          {
            mode: "env",
            platform: "linux",
            helperPath: "",
            decisionEnvSecret: validPrefixFixture,
            providerEnvSecret: "",
            reviewProvider: "openai",
            decisionBaseUrl: "",
            secretExecLayer: defaultExecLayer,
            isStdinTty: true,
            writeOut: (text) => out.push(text),
            writeErr: (text) => err.push(text),
            providerLayer: probeLayer,
          },
        ),
      );
      expect(status).toBe(0);
      expect(Option.isNone(leakedPath)).toBe(true);
      expect(calls).toEqual([]);
      expect(err.join("")).toBe("");
      expect(out.join("")).toContain('"verdict": "allow"');
    });
  }, 60_000);

  it("silences nested Effect.runSync(Effect.logInfo(...)) inside runContainedPromise (R6-4)", async () => {
    const { result, calls } = await captureConsoleDefaultCalls(Console.Console, () =>
      runContainedPromise(
        Effect.sync(() => {
          Effect.runSync(Effect.logInfo("FAKE-TEST-KEY-000-NESTED-RUNSYNC"));
          return "contained";
        }),
      ),
    );
    expect(result).toBe("contained");
    expect(calls).toEqual([]);
  });

  it("isolates CLI review command execution inside runContainedPromiseExit (R6-7)", async () => {
    let leakedPath: Option.Option<string> = Option.some("not-reset");
    const out: string[] = [];
    const err: string[] = [];
    const probeReviewLayer = Layer.succeed(ReviewProvider, {
      id: "review-containment-probe",
      complete: () =>
        Effect.gen(function* () {
          leakedPath = yield* Config.String("PATH").pipe(Effect.option);
          yield* Effect.logInfo("R6_7_REVIEW_EFFECT_LOG");
          yield* Console.log("R6_7_REVIEW_CONSOLE_LOG");
          return JSON.stringify({ findings: [] });
        }),
    });

    const mockOpenAiSecret = ["sk", "ironcage-review-containment-fixture-1234567890"].join("-");
    const { result: status, calls } = await captureConsoleDefaultCalls(Console.Console, () =>
      runReviewCommand(
        {
          diffPath: null,
          checklistDir: "checklist",
          authorManifestPath: null,
          prMetadataPath: null,
          fastGate: false,
        },
        {
          packageRoot: path.resolve("."),
          mode: "env",
          platform: "linux",
          helperPath: "",
          providerEnvSecret: mockOpenAiSecret,
          reviewProvider: "openai",
          reviewBaseUrl: "",
          reviewerModel: "gpt-reviewer-probe",
          prBody: "",
          envAuthorModel: "claude-author-probe",
          envAuthorSession: "session-author-probe",
          secretExecLayer: defaultExecLayer,
          isStdinTty: true,
          diffText:
            "diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -0,0 +1 @@\n+export const x = 1;\n",
          writeOut: (text) => {
            out.push(text);
          },
          writeErr: (text) => {
            err.push(text);
          },
          reviewLayer: probeReviewLayer,
        },
      ),
    );
    expect(status).toBe(0);
    expect(Option.isNone(leakedPath)).toBe(true);
    expect(calls).toEqual([]);
    expect(out.join("")).toContain('"verdict": "pass"');
  });

  it("kills Logger.layer([]) and silentConsole mutants individually in containment layer (R6-7)", async () => {
    const spyLoggerCalls: string[] = [];
    const spyConsole = makeSpyConsole(spyLoggerCalls);

    const loggerCount = await runContainedPromise(
      Effect.gen(function* () {
        yield* Effect.logInfo("LOGGER_LAYER_PROBE").pipe(
          Effect.provideService(Console.Console, spyConsole),
        );
        const loggers = yield* Logger.CurrentLoggers;
        return loggers.size;
      }),
    );
    expect(loggerCount).toBe(0);
    expect(spyLoggerCalls).toEqual([]);

    // Mutant 2 killer: removing Layer.succeed(Console.Console, silentConsole) lets Console.log fall through to outer Console service
    const fallbackConsoleCalls: string[] = [];
    const fallbackSpyConsole = makeSpyConsole(fallbackConsoleCalls);
    await Effect.runPromise(
      Console.log("SILENT_CONSOLE_PROBE").pipe(
        Effect.provide(CLI_CONTAINMENT_LAYER),
        Effect.provideService(Console.Console, fallbackSpyConsole),
      ),
    );
    expect(fallbackConsoleCalls).toEqual([]);
  });

  it("overrides warmed Logger.CurrentLoggers default cache for nested Effect.runSync inside runContainedPromise (H2)", async () => {
    const warmedLoggers = Effect.runSync(Logger.CurrentLoggers);
    expect(warmedLoggers.size).toBeGreaterThan(0);

    const spyConsoleCalls: string[] = [];
    const spyConsole = makeSpyConsole(spyConsoleCalls);
    const nestedLoggers = await runContainedPromise(
      Effect.sync(() => {
        Effect.runSync(
          Effect.logInfo("H2_LOGGER_PROBE").pipe(
            Effect.provideService(Console.Console, spyConsole),
          ),
        );
        return Effect.runSync(Logger.CurrentLoggers);
      }),
    );
    expect(spyConsoleCalls).toEqual([]);
    expect(nestedLoggers.size).toBe(0);
  });

  it("overrides warmed Console.Console default cache for nested Effect.runSync inside runContainedPromise (H2)", async () => {
    Effect.runSync(Console.Console);

    const { calls: positiveControlCalls } = await captureHostConsoleCalls(() => {
      Effect.runSync(Console.log("H2_UNCONTAINED_POSITIVE_CONTROL"));
    });
    expect(positiveControlCalls).toEqual(["H2_UNCONTAINED_POSITIVE_CONTROL"]);

    const { calls } = await captureHostConsoleCalls(() =>
      runContainedPromise(
        Effect.sync(() => {
          Effect.runSync(Console.log("H2_CONSOLE_PROBE"));
        }),
      ),
    );
    expect(calls).toEqual([]);
  });

  it("overrides warmed ConfigProvider.ConfigProvider default cache for nested Effect.runSync inside runContainedPromise (H2)", async () => {
    const warmedPath = Effect.runSync(Config.String("PATH").pipe(Effect.option));
    expect(Option.isSome(warmedPath)).toBe(true);

    const nestedPath = await runContainedPromise(
      Effect.sync(() => Effect.runSync(Config.String("PATH").pipe(Effect.option))),
    );
    expect(Option.isNone(nestedPath)).toBe(true);
  });

  it("fails closed on behavioral root-containment self-check when cache-key override is ineffective (R9-12)", async () => {
    // Warm Effect 4 default-value caches so writing .defaultValue alone is ineffective
    const warmedLoggers = Effect.runSync(Logger.CurrentLoggers);
    const warmedConsole = Effect.runSync(Console.Console);
    const warmedConfig = Effect.runSync(ConfigProvider.ConfigProvider);
    expect(warmedLoggers.size).toBeGreaterThan(0);

    const stderrChunks: string[] = [];
    let recordedExitCode: number | undefined;
    let effectExecuted = false;

    await expect(
      runContainedPromise(
        Effect.sync(() => {
          effectExecuted = true;
          return "should-not-run";
        }),
        {
          cacheKey: null,
          proc: {
            stderr: {
              write: (chunk) => {
                stderrChunks.push(chunk);
              },
            },
            exit: (code) => {
              recordedExitCode = code;
            },
          },
        },
      ),
    ).rejects.toThrow("ironcage: CLI containment self-check failed");

    expect(effectExecuted).toBe(false);
    expect(recordedExitCode).toBe(1);
    expect(stderrChunks.join("")).toBe(
      "ironcage: CLI containment self-check failed; refusing to run uncontained\n",
    );

    // Root defaults must have been restored immediately on self-check failure
    expect(Effect.runSync(Logger.CurrentLoggers)).toBe(warmedLoggers);
    expect(Effect.runSync(Console.Console)).toBe(warmedConsole);
    expect(Effect.runSync(ConfigProvider.ConfigProvider)).toBe(warmedConfig);
  });

  it("fails closed when only Logger.CurrentLoggers containment self-check fails and restores other refs (R10-7)", async () => {
    const warmedLoggers = Effect.runSync(Logger.CurrentLoggers);
    const warmedConsole = Effect.runSync(Console.Console);
    const warmedPath = Effect.runSync(Config.String("PATH").pipe(Effect.option));
    const warmedConfig = Effect.runSync(ConfigProvider.ConfigProvider);
    expect(warmedLoggers.size).toBeGreaterThan(0);
    expect(Option.isSome(warmedPath)).toBe(true);

    const stderrChunks: string[] = [];
    let recordedExitCode: number | undefined;
    let effectExecuted = false;

    await expect(
      runContainedPromise(
        Effect.sync(() => {
          effectExecuted = true;
          return "should-not-run";
        }),
        {
          cacheKeys: { loggers: null },
          proc: {
            stderr: {
              write: (chunk) => {
                stderrChunks.push(chunk);
              },
            },
            exit: (code) => {
              recordedExitCode = code;
            },
          },
        },
      ),
    ).rejects.toThrow(/CLI containment self-check failed/);

    expect(effectExecuted).toBe(false);
    expect(recordedExitCode).toBe(1);
    expect(stderrChunks.join("")).toContain("ironcage: CLI containment self-check failed");
    expect(Effect.runSync(Logger.CurrentLoggers)).toBe(warmedLoggers);
    expect(Effect.runSync(Console.Console)).toBe(warmedConsole);
    expect(Effect.runSync(ConfigProvider.ConfigProvider)).toBe(warmedConfig);
  });

  it("fails closed when only Console.Console containment self-check fails and restores other refs (R10-7)", async () => {
    const warmedLoggers = Effect.runSync(Logger.CurrentLoggers);
    const warmedConsole = Effect.runSync(Console.Console);
    const warmedPath = Effect.runSync(Config.String("PATH").pipe(Effect.option));
    const warmedConfig = Effect.runSync(ConfigProvider.ConfigProvider);
    expect(warmedLoggers.size).toBeGreaterThan(0);
    expect(Option.isSome(warmedPath)).toBe(true);

    const stderrChunks: string[] = [];
    let recordedExitCode: number | undefined;
    let effectExecuted = false;

    await expect(
      runContainedPromise(
        Effect.sync(() => {
          effectExecuted = true;
          return "should-not-run";
        }),
        {
          cacheKeys: { console: null },
          proc: {
            stderr: {
              write: (chunk) => {
                stderrChunks.push(chunk);
              },
            },
            exit: (code) => {
              recordedExitCode = code;
            },
          },
        },
      ),
    ).rejects.toThrow(/CLI containment self-check failed/);

    expect(effectExecuted).toBe(false);
    expect(recordedExitCode).toBe(1);
    expect(stderrChunks.join("")).toContain("ironcage: CLI containment self-check failed");
    expect(Effect.runSync(Logger.CurrentLoggers)).toBe(warmedLoggers);
    expect(Effect.runSync(Console.Console)).toBe(warmedConsole);
    expect(Effect.runSync(ConfigProvider.ConfigProvider)).toBe(warmedConfig);
  });

  it("fails closed when only ConfigProvider.ConfigProvider containment self-check fails and restores other refs (R10-7)", async () => {
    const warmedLoggers = Effect.runSync(Logger.CurrentLoggers);
    const warmedConsole = Effect.runSync(Console.Console);
    const warmedPath = Effect.runSync(Config.String("PATH").pipe(Effect.option));
    const warmedConfig = Effect.runSync(ConfigProvider.ConfigProvider);
    expect(warmedLoggers.size).toBeGreaterThan(0);
    expect(Option.isSome(warmedPath)).toBe(true);

    const stderrChunks: string[] = [];
    let recordedExitCode: number | undefined;
    let effectExecuted = false;

    await expect(
      runContainedPromise(
        Effect.sync(() => {
          effectExecuted = true;
          return "should-not-run";
        }),
        {
          cacheKeys: { config: null },
          proc: {
            stderr: {
              write: (chunk) => {
                stderrChunks.push(chunk);
              },
            },
            exit: (code) => {
              recordedExitCode = code;
            },
          },
        },
      ),
    ).rejects.toThrow(/CLI containment self-check failed/);

    expect(effectExecuted).toBe(false);
    expect(recordedExitCode).toBe(1);
    expect(stderrChunks.join("")).toContain("ironcage: CLI containment self-check failed");
    expect(Effect.runSync(Logger.CurrentLoggers)).toBe(warmedLoggers);
    expect(Effect.runSync(Console.Console)).toBe(warmedConsole);
    expect(Effect.runSync(ConfigProvider.ConfigProvider)).toBe(warmedConfig);
  });

  it("clears unseeded default-value cache entries on cold-ref restore after reads inside containment (R10-12, R11-5)", async () => {
    const cacheKey = "~effect/Context/defaultValue";
    const originalLoggers = Effect.runSync(Logger.CurrentLoggers);
    const originalConsole = Effect.runSync(Console.Console);
    const originalPath = Effect.runSync(Config.String("PATH").pipe(Effect.option));
    expect(originalLoggers.size).toBeGreaterThan(0);
    expect(originalConsole).not.toBe(silentConsole);
    expect(Option.isSome(originalPath)).toBe(true);

    // Put all three refs into a cold (uncached) state before entering containment
    deleteRefDefaultCacheEntry(Logger.CurrentLoggers, cacheKey);
    deleteRefDefaultCacheEntry(Console.Console, cacheKey);
    deleteRefDefaultCacheEntry(ConfigProvider.ConfigProvider, cacheKey);
    expect(hasRefDefaultCacheEntry(Logger.CurrentLoggers, cacheKey)).toBe(false);
    expect(hasRefDefaultCacheEntry(Console.Console, cacheKey)).toBe(false);
    expect(hasRefDefaultCacheEntry(ConfigProvider.ConfigProvider, cacheKey)).toBe(false);

    // Use a non-default override cacheKey so Effect's own reads inside containment
    // lazily populate "~effect/Context/defaultValue" with the silent defaults while
    // saveAndOverrideRef's normal cacheKey restore only deletes "x-other".
    const inside = await runContainedPromise(
      Effect.sync(() => ({
        loggerCount: Effect.runSync(Logger.CurrentLoggers).size,
        consoleIsSilent: Effect.runSync(Console.Console) === silentConsole,
        pathIsNone: Option.isNone(Effect.runSync(Config.String("PATH").pipe(Effect.option))),
        loggersPopulatedDefaultCache: hasRefDefaultCacheEntry(Logger.CurrentLoggers, cacheKey),
        consolePopulatedDefaultCache: hasRefDefaultCacheEntry(Console.Console, cacheKey),
        configPopulatedDefaultCache: hasRefDefaultCacheEntry(
          ConfigProvider.ConfigProvider,
          cacheKey,
        ),
      })),
      { cacheKeys: { loggers: "x-other", console: "x-other", config: "x-other" } },
    );
    expect(inside).toEqual({
      loggerCount: 0,
      consoleIsSilent: true,
      pathIsNone: true,
      loggersPopulatedDefaultCache: true,
      consolePopulatedDefaultCache: true,
      configPopulatedDefaultCache: true,
    });

    // After exiting containment, no stale silent cache entries may remain on the cold refs
    expect(hasRefDefaultCacheEntry(Logger.CurrentLoggers, cacheKey)).toBe(false);
    expect(hasRefDefaultCacheEntry(Console.Console, cacheKey)).toBe(false);
    expect(hasRefDefaultCacheEntry(ConfigProvider.ConfigProvider, cacheKey)).toBe(false);

    // Subsequent reads must re-derive the original uncontained defaults
    expect(Effect.runSync(Logger.CurrentLoggers).size).toBeGreaterThan(0);
    expect(Effect.runSync(Console.Console)).not.toBe(silentConsole);
    expect(Option.isSome(Effect.runSync(Config.String("PATH").pipe(Effect.option)))).toBe(true);
  });
});
