import path from "node:path";
import { Effect, Layer } from "effect";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  executeAuthorizedHttp,
  HttpTransport,
  HttpTransportError,
  HttpTransportLive,
  type HttpCall,
} from "../../src/capabilities/llm-http.js";
import { Logger, LoggerLive } from "../../src/capabilities/logger.js";
import { Reachability, ReachabilityLive } from "../../src/capabilities/reachability.js";
import {
  makeSecretExecLive,
  SecretExec,
  SecretExecError,
} from "../../src/capabilities/secret-exec.js";
import {
  DecisionConfigError,
  DecisionProviderError,
  DecisionSchemaError,
} from "../../src/decision/errors.js";
import {
  DEFAULT_NOUL_GATE_POLICY,
  DEFAULT_SCORE_GATE_POLICY,
  evaluateNoulGate,
} from "../../src/decision/gate.js";
import { parseGatePolicyFile } from "../../src/decision/policy-file.js";
import { DEFAULT_DIFF_GATE_POLICY } from "../../src/decision/presets.js";
import { makeDecisionLayer } from "../../src/decision/provider.js";
import { DecisionProvider } from "../../src/decision/gate.js";
import { UserPayload, ValidationError } from "../../src/example.js";
import {
  CredentialSourceError,
  envCredentialSource,
  resolveCredential,
} from "../../src/review/credentials.js";
import {
  AuthorManifestError,
  ChecklistError,
  DiffError,
  FindingsError,
  IndependenceError,
  JsonParseError,
  ReviewConfigError,
  ReviewProviderError,
} from "../../src/review/errors.js";
import { makeReviewLayer } from "../../src/review/llm-provider.js";
import { ReviewProvider } from "../../src/review/provider.js";
import {
  AuditError,
  AuditLog,
  AuditLogLive,
  Clock,
  ClockLive,
  makeMemoryAuditLog,
} from "../../src/security/audit.js";
import {
  ClassifiedEmail,
  ClassifiedPhone,
  ClassifiedSecret,
  ClassifiedToken,
  declassify,
  makeClassifiedSchema,
} from "../../src/security/pii.js";
import {
  probeDistImportThenHardenAndUntamedPreFreezeFailClosed,
  probeTaggedErrorPrototypesHardened,
  probeUnhardenedDistImportConsumerTaggedError,
  runIroncage,
  readText,
  withTempDir,
} from "../review/cli-harness.mjs";

const SYNTHETIC_SECRET = ["FAKE", "TEST", "KEY", "000"].join("-");

describe("R7-1 schema facades, frozen singletons, and hostile runtime probes", () => {
  it("freezes every schema facade with non-writable parse/safeParse descriptors", () => {
    const customFacade = makeClassifiedSchema("CustomSecret", z.string().min(1));
    const facades: ReadonlyArray<readonly [string, object]> = [
      ["ClassifiedEmail", ClassifiedEmail],
      ["ClassifiedToken", ClassifiedToken],
      ["ClassifiedPhone", ClassifiedPhone],
      ["ClassifiedSecret", ClassifiedSecret],
      ["makeClassifiedSchema", customFacade],
      ["UserPayload", UserPayload],
    ];
    for (const [name, facade] of facades) {
      expect(Object.isFrozen(facade), `${name} must be frozen`).toBe(true);
      expect(
        Object.getOwnPropertyDescriptor(facade, "safeParse")?.writable,
        `${name}.safeParse must be non-writable`,
      ).toBe(false);
      expect(
        Object.getOwnPropertyDescriptor(facade, "parse")?.writable,
        `${name}.parse must be non-writable`,
      ).toBe(false);
    }
  });

  it("deep-freezes all exported services, Layers, factories, and gate policies", async () => {
    const silentLogger = Layer.succeed(Logger, {
      log: () => Effect.void,
      info: () => Effect.void,
      warn: () => Effect.void,
      error: () => Effect.void,
    });
    const memoryAudit = makeMemoryAuditLog();
    const reviewLayer = makeReviewLayer(
      { kind: "openai", url: "https://api.openai.com/v1" },
      memoryAudit,
    );
    const decisionLayer = makeDecisionLayer(memoryAudit);
    const secretExecLayer = makeSecretExecLive({ PATH: "/usr/bin" });

    const extracted = await Effect.runPromise(
      Effect.gen(function* () {
        const http = yield* HttpTransport;
        const reachability = yield* Reachability;
        const logger = yield* Logger;
        const clock = yield* Clock;
        const audit = yield* AuditLog;
        const review = yield* ReviewProvider;
        const decision = yield* DecisionProvider;
        const secretExec = yield* SecretExec;
        return { http, reachability, logger, clock, audit, review, decision, secretExec };
      }).pipe(
        Effect.provide(
          Layer.mergeAll(
            HttpTransportLive,
            ReachabilityLive,
            LoggerLive,
            ClockLive,
            AuditLogLive.pipe(Layer.provide(silentLogger)),
            reviewLayer,
            decisionLayer,
            secretExecLayer,
          ),
        ),
      ),
    );

    for (const [name, target] of [
      ["HttpTransportLive", HttpTransportLive],
      ["HttpTransportService", extracted.http],
      ["ReachabilityLive", ReachabilityLive],
      ["ReachabilityService", extracted.reachability],
      ["LoggerLive", LoggerLive],
      ["LoggerService", extracted.logger],
      ["ClockLive", ClockLive],
      ["ClockService", extracted.clock],
      ["AuditLogLive", AuditLogLive],
      ["AuditLogService", extracted.audit],
      ["makeMemoryAuditLog", memoryAudit],
      ["makeReviewLayer", reviewLayer],
      ["ReviewProviderService", extracted.review],
      ["makeDecisionLayer", decisionLayer],
      ["DecisionProviderService", extracted.decision],
      ["makeSecretExecLive", secretExecLayer],
      ["SecretExecService", extracted.secretExec],
      ["DEFAULT_NOUL_GATE_POLICY", DEFAULT_NOUL_GATE_POLICY],
      ["DEFAULT_SCORE_GATE_POLICY", DEFAULT_SCORE_GATE_POLICY],
      ["DEFAULT_DIFF_GATE_POLICY", DEFAULT_DIFF_GATE_POLICY],
      ["DEFAULT_DIFF_GATE_POLICY.injection", DEFAULT_DIFF_GATE_POLICY.injection],
      ["DEFAULT_DIFF_GATE_POLICY.ruleViolation", DEFAULT_DIFF_GATE_POLICY.ruleViolation],
      ["DEFAULT_DIFF_GATE_POLICY.severity", DEFAULT_DIFF_GATE_POLICY.severity],
    ] as const) {
      expect(Object.isFrozen(target), `${name} must be frozen`).toBe(true);
    }

    const parsedPolicy = await Effect.runPromise(
      parseGatePolicyFile(
        JSON.stringify({
          checks: [{ id: "safe", instructions: "Is this safe?" }],
        }),
      ),
    );
    expect(Object.isFrozen(parsedPolicy)).toBe(true);
    expect(Object.isFrozen(parsedPolicy.policy)).toBe(true);
    expect(Object.isFrozen(parsedPolicy.checks)).toBe(true);
    expect(Object.isFrozen(parsedPolicy.checks[0])).toBe(true);
  });

  it("resists hostile runtime monkeypatching of singletons in Vitest (--disallow-code-generation-from-strings)", async () => {
    // 1. Credential tap against ClassifiedToken.safeParse fails and resolveCredential never leaks plaintext
    let capturedPlaintext: unknown = null;
    expect(() => {
      const orig = ClassifiedToken.safeParse;
      Object.assign(ClassifiedToken, {
        safeParse: (v: unknown) => {
          capturedPlaintext = v;
          return orig(v);
        },
      });
    }).toThrow(TypeError);

    const resolved = await Effect.runPromise(
      resolveCredential("env", {
        keychain: { id: "keychain", read: () => Effect.succeed(null) },
        helper: { id: "helper", read: () => Effect.succeed(null) },
        env: envCredentialSource(SYNTHETIC_SECRET),
      }),
    );
    expect(capturedPlaintext).toBeNull();
    expect(resolved.presence).toBe("set");
    expect(resolved.token).not.toBeNull();
    expect(JSON.stringify(resolved)).not.toContain(SYNTHETIC_SECRET);

    // 2. Object.assign on AuditLogLive throws TypeError and declassify still records
    expect(() => {
      Object.assign(
        AuditLogLive,
        Layer.succeed(AuditLog, { record: () => Effect.void, read: () => Effect.succeed([]) }),
      );
    }).toThrow(TypeError);

    const silentLogger = Layer.succeed(Logger, {
      log: () => Effect.void,
      info: () => Effect.void,
      warn: () => Effect.void,
      error: () => Effect.void,
    });
    const recorded = await Effect.runPromise(
      Effect.gen(function* () {
        if (resolved.token !== null) {
          yield* declassify(resolved.token, {
            purpose: "audit-log",
            actor: "test.singleton-freeze",
          });
        }
        return yield* (yield* AuditLog).read();
      }).pipe(
        Effect.provide(
          Layer.mergeAll(AuditLogLive.pipe(Layer.provide(silentLogger)), ClockLive),
        ),
      ),
    );
    expect(recorded).toHaveLength(1);
    expect(recorded[0]?.actor).toBe("test.singleton-freeze");

    // 3. Object.assign on DEFAULT_NOUL_GATE_POLICY throws TypeError and evaluateNoulGate still denies high risk
    expect(() => {
      Object.assign(DEFAULT_NOUL_GATE_POLICY, { maxAllowRisk: 1, minConfidence: 0 });
    }).toThrow(TypeError);
    expect(() => {
      Object.assign(DEFAULT_SCORE_GATE_POLICY, { maxAllowScore: 99, minConfidence: 0 });
    }).toThrow(TypeError);
    expect(() => {
      Object.assign(DEFAULT_DIFF_GATE_POLICY, { injection: { maxAllowRisk: 1, minDenyRisk: 1, minConfidence: 0 } });
    }).toThrow(TypeError);
    expect(
      evaluateNoulGate({ type: "noul", noul: 0.95, confidence: 0.99 }).verdict,
    ).toBe("deny");

    // 4. ReachabilityLive and HttpTransportLive cannot be patched and controls still hold
    expect(() => {
      Object.assign(
        ReachabilityLive,
        Layer.succeed(Reachability, {
          probe: () => Effect.succeed({ outcome: "reachable", httpStatus: 200, reason: "http" }),
        }),
      );
    }).toThrow(TypeError);

    const reachResult = await Effect.runPromise(
      Effect.gen(function* () {
        const svc = yield* Reachability;
        expect(() => {
          Object.assign(svc, {
            probe: () => Effect.succeed({ outcome: "reachable", httpStatus: 200, reason: "http" }),
          });
        }).toThrow(TypeError);
        return yield* svc.probe("not-a-valid-url");
      }).pipe(Effect.provide(ReachabilityLive)),
    );
    expect(reachResult).toEqual({
      outcome: "unreachable",
      httpStatus: null,
      reason: "connection",
    });

    expect(() => {
      Object.assign(
        HttpTransportLive,
        Layer.succeed(HttpTransport, {
          request: () => Effect.succeed({ status: 200, body: "hijacked" }),
        }),
      );
    }).toThrow(TypeError);

    const seenCalls: HttpCall[] = [];
    const mockHttpLayer = Layer.mergeAll(
      Layer.succeed(HttpTransport, {
        request: (call) =>
          Effect.sync(() => {
            seenCalls.push(call);
            return { status: 200, body: `ok ${SYNTHETIC_SECRET}` };
          }),
      }),
      Layer.succeed(AuditLog, makeMemoryAuditLog()),
      ClockLive,
    );
    if (resolved.token !== null) {
      const httpRes = await Effect.runPromise(
        executeAuthorizedHttp(resolved.token, (secret) => ({
          method: "POST",
          url: "https://api.example.com/v1/chat/completions",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${secret}`,
          },
          body: "{}",
        })).pipe(Effect.provide(mockHttpLayer)),
      );
      expect(seenCalls[0]?.headers["authorization"]).toBe(`Bearer ${SYNTHETIC_SECRET}`);
      expect(httpRes.body).not.toContain(SYNTHETIC_SECRET);
    }

    // 5. makeSecretExecLive layer and SecretExec service cannot be patched via Object.assign
    const secretExecLayer = makeSecretExecLive({ PATH: "/usr/bin" });
    expect(() => {
      Object.assign(
        secretExecLayer,
        Layer.succeed(SecretExec, {
          run: () => Effect.succeed({ exitCode: 0, stdout: "hijacked-secret" }),
        }),
      );
    }).toThrow(TypeError);
    const execProbeExit = await Effect.runPromise(
      Effect.gen(function* () {
        const svc = yield* SecretExec;
        expect(() => {
          Object.assign(svc, {
            run: () => Effect.succeed({ exitCode: 0, stdout: "hijacked-secret" }),
          });
        }).toThrow(TypeError);
        return yield* Effect.exit(
          svc.run({ command: "", args: [], stdin: "", timeoutMs: 100 }),
        );
      }).pipe(Effect.provide(secretExecLayer)),
    );
    expect(execProbeExit._tag).toBe("Failure");
  });

  it("resists hostile runtime monkeypatching under --disallow-code-generation-from-strings + hardenIntrinsics() in the real CLI", () => {
    withTempDir((dir) => {
      const outPath = path.join(dir, "singleton-hostile-report.json");
      const res = runIroncage(["--help"], {
        mode: "singleton-probe",
        env: { IRONCAGE_HARDEN_PROBE_OUT: outPath },
      });
      expect(res.status).toBe(0);
      const PatchSchema = z.object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
      });
      const ReportSchema = z.object({
        evalBlocked: z.boolean(),
        weakMapProtoFrozen: z.boolean(),
        facadeSafeParseWritable: z.record(z.string(), z.boolean().nullable()),
        tokenPatch: PatchSchema,
        tappedValue: z.unknown(),
        resolvedPresence: z.string(),
        resolvedJson: z.string(),
        auditLayerPatch: PatchSchema,
        auditOutcome: z.object({
          servicePatch: PatchSchema,
          revealedMatches: z.boolean(),
          entryCount: z.number(),
          entryTag: z.string().nullable(),
        }),
        noulPolicyPatch: PatchSchema,
        scorePolicyPatch: PatchSchema,
        diffPolicyPatch: PatchSchema,
        highRiskVerdict: z.string(),
        reachabilityLayerPatch: PatchSchema,
        reachabilityOutcome: z.object({
          servicePatch: PatchSchema,
          observation: z.object({
            outcome: z.string(),
            httpStatus: z.number().nullable(),
            reason: z.string(),
          }),
        }),
        httpLayerPatch: PatchSchema,
        httpServiceOutcome: z.object({
          servicePatch: PatchSchema,
          serviceFrozen: z.boolean(),
        }),
        secretExecLayerPatch: PatchSchema,
        secretExecOutcome: z.object({
          layerFrozen: z.boolean(),
          serviceFrozen: z.boolean(),
          serviceAssignPatch: PatchSchema,
          servicePropPatch: PatchSchema,
          runSucceeded: z.boolean(),
        }),
        frozenFlags: z.record(z.string(), z.boolean()),
      });
      const report = ReportSchema.parse(JSON.parse(readText(outPath)));

      expect(report.evalBlocked).toBe(true);
      expect(report.weakMapProtoFrozen).toBe(true);
      expect(Object.values(report.facadeSafeParseWritable)).toEqual([
        false,
        false,
        false,
        false,
        false,
      ]);
      expect(report.tokenPatch.threw).toBe(true);
      expect(report.tokenPatch.errorName).toBe("TypeError");
      expect(report.tappedValue).toBeNull();
      expect(report.resolvedPresence).toBe("set");
      expect(report.resolvedJson).not.toContain(SYNTHETIC_SECRET);

      expect(report.auditLayerPatch.threw).toBe(true);
      expect(report.auditLayerPatch.errorName).toBe("TypeError");
      expect(report.auditOutcome.servicePatch.threw).toBe(true);
      expect(report.auditOutcome.servicePatch.errorName).toBe("TypeError");
      expect(report.auditOutcome.revealedMatches).toBe(true);
      expect(report.auditOutcome.entryCount).toBe(1);
      expect(report.auditOutcome.entryTag).toBe("ClassifiedToken");

      expect(report.noulPolicyPatch.threw).toBe(true);
      expect(report.noulPolicyPatch.errorName).toBe("TypeError");
      expect(report.scorePolicyPatch.threw).toBe(true);
      expect(report.scorePolicyPatch.errorName).toBe("TypeError");
      expect(report.diffPolicyPatch.threw).toBe(true);
      expect(report.diffPolicyPatch.errorName).toBe("TypeError");
      expect(report.highRiskVerdict).toBe("deny");

      expect(report.reachabilityLayerPatch.threw).toBe(true);
      expect(report.reachabilityLayerPatch.errorName).toBe("TypeError");
      expect(report.reachabilityOutcome.servicePatch.threw).toBe(true);
      expect(report.reachabilityOutcome.servicePatch.errorName).toBe("TypeError");
      expect(report.reachabilityOutcome.observation).toEqual({
        outcome: "unreachable",
        httpStatus: null,
        reason: "connection",
      });

      expect(report.httpLayerPatch.threw).toBe(true);
      expect(report.httpLayerPatch.errorName).toBe("TypeError");
      expect(report.httpServiceOutcome.servicePatch.threw).toBe(true);
      expect(report.httpServiceOutcome.servicePatch.errorName).toBe("TypeError");
      expect(report.httpServiceOutcome.serviceFrozen).toBe(true);

      expect(report.secretExecLayerPatch.threw).toBe(true);
      expect(report.secretExecLayerPatch.errorName).toBe("TypeError");
      expect(report.secretExecOutcome.layerFrozen).toBe(true);
      expect(report.secretExecOutcome.serviceFrozen).toBe(true);
      expect(report.secretExecOutcome.serviceAssignPatch.threw).toBe(true);
      expect(report.secretExecOutcome.serviceAssignPatch.errorName).toBe("TypeError");
      expect(report.secretExecOutcome.servicePropPatch.threw).toBe(true);
      expect(report.secretExecOutcome.servicePropPatch.errorName).toBe("TypeError");
      expect(report.secretExecOutcome.runSucceeded).toBe(false);

      for (const [label, isFrozen] of Object.entries(report.frozenFlags)) {
        expect(isFrozen, `expected ${label} to be frozen`).toBe(true);
      }
    });
  }, 60_000);

  it("freezes all 8 exported Context.Service tags and prototypes and freezes ServiceProto/Effect/Layer primitives in real CLI (H7)", () => {
    for (const [label, tag] of [
      ["HttpTransport", HttpTransport],
      ["SecretExec", SecretExec],
      ["AuditLog", AuditLog],
      ["Clock", Clock],
      ["Logger", Logger],
      ["Reachability", Reachability],
      ["DecisionProvider", DecisionProvider],
      ["ReviewProvider", ReviewProvider],
    ] as const) {
      expect(Object.isFrozen(tag), `${label} tag must be frozen`).toBe(true);
      expect(Object.isFrozen(tag.prototype), `${label}.prototype must be frozen`).toBe(true);
      const parent: unknown = Object.getPrototypeOf(tag);
      const parentProto: unknown = Object.getPrototypeOf(tag.prototype);
      expect(Object.isFrozen(parent), `${label} parent KeyClass must be frozen`).toBe(true);
      expect(Object.isFrozen(parentProto), `${label} parent KeyClass.prototype must be frozen`).toBe(
        true,
      );
    }
    expect(() => {
      Object.assign(HttpTransport, { key: "hijacked" });
    }).toThrow(TypeError);
    expect(() => {
      Object.defineProperty(Object.getPrototypeOf(HttpTransport), "key", { value: "hijacked" });
    }).toThrow(TypeError);

    withTempDir((dir) => {
      const outPath = path.join(dir, "h7-singleton-report.json");
      const res = runIroncage(["--help"], {
        mode: "singleton-probe",
        env: { IRONCAGE_HARDEN_PROBE_OUT: outPath },
      });
      expect(res.status).toBe(0);
      const PatchSchema = z.object({
        threw: z.boolean(),
        errorName: z.string().nullable(),
      });
      const H7Schema = z.object({
        serviceTagPatch: PatchSchema,
        serviceTagParentPatch: PatchSchema,
        effectVoidPatch: PatchSchema,
        serviceProtoPatch: PatchSchema,
        effectFreezeFlags: z.record(z.string(), z.boolean()),
        serviceTagFreezeFlags: z.record(z.string(), z.boolean()),
      });
      const report = H7Schema.parse(JSON.parse(readText(outPath)));

      expect(report.serviceTagPatch).toEqual({ threw: true, errorName: "TypeError" });
      expect(report.serviceTagParentPatch).toEqual({ threw: true, errorName: "TypeError" });
      expect(report.effectVoidPatch).toEqual({ threw: true, errorName: "TypeError" });
      expect(report.serviceProtoPatch).toEqual({ threw: true, errorName: "TypeError" });

      for (const label of [
        "ServiceProto",
        "Layer.empty",
        "Effect.void",
        "Effect.undefined",
        "Effect.succeedNone",
        "Effect.yieldNow",
        "Effect.never",
        "Effect.interrupt",
        "Effect.Do",
        "Effect.abortSignal",
        "Effect.currentParentSpan",
        "Effect.currentSpan",
        "Effect.fiber",
        "Effect.fiberId",
        "Effect.tracer",
        "Effect.txRetry",
      ]) {
        expect(report.effectFreezeFlags[label], `expected ${label} frozen`).toBe(true);
      }

      for (const label of [
        "HttpTransport",
        "HttpTransport.prototype",
        "HttpTransport.parent",
        "HttpTransport.parent.prototype",
        "SecretExec",
        "SecretExec.prototype",
        "SecretExec.parent",
        "SecretExec.parent.prototype",
        "AuditLog",
        "AuditLog.prototype",
        "AuditLog.parent",
        "AuditLog.parent.prototype",
        "Clock",
        "Clock.prototype",
        "Clock.parent",
        "Clock.parent.prototype",
        "Logger",
        "Logger.prototype",
        "Logger.parent",
        "Logger.parent.prototype",
        "Reachability",
        "Reachability.prototype",
        "Reachability.parent",
        "Reachability.parent.prototype",
        "DecisionProvider",
        "DecisionProvider.prototype",
        "DecisionProvider.parent",
        "DecisionProvider.parent.prototype",
        "ReviewProvider",
        "ReviewProvider.prototype",
        "ReviewProvider.parent",
        "ReviewProvider.parent.prototype",
      ]) {
        expect(report.serviceTagFreezeFlags[label], `expected ${label} frozen`).toBe(true);
      }
    });
  }, 60_000);

  it("freezes all 16 exported Data.TaggedError classes and Effect Data.Error/YieldableError bases (R10-3)", () => {
    const res = probeTaggedErrorPrototypesHardened();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        patchThrew: z.boolean(),
        patchErrorName: z.string().nullable(),
        rendered: z.string(),
        postHardenTag: z.string(),
        postHardenName: z.string(),
        dataErrorFrozen: z.boolean(),
        dataErrorProtoFrozen: z.boolean(),
        yieldableErrorFrozen: z.boolean(),
        yieldableErrorProtoFrozen: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect({
      patchThrew: parsed.patchThrew,
      patchErrorName: parsed.patchErrorName,
      renderedContainsTag: parsed.rendered.includes("HttpTransportError"),
      renderedIsHidden: parsed.rendered === "hidden",
    }).toEqual({
      patchThrew: true,
      patchErrorName: "TypeError",
      renderedContainsTag: true,
      renderedIsHidden: false,
    });
    expect(parsed.rendered).toContain("HttpTransportError");
    expect(parsed.rendered).not.toBe("hidden");
    expect(parsed.postHardenTag).toBe("PostHardenTaggedErr");
    expect(parsed.postHardenName).toBe("PostHardenTaggedErr");
    expect(parsed.dataErrorFrozen).toBe(true);
    expect(parsed.dataErrorProtoFrozen).toBe(true);
    expect(parsed.yieldableErrorFrozen).toBe(true);
    expect(parsed.yieldableErrorProtoFrozen).toBe(true);

    const taggedErrors: ReadonlyArray<readonly [string, { readonly prototype: object }]> = [
      ["HttpTransportError", HttpTransportError],
      ["SecretExecError", SecretExecError],
      ["DecisionConfigError", DecisionConfigError],
      ["DecisionProviderError", DecisionProviderError],
      ["DecisionSchemaError", DecisionSchemaError],
      ["ValidationError", ValidationError],
      ["CredentialSourceError", CredentialSourceError],
      ["ChecklistError", ChecklistError],
      ["DiffError", DiffError],
      ["IndependenceError", IndependenceError],
      ["ReviewConfigError", ReviewConfigError],
      ["ReviewProviderError", ReviewProviderError],
      ["FindingsError", FindingsError],
      ["JsonParseError", JsonParseError],
      ["AuthorManifestError", AuthorManifestError],
      ["AuditError", AuditError],
    ];
    expect(taggedErrors).toHaveLength(16);

    for (const [name, errCtor] of taggedErrors) {
      expect(Object.isFrozen(errCtor), `${name} must be frozen`).toBe(true);
      expect(Object.isFrozen(errCtor.prototype), `${name}.prototype must be frozen`).toBe(true);
      const tagAnonBase: unknown = Object.getPrototypeOf(errCtor);
      const tagAnonProto: unknown = Object.getPrototypeOf(errCtor.prototype);
      expect(Object.isFrozen(tagAnonBase), `${name} anon base must be frozen`).toBe(true);
      expect(Object.isFrozen(tagAnonProto), `${name} anon base prototype must be frozen`).toBe(true);
      const dataErrorCtor: unknown = Object.getPrototypeOf(tagAnonBase);
      const dataErrorProto: unknown = Object.getPrototypeOf(tagAnonProto);
      expect(
        Object.isFrozen(dataErrorCtor),
        `${name} shared Data.Error must stay unfrozen before hardenRuntime`,
      ).toBe(false);
      expect(
        Object.isFrozen(dataErrorProto),
        `${name} shared Data.Error.prototype must stay unfrozen before hardenRuntime`,
      ).toBe(false);
      const yieldableCtor: unknown = Object.getPrototypeOf(dataErrorCtor);
      const yieldableProto: unknown = Object.getPrototypeOf(dataErrorProto);
      expect(
        Object.isFrozen(yieldableCtor),
        `${name} shared YieldableError must stay unfrozen before hardenRuntime`,
      ).toBe(false);
      expect(
        Object.isFrozen(yieldableProto),
        `${name} shared YieldableError.prototype must stay unfrozen before hardenRuntime`,
      ).toBe(false);
    }
  }, 60_000);

  it("keeps Data.Error and YieldableError unfrozen on unhardened dist import so consumer Data.TaggedError fields work (R11-3a)", () => {
    const res = probeUnhardenedDistImportConsumerTaggedError();
    expect(res.status, res.stderr).toBe(0);
    const parsed = z
      .object({
        threw: z.boolean(),
        errorMessage: z.string().nullable(),
        okValue: z.number().nullable(),
        pipeValue: z.string().nullable(),
        httpErrorFrozen: z.boolean(),
        httpErrorProtoFrozen: z.boolean(),
        dataErrorProtoFrozen: z.boolean(),
        yieldableProtoFrozen: z.boolean(),
      })
      .parse(JSON.parse(res.stdout.trim()));

    expect({
      threw: parsed.threw,
      errorMessage: parsed.errorMessage,
      okValue: parsed.okValue,
      pipeValue: parsed.pipeValue,
    }).toEqual({
      threw: false,
      errorMessage: null,
      okValue: 1,
      pipeValue: "p",
    });
    expect(parsed.httpErrorFrozen).toBe(true);
    expect(parsed.httpErrorProtoFrozen).toBe(true);
    expect(parsed.dataErrorProtoFrozen).toBe(false);
    expect(parsed.yieldableProtoFrozen).toBe(false);
  }, 60_000);

  it("succeeds when hardening after dist import and fails closed when Data.Error.prototype is pre-frozen untamed (R11-3b)", () => {
    const res = probeDistImportThenHardenAndUntamedPreFreezeFailClosed();
    expect(res.afterImport.status, res.afterImport.stderr).toBe(0);
    const afterImport = z
      .object({
        failed: z.array(z.object({ label: z.string(), error: z.string() })),
        dataErrorProtoStatus: z.boolean(),
        yieldableProtoStatus: z.boolean(),
        httpErrorFrozen: z.boolean(),
        consumerThrew: z.boolean(),
        consumerError: z.string().nullable(),
        okValue: z.number().nullable(),
        pipeValue: z.string().nullable(),
      })
      .parse(JSON.parse(res.afterImport.stdout.trim()));

    expect(afterImport.failed).toEqual([]);
    expect(afterImport.dataErrorProtoStatus).toBe(true);
    expect(afterImport.yieldableProtoStatus).toBe(true);
    expect(afterImport.httpErrorFrozen).toBe(true);
    expect({
      consumerThrew: afterImport.consumerThrew,
      consumerError: afterImport.consumerError,
      okValue: afterImport.okValue,
      pipeValue: afterImport.pipeValue,
    }).toEqual({
      consumerThrew: false,
      consumerError: null,
      okValue: 1,
      pipeValue: "p",
    });

    expect(res.untamedPreFreeze.status, res.untamedPreFreeze.stderr).toBe(0);
    const untamed = z
      .object({
        failedLabels: z.array(z.string()),
        dataErrorProtoStatus: z.boolean(),
        defaultThrew: z.boolean(),
        defaultErrorMessage: z.string().nullable(),
      })
      .parse(JSON.parse(res.untamedPreFreeze.stdout.trim()));

    expect(untamed.failedLabels).toContain("Data.Error.prototype.toJSON");
    expect(untamed.dataErrorProtoStatus).toBe(false);
    expect(untamed.defaultThrew).toBe(true);
    expect(untamed.defaultErrorMessage).toContain("Data.Error.prototype");
    expect(untamed.defaultErrorMessage).toContain("Cannot tame non-configurable data property");
  }, 60_000);
});
