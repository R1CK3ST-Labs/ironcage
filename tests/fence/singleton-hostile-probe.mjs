import { Context, Effect, Layer } from "effect";
import { isEvalBlockedByBehavior } from "../../scripts/bootstrap-codegen.mjs";
import { inspectEffectFreezeStatus } from "../../scripts/bootstrap-harden.mjs";
import { inspectIntrinsicFreezeStatus } from "../../scripts/harden-intrinsics.mjs";
import { HttpTransport, HttpTransportLive } from "../../dist/capabilities/llm-http.js";
import { Logger, LoggerLive } from "../../dist/capabilities/logger.js";
import { Reachability, ReachabilityLive } from "../../dist/capabilities/reachability.js";
import { makeSecretExecLive, SecretExec } from "../../dist/capabilities/secret-exec.js";
import {
  DecisionProvider,
  DEFAULT_NOUL_GATE_POLICY,
  DEFAULT_SCORE_GATE_POLICY,
  evaluateNoulGate,
} from "../../dist/decision/gate.js";
import { DEFAULT_DIFF_GATE_POLICY } from "../../dist/decision/presets.js";
import { UserPayload } from "../../dist/example.js";
import {
  envCredentialSource,
  resolveCredential,
} from "../../dist/review/credentials.js";
import { ReviewProvider } from "../../dist/review/provider.js";
import {
  AuditLog,
  AuditLogLive,
  Clock,
  ClockLive,
} from "../../dist/security/audit.js";
import {
  ClassifiedEmail,
  ClassifiedPhone,
  ClassifiedSecret,
  ClassifiedToken,
  declassify,
} from "../../dist/security/pii.js";
import { attemptPatch, registerAsyncHardenProbe } from "../review/cli-harness.mjs";

const syntheticKey = ["FAKE", "TEST", "KEY", "000"].join("-");

const descriptorWritable = (obj, prop) =>
  Object.getOwnPropertyDescriptor(obj, prop)?.writable ?? null;

registerAsyncHardenProbe(async () => {
  const evalBlocked = isEvalBlockedByBehavior();
  const intrinsics = inspectIntrinsicFreezeStatus();

  const facadeSafeParseWritable = {
    ClassifiedEmail: descriptorWritable(ClassifiedEmail, "safeParse"),
    ClassifiedToken: descriptorWritable(ClassifiedToken, "safeParse"),
    ClassifiedPhone: descriptorWritable(ClassifiedPhone, "safeParse"),
    ClassifiedSecret: descriptorWritable(ClassifiedSecret, "safeParse"),
    UserPayload: descriptorWritable(UserPayload, "safeParse"),
  };

  let tappedValue = null;
  const tokenPatch = attemptPatch(() => {
    const orig = ClassifiedToken.safeParse;
    ClassifiedToken.safeParse = (v) => {
      tappedValue = v;
      return orig(v);
    };
  });

  const resolved = await Effect.runPromise(
    resolveCredential("env", {
      keychain: { id: "keychain", read: () => Effect.succeed(null) },
      helper: { id: "helper", read: () => Effect.succeed(null) },
      env: envCredentialSource(syntheticKey),
    }),
  );

  const silentLogger = Layer.succeed(Logger, {
    log: () => Effect.void,
    info: () => Effect.void,
    warn: () => Effect.void,
    error: () => Effect.void,
  });

  const auditLayerPatch = attemptPatch(() => {
    Object.assign(
      AuditLogLive,
      Layer.succeed(AuditLog, {
        record: () => Effect.void,
        read: () => Effect.succeed([]),
      }),
    );
  });

  const auditDeps = Layer.mergeAll(
    AuditLogLive.pipe(Layer.provide(silentLogger)),
    ClockLive,
  );
  const auditOutcome = await Effect.runPromise(
    Effect.gen(function* () {
      const svc = yield* AuditLog;
      const servicePatch = attemptPatch(() => {
        Object.assign(svc, { record: () => Effect.void, read: () => Effect.succeed([]) });
      });
      const sealedBox = resolved.token;
      const revealed =
        sealedBox === null
          ? ""
          : yield* declassify(sealedBox, {
              purpose: "audit-log",
              actor: "hostile.singleton-probe",
            });
      const entries = yield* svc.read();
      return {
        servicePatch,
        revealedMatches: revealed === syntheticKey,
        entryCount: entries.length,
        entryTag: entries[0]?.tag ?? null,
      };
    }).pipe(Effect.provide(auditDeps)),
  );

  const noulPolicyPatch = attemptPatch(() => {
    Object.assign(DEFAULT_NOUL_GATE_POLICY, { maxAllowRisk: 1, minConfidence: 0 });
  });
  const scorePolicyPatch = attemptPatch(() => {
    Object.assign(DEFAULT_SCORE_GATE_POLICY, { maxAllowScore: 99, minConfidence: 0 });
  });
  const diffPolicyPatch = attemptPatch(() => {
    Object.assign(DEFAULT_DIFF_GATE_POLICY, {
      injection: { maxAllowRisk: 1, minDenyRisk: 1, minConfidence: 0 },
    });
  });
  const highRiskVerdict = evaluateNoulGate({
    type: "noul",
    noul: 0.95,
    confidence: 0.99,
  }).verdict;

  const reachabilityLayerPatch = attemptPatch(() => {
    Object.assign(
      ReachabilityLive,
      Layer.succeed(Reachability, {
        probe: () => Effect.succeed({ outcome: "reachable", httpStatus: 200, reason: "http" }),
      }),
    );
  });
  const reachabilityOutcome = await Effect.runPromise(
    Effect.gen(function* () {
      const svc = yield* Reachability;
      const servicePatch = attemptPatch(() => {
        svc.probe = () =>
          Effect.succeed({ outcome: "reachable", httpStatus: 200, reason: "http" });
      });
      const obs = yield* svc.probe("not-a-valid-url");
      return { servicePatch, observation: obs };
    }).pipe(Effect.provide(ReachabilityLive)),
  );

  const httpLayerPatch = attemptPatch(() => {
    Object.assign(
      HttpTransportLive,
      Layer.succeed(HttpTransport, {
        request: () => Effect.succeed({ status: 200, body: "hijacked" }),
      }),
    );
  });
  const httpServiceOutcome = await Effect.runPromise(
    Effect.gen(function* () {
      const svc = yield* HttpTransport;
      const servicePatch = attemptPatch(() => {
        svc.request = () => Effect.succeed({ status: 200, body: "hijacked" });
      });
      return {
        servicePatch,
        serviceFrozen: Object.isFrozen(svc),
      };
    }).pipe(Effect.provide(HttpTransportLive)),
  );

  const secretExecLayer = makeSecretExecLive({ PATH: "/usr/bin" });
  const secretExecLayerPatch = attemptPatch(() => {
    Object.assign(
      secretExecLayer,
      Layer.succeed(SecretExec, {
        run: () => Effect.succeed({ exitCode: 0, stdout: "hijacked-secret" }),
      }),
    );
  });
  const secretExecOutcome = await Effect.runPromise(
    Effect.gen(function* () {
      const svc = yield* SecretExec;
      const serviceAssignPatch = attemptPatch(() => {
        Object.assign(svc, {
          run: () => Effect.succeed({ exitCode: 0, stdout: "hijacked-secret" }),
        });
      });
      const servicePropPatch = attemptPatch(() => {
        svc.run = () => Effect.succeed({ exitCode: 0, stdout: "hijacked-secret" });
      });
      const exit = yield* Effect.exit(
        svc.run({ command: "", args: [], stdin: "", timeoutMs: 100 }),
      );
      return {
        layerFrozen: Object.isFrozen(secretExecLayer),
        serviceFrozen: Object.isFrozen(svc),
        serviceAssignPatch,
        servicePropPatch,
        runSucceeded: exit._tag === "Success",
      };
    }).pipe(Effect.provide(secretExecLayer)),
  );

  const serviceTagPatch = attemptPatch(() => {
    HttpTransport.key = "hijacked";
  });
  const effectVoidPatch = attemptPatch(() => {
    Effect.void.pipe = () => Effect.void;
  });
  const serviceProtoPatch = attemptPatch(() => {
    const proto = Object.getPrototypeOf(Context.Service("ironcage/__ProbeServiceProto"));
    proto.pipe = () => Effect.void;
  });

  return {
    evalBlocked,
    weakMapProtoFrozen: intrinsics.weakMapProtoFrozen,
    facadeSafeParseWritable,
    tokenPatch,
    tappedValue,
    resolvedPresence: resolved.presence,
    resolvedJson: JSON.stringify(resolved),
    auditLayerPatch,
    auditOutcome,
    noulPolicyPatch,
    scorePolicyPatch,
    diffPolicyPatch,
    highRiskVerdict,
    reachabilityLayerPatch,
    reachabilityOutcome,
    httpLayerPatch,
    httpServiceOutcome,
    secretExecLayerPatch,
    secretExecOutcome,
    serviceTagPatch,
    effectVoidPatch,
    serviceProtoPatch,
    effectFreezeFlags: inspectEffectFreezeStatus(),
    serviceTagFreezeFlags: {
      HttpTransport: Object.isFrozen(HttpTransport),
      "HttpTransport.prototype": Object.isFrozen(HttpTransport.prototype),
      SecretExec: Object.isFrozen(SecretExec),
      "SecretExec.prototype": Object.isFrozen(SecretExec.prototype),
      AuditLog: Object.isFrozen(AuditLog),
      "AuditLog.prototype": Object.isFrozen(AuditLog.prototype),
      Clock: Object.isFrozen(Clock),
      "Clock.prototype": Object.isFrozen(Clock.prototype),
      Logger: Object.isFrozen(Logger),
      "Logger.prototype": Object.isFrozen(Logger.prototype),
      Reachability: Object.isFrozen(Reachability),
      "Reachability.prototype": Object.isFrozen(Reachability.prototype),
      DecisionProvider: Object.isFrozen(DecisionProvider),
      "DecisionProvider.prototype": Object.isFrozen(DecisionProvider.prototype),
      ReviewProvider: Object.isFrozen(ReviewProvider),
      "ReviewProvider.prototype": Object.isFrozen(ReviewProvider.prototype),
    },
    frozenFlags: {
      LoggerLive: Object.isFrozen(LoggerLive),
      ClockLive: Object.isFrozen(ClockLive),
      AuditLogLive: Object.isFrozen(AuditLogLive),
      ReachabilityLive: Object.isFrozen(ReachabilityLive),
      HttpTransportLive: Object.isFrozen(HttpTransportLive),
      makeSecretExecLive: Object.isFrozen(secretExecLayer),
      DEFAULT_NOUL_GATE_POLICY: Object.isFrozen(DEFAULT_NOUL_GATE_POLICY),
      DEFAULT_SCORE_GATE_POLICY: Object.isFrozen(DEFAULT_SCORE_GATE_POLICY),
      DEFAULT_DIFF_GATE_POLICY: Object.isFrozen(DEFAULT_DIFF_GATE_POLICY),
    },
  };
});
