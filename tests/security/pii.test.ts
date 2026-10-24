import { inspect } from "node:util";
import { Cause, Effect, Exit, Layer, Option } from "effect";
import { describe, expect, it } from "vitest";
import { Logger } from "../../src/capabilities/logger.js";
import {
  AuditError,
  AuditLog,
  AuditLogLive,
  Clock,
  type DeclassifyAuditEntry,
} from "../../src/security/audit.js";
import {
  ClassifiedEmail,
  ClassifiedToken,
  declassify,
  readDroppedLogCount,
  safeLog,
  safeLogRuntime,
  type ClassifiedEmail as ClassifiedEmailBox,
} from "../../src/security/pii.js";

type Expect<T extends true> = T;
type SafeLogRejectsClassified = Parameters<typeof safeLog<ClassifiedEmailBox>>[0] extends ClassifiedEmailBox
  ? false
  : true;

const fixedTime = "2026-10-24T03:00:00.000Z";

const makeLogger = (logs: string[], warnings: string[]) =>
  Layer.succeed(Logger, {
    log: (message) =>
      Effect.sync(() => {
        logs.push(message);
      }),
    info: (message) =>
      Effect.sync(() => {
        logs.push(`info:${message}`);
      }),
    warn: (message) =>
      Effect.sync(() => {
        warnings.push(message);
      }),
    error: (message) =>
      Effect.sync(() => {
        logs.push(`error:${message}`);
      }),
  });

const makeHarness = () => {
  const entries: DeclassifyAuditEntry[] = [];
  const logs: string[] = [];
  const warnings: string[] = [];
  const layer = Layer.mergeAll(
    Layer.succeed(Clock, { nowIso: () => fixedTime }),
    Layer.succeed(AuditLog, {
      record: (entry) =>
        Effect.sync(() => {
          entries.push(entry);
        }),
      read: () => Effect.sync(() => entries.slice()),
    }),
    makeLogger(logs, warnings),
  );
  return {
    layer,
    entries: () => entries.slice(),
    logs,
    warnings,
  };
};

const parseEmail = (value: string) => {
  const parsed = ClassifiedEmail.safeParse(value);
  if (parsed.success) {
    return parsed.data;
  }
  throw new Error("classified email fixture was rejected");
};

const parseToken = (value: string) => {
  const parsed = ClassifiedToken.safeParse(value);
  if (parsed.success) {
    return parsed.data;
  }
  throw new Error("classified token fixture was rejected");
};

const failureDetails = (exit: Exit.Exit<string, AuditError>): string => {
  if (!Exit.isFailure(exit)) {
    return "";
  }
  const error = Cause.findErrorOption(exit.cause);
  if (!Option.isSome(error) || !(error.value instanceof AuditError)) {
    return "";
  }
  return error.value.details;
};

describe("ClassifiedBox redaction", () => {
  it("keeps the value out of JSON, strings, keys, and inspect", () => {
    const sentinel = "leak-me@example.com";
    const box = parseEmail(sentinel);
    expect(JSON.stringify(box)).toBe('"[REDACTED_ClassifiedEmail]"');
    expect(JSON.stringify({ email: box })).toBe('{"email":"[REDACTED_ClassifiedEmail]"}');
    expect(JSON.stringify({ ...box })).not.toContain(sentinel);
    expect(String(box)).toBe("[REDACTED_ClassifiedEmail]");
    expect(box.toString()).toBe("[REDACTED_ClassifiedEmail]");
    expect(box.valueOf()).toBe("[REDACTED_ClassifiedEmail]");
    expect(inspect(box)).not.toContain(sentinel);
    expect(inspect(box, { showHidden: true, depth: 5 })).not.toContain(sentinel);
    expect(Object.keys(box)).not.toContain("__classifiedValue");
    const described = Object.getOwnPropertyDescriptor(box, "__classifiedValue");
    expect(described?.enumerable).toBe(false);
    expect(described?.value).toBeUndefined();
    expect(Object.hasOwn(box, "__classifiedValue")).toBe(true);
  });

  it("rejects values that are not emails or empty tokens", () => {
    expect(ClassifiedEmail.safeParse("not-an-email").success).toBe(false);
    expect(ClassifiedToken.safeParse("").success).toBe(false);
  });
});

describe("declassify audit", () => {
  it("records who, why, and when, and not the value", async () => {
    const sentinel = "person@example.com";
    const box = parseEmail(sentinel);
    const harness = makeHarness();
    const value = await Effect.runPromise(
      declassify(box, { actor: "billing-worker", purpose: "billing" }).pipe(Effect.provide(harness.layer)),
    );
    expect(value).toBe(sentinel);
    expect(harness.entries()).toEqual([
      {
        event: "declassify",
        tag: "ClassifiedEmail",
        purpose: "billing",
        actor: "billing-worker",
        at: fixedTime,
      },
    ]);
    expect(JSON.stringify(harness.entries())).not.toContain(sentinel);
    const recorded = harness.entries()[0];
    expect(recorded).toBeDefined();
    if (recorded !== undefined) {
      expect(Object.keys(recorded).sort()).toEqual(["actor", "at", "event", "purpose", "tag"]);
    }
  });

  it("appends a second entry", async () => {
    const box = parseToken("classified-token-value");
    const harness = makeHarness();
    const program = Effect.gen(function* () {
      yield* declassify(box, { actor: "auth-worker", purpose: "auth-handshake" });
      yield* declassify(box, { actor: "audit-worker", purpose: "audit-log" });
      return yield* (yield* AuditLog).read();
    });
    const entries = await Effect.runPromise(program.pipe(Effect.provide(harness.layer)));
    expect(entries.map((entry) => entry.actor)).toEqual(["auth-worker", "audit-worker"]);
    expect(JSON.stringify(entries)).not.toContain("classified-token-value");
  });

  it("refuses an empty actor and writes nothing", async () => {
    const sentinel = "person@example.com";
    const harness = makeHarness();
    const exit = await Effect.runPromiseExit(
      declassify(parseEmail(sentinel), { actor: "   ", purpose: "audit-log" }).pipe(Effect.provide(harness.layer)),
    );
    expect(Exit.isFailure(exit)).toBe(true);
    expect(failureDetails(exit)).toContain("actor");
    expect(failureDetails(exit)).not.toContain(sentinel);
    expect(harness.entries()).toEqual([]);
    expect(JSON.stringify(exit)).not.toContain(sentinel);
  });

  it("refuses an actor that contains the value", async () => {
    const sentinel = "person@example.com";
    const harness = makeHarness();
    const exit = await Effect.runPromiseExit(
      declassify(parseEmail(sentinel), { actor: sentinel, purpose: "billing" }).pipe(Effect.provide(harness.layer)),
    );
    expect(failureDetails(exit)).toContain("actor");
    expect(failureDetails(exit)).not.toContain(sentinel);
    expect(harness.entries()).toEqual([]);
  });

  it("refuses a timestamp that is the value", async () => {
    const sentinel = "person@example.com";
    const box = parseEmail(sentinel);
    const logs: string[] = [];
    const warnings: string[] = [];
    const layer = Layer.mergeAll(
      makeLogger(logs, warnings),
      Layer.succeed(Clock, { nowIso: () => sentinel }),
      Layer.succeed(AuditLog, {
        record: () => Effect.void,
        read: () => Effect.succeed([]),
      }),
    );
    const exit = await Effect.runPromiseExit(
      declassify(box, { actor: "billing-worker", purpose: "billing" }).pipe(Effect.provide(layer)),
    );
    expect(failureDetails(exit)).toContain("timestamp");
    expect(failureDetails(exit)).not.toContain(sentinel);
    expect(logs.join("\n")).not.toContain(sentinel);
  });

  it("refuses a box that was not issued here", async () => {
    const harness = makeHarness();
    const fake: ClassifiedEmailBox = {
      _tag: "ClassifiedEmail",
      toJSON: () => "",
      toString: () => "",
      valueOf: () => "",
    };
    const exit = await Effect.runPromiseExit(
      declassify(fake, { actor: "billing-worker", purpose: "billing" }).pipe(Effect.provide(harness.layer)),
    );
    expect(failureDetails(exit)).toContain("not issued");
    expect(harness.entries()).toEqual([]);
  });

  it("logs metadata through the live audit log and omits the value", async () => {
    const sentinel = "person@example.com";
    const logs: string[] = [];
    const warnings: string[] = [];
    const loggerLayer = makeLogger(logs, warnings);
    const layer = Layer.mergeAll(
      loggerLayer,
      Layer.succeed(Clock, { nowIso: () => fixedTime }),
      AuditLogLive.pipe(Layer.provide(loggerLayer)),
    );
    const program = Effect.gen(function* () {
      const revealed = yield* declassify(parseEmail(sentinel), {
        actor: "billing-worker",
        purpose: "billing",
      });
      const recorded = yield* (yield* AuditLog).read();
      return { revealed, recorded };
    });
    const result = await Effect.runPromise(program.pipe(Effect.provide(layer)));
    expect(result.revealed).toBe(sentinel);
    expect(result.recorded).toEqual([
      {
        event: "declassify",
        tag: "ClassifiedEmail",
        purpose: "billing",
        actor: "billing-worker",
        at: fixedTime,
      },
    ]);
    const rendered = logs.join("\n");
    expect(rendered).toContain("event=declassify");
    expect(rendered).toContain("tag=ClassifiedEmail");
    expect(rendered).toContain("purpose=billing");
    expect(rendered).toContain("actor=billing-worker");
    expect(rendered).toContain(`at=${fixedTime}`);
    expect(rendered).not.toContain(sentinel);
  });
});

describe("safeLog", () => {
  it("rejects a classified box at compile time", () => {
    const accepted: Expect<SafeLogRejectsClassified> = true;
    expect(accepted).toBe(true);
  });

  it("writes strings and counts dropped non-strings without echoing them", async () => {
    const sentinel = "drop-me@example.com";
    const box = parseEmail(sentinel);
    const logs: string[] = [];
    const warnings: string[] = [];
    const layer = makeLogger(logs, warnings);
    const before = readDroppedLogCount();
    await Effect.runPromise(safeLog("kept").pipe(Effect.provide(layer)));
    await Effect.runPromise(safeLogRuntime(box).pipe(Effect.provide(layer)));
    await Effect.runPromise(safeLogRuntime(42).pipe(Effect.provide(layer)));
    expect(logs).toEqual(["kept"]);
    expect(readDroppedLogCount()).toBe(before + 2);
    expect(warnings).toHaveLength(2);
    const warningText = warnings.join("\n");
    expect(warningText).toContain("dropped=");
    expect(warningText).toContain(`dropped=${String(before + 1)}`);
    expect(warningText).toContain(`dropped=${String(before + 2)}`);
    expect(warningText).not.toContain(sentinel);
    expect(logs.join("\n")).not.toContain(sentinel);
  });
});
