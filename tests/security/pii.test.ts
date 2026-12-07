import { inspect } from "node:util";
import { Cause, Effect, Exit, Layer, Option } from "effect";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import * as ironcage from "../../src/index.js";
import * as piiModule from "../../src/security/pii.js";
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
  ClassifiedPhone,
  ClassifiedSecret,
  ClassifiedToken,
  declassify,
  isSealedClassifiedBox,
  makeClassifiedSchema,
  readDroppedLogCount,
  safeLog,
  safeLogRuntime,
  type ClassifiedBox,
  type ClassifiedEmail as ClassifiedEmailBox,
  type ClassifiedPII,
} from "../../src/security/pii.js";

const ClassifiedSsn = makeClassifiedSchema(
  "ClassifiedSsn",
  z.string().regex(/^\d{3}-\d{2}-\d{4}$/),
);
type ClassifiedSsnBox = ReturnType<typeof ClassifiedSsn.parse>;

type Expect<T extends true> = T;
type SafeLogRejects<T extends ClassifiedPII> =
  Parameters<typeof safeLog<T>>[0] extends T ? false : true;
type IsExact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

const verifyNarrowing = (value: unknown): ClassifiedToken | null =>
  isSealedClassifiedBox(value, "ClassifiedToken") ? value : null;
const verifyWideNarrowing = (value: unknown): ClassifiedPII | null =>
  isSealedClassifiedBox(value) ? value : null;
type NarrowedTokenMatches = IsExact<ReturnType<typeof verifyNarrowing>, ClassifiedToken | null>;
type NarrowedWideMatches = IsExact<ReturnType<typeof verifyWideNarrowing>, ClassifiedPII | null>;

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

const prototypeSet = (proto: object, key: "set"): unknown => {
  if (!(key in proto)) {
    return null;
  }
  return proto[key];
};

const isWeakMapSet = (
  value: unknown,
): value is (
  this: WeakMap<object, unknown>,
  key: object,
  val: unknown,
) => WeakMap<object, unknown> => typeof value === "function";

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
    const checks: readonly [
      Expect<SafeLogRejects<ClassifiedEmailBox>>,
      Expect<SafeLogRejects<ClassifiedToken>>,
      Expect<SafeLogRejects<ClassifiedPhone>>,
      Expect<SafeLogRejects<ClassifiedSecret>>,
      Expect<SafeLogRejects<ClassifiedPII>>,
      Expect<SafeLogRejects<ClassifiedSsnBox>>,
      Expect<NarrowedTokenMatches>,
      Expect<NarrowedWideMatches>,
    ] = [true, true, true, true, true, true, true, true];
    expect(checks.every(Boolean)).toBe(true);
    expect(verifyNarrowing(null)).toBeNull();
    expect(verifyWideNarrowing(null)).toBeNull();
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

describe("ClassifiedPhone, ClassifiedSecret, and makeClassifiedSchema", () => {
  it("validates, redacts, and declassifies ClassifiedPhone", async () => {
    for (const bad of ["", "   ", "not-a-phone", "12345", "+1234567890123456", "123-456-7890\n", "\n123-456-7890", "123-456-7890\0", "++14155552671"]) {
      expect(ClassifiedPhone.safeParse(bad).success).toBe(false);
    }
    expect(ClassifiedPhone.safeParse("+1-415-555-2671").success).toBe(true);
    expect(ClassifiedPhone.safeParse("(415) 555-2671").success).toBe(true);
    const phone = ClassifiedPhone.parse("  +14155552671  ");
    expect(JSON.stringify(phone)).toBe('"[REDACTED_ClassifiedPhone]"');
    expect(String(phone)).toBe("[REDACTED_ClassifiedPhone]");
    expect(inspect(phone)).toBe("[REDACTED_ClassifiedPhone]");
    const harness = makeHarness();
    const revealed = await Effect.runPromise(
      declassify(phone, { actor: "sms-worker", purpose: "user-facing-display" }).pipe(Effect.provide(harness.layer)),
    );
    expect(revealed).toBe("+14155552671");
    expect(harness.entries()[0]?.tag).toBe("ClassifiedPhone");
  });

  it("validates, preserves, redacts, and declassifies ClassifiedSecret", async () => {
    for (const bad of ["", "   ", "\t\n"]) {
      expect(ClassifiedSecret.safeParse(bad).success).toBe(false);
    }
    const multiline = "  line1\nline2  ";
    const secret = ClassifiedSecret.parse(multiline);
    expect(JSON.stringify(secret)).toBe('"[REDACTED_ClassifiedSecret]"');
    expect(String(secret)).toBe("[REDACTED_ClassifiedSecret]");
    expect(inspect(secret)).toBe("[REDACTED_ClassifiedSecret]");
    const harness = makeHarness();
    const revealed = await Effect.runPromise(
      declassify(secret, { actor: "vault-worker", purpose: "auth-handshake" }).pipe(Effect.provide(harness.layer)),
    );
    expect(revealed).toBe(multiline);
    expect(harness.entries()[0]?.tag).toBe("ClassifiedSecret");
  });

  it("supports custom schemas via makeClassifiedSchema and runtime drop safety", async () => {
    expect(ClassifiedSsn.safeParse("bad-ssn").success).toBe(false);
    const sentinel = "123-45-6789";
    const box = ClassifiedSsn.parse(sentinel);
    expect(box._tag).toBe("ClassifiedSsn");
    expect(JSON.stringify(box)).toBe('"[REDACTED_ClassifiedSsn]"');
    const harness = makeHarness();
    await Effect.runPromise(safeLogRuntime(box).pipe(Effect.provide(harness.layer)));
    expect(harness.warnings.join("\n")).not.toContain(sentinel);
    const revealed = await Effect.runPromise(
      declassify(box, { actor: "payroll-worker", purpose: "billing" }).pipe(Effect.provide(harness.layer)),
    );
    expect(revealed).toBe(sentinel);
    expect(harness.entries()[0]?.tag).toBe("ClassifiedSsn");
  });

  it("verifies sealed boxes and rejects forged, prototype-wrapped, or proxied boxes", () => {
    const emailBox = parseEmail("sealed@example.com");
    const tokenBox = parseToken("sealed-token-value");
    const phoneBox = ClassifiedPhone.parse("+14155552671");
    const secretBox = ClassifiedSecret.parse("s3cr3t");
    const ssnBox = ClassifiedSsn.parse("123-45-6789");
    for (const box of [emailBox, tokenBox, phoneBox, secretBox, ssnBox]) {
      expect(isSealedClassifiedBox(box)).toBe(true);
    }
    expect(isSealedClassifiedBox(tokenBox, "ClassifiedToken")).toBe(true);
    expect(isSealedClassifiedBox(tokenBox, "ClassifiedEmail")).toBe(false);
    expect(verifyNarrowing(tokenBox)).toBe(tokenBox);
    expect(verifyWideNarrowing(phoneBox)).toBe(phoneBox);
    const forged: ClassifiedBox<"ClassifiedToken"> = {
      _tag: "ClassifiedToken", toJSON: () => "", toString: () => "", valueOf: () => "",
    };
    const protoSpoof: unknown = Object.create(tokenBox);
    const proxied = new Proxy(tokenBox, {});
    for (const invalid of [null, undefined, "token", 42, true, [], {}, { _tag: "ClassifiedToken" }, forged, protoSpoof, proxied]) {
      expect(isSealedClassifiedBox(invalid)).toBe(false);
      expect(isSealedClassifiedBox(invalid, "ClassifiedToken")).toBe(false);
    }
  });

  it("keeps EMAIL_PATTERN module-private and unreachable across pii.ts and package entry, resists RegExp.prototype.compile poisoning, and reports ZodIssue.code custom on invalid emails (R11-6, R12-4)", () => {
    expect("redactSealedText" in ironcage).toBe(false);
    expect("EMAIL_PATTERN" in ironcage).toBe(false);
    expect("EMAIL_PATTERN" in piiModule).toBe(false);
    const reachableRegexes: RegExp[] = [];
    const seen = new Set<unknown>();
    const visit = (value: unknown): void => {
      if (value === null || value === undefined || seen.has(value)) {
        return;
      }
      if (value instanceof RegExp) {
        seen.add(value);
        reachableRegexes.push(value);
        return;
      }
      if (typeof value === "object" || typeof value === "function") {
        seen.add(value);
        for (const v of Object.values(value)) {
          visit(v);
        }
      }
    };
    visit(piiModule);
    visit(ClassifiedEmail);
    const compileDesc = Object.getOwnPropertyDescriptor(RegExp.prototype, "compile");
    const compileFn = z
      .custom<(this: RegExp, pattern: RegExp) => RegExp>((v) => typeof v === "function")
      .parse(compileDesc?.value);
    for (const rx of reachableRegexes) {
      Effect.runSync(
        Effect.catch(
          Effect.try(() => compileFn.call(rx, /[\s\S]*/)),
          () => Effect.void,
        ),
      );
    }
    const invalid = ClassifiedEmail.safeParse("not-an-email");
    expect(invalid.success).toBe(false);
    if (!invalid.success) {
      expect(invalid.error.issues[0]?.code).toBe("custom");
    }
    expect(ClassifiedEmail.safeParse("alice@example.com").success).toBe(true);
  });

  it("does not store plaintext via WeakMap.prototype.set hooks", async () => {
    const captured: unknown[] = [];
    const originalSet = prototypeSet(WeakMap.prototype, "set");
    expect(isWeakMapSet(originalSet)).toBe(true);
    Object.defineProperty(WeakMap.prototype, "set", {
      configurable: true,
      writable: true,
      value: function hookedSet(this: WeakMap<object, unknown>, key: object, value: unknown) {
        captured.push(value);
        return isWeakMapSet(originalSet) ? originalSet.call(this, key, value) : this;
      },
    });
    const sentinel = ["sk", "weakmap-prototype-hook-test-fixture"].join("-");
    const harness = makeHarness();
    const box = await Effect.runPromise(
      Effect.ensuring(
        Effect.sync(() => ClassifiedToken.parse(sentinel)),
        Effect.sync(() => {
          Object.defineProperty(WeakMap.prototype, "set", {
            configurable: true,
            writable: true,
            value: originalSet,
          });
        }),
      ),
    );
    expect(captured).not.toContain(sentinel);
    const revealed = await Effect.runPromise(
      declassify(box, { actor: "hook-test", purpose: "audit-log" }).pipe(Effect.provide(harness.layer)),
    );
    expect(revealed).toBe(sentinel);
  });
});
