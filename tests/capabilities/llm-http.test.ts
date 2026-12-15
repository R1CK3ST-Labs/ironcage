import { Cause, Effect, Exit, Fiber, Layer, Option } from "effect";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  executeAuthorizedHttp,
  executeHttps,
  HttpTransport,
  HttpTransportError,
  LLM_HTTP_ACTOR,
  type ExecuteHttpsOptions,
  type HttpCall,
} from "../../src/capabilities/llm-http.js";
import {
  DEFAULT_REACHABILITY_TIMEOUT_MS,
  probeHttps,
} from "../../src/capabilities/reachability.js";
import {
  DEFAULT_MAX_SECRET_BYTES,
  executeSecretCommand,
  SecretExecError,
} from "../../src/capabilities/secret-exec.js";
import { AuditLog, Clock, makeMemoryAuditLog } from "../../src/security/audit.js";
import { ClassifiedToken } from "../../src/security/pii.js";
import { REDACTED_TOKEN } from "../../src/security/redact.js";

const sampleCredential = "ironcage-review-test-key";
const fixedTime = "2026-10-24T03:00:00.000Z";

const token = (): ClassifiedToken => ClassifiedToken.parse(sampleCredential);

const sampleCall = (secret: string): HttpCall => ({
  method: "POST",
  url: "https://api.example.com/v1/complete",
  headers: {
    "content-type": "application/json",
    authorization: `Bearer ${secret}`,
  },
  body: JSON.stringify({ prompt: "review" }),
});

const failureDetails = (exit: Exit.Exit<unknown, unknown>): string => {
  if (!Exit.isFailure(exit)) {
    return "";
  }
  const error = Cause.findErrorOption(exit.cause);
  if (!Option.isSome(error) || !(error.value instanceof HttpTransportError)) {
    return "";
  }
  return error.value.details;
};

describe("capabilities/llm-http transport and audit", () => {
  it("exposes capability defaults and rejects invalid executeHttps options", async () => {
    expect(DEFAULT_HTTP_TIMEOUT_MS).toBe(30_000);
    expect(DEFAULT_MAX_RESPONSE_BYTES).toBe(1_000_000);
    const call = sampleCall("unused");
    const invalidOptions: readonly ExecuteHttpsOptions[] = [
      { timeoutMs: 0 },
      { timeoutMs: -5 },
      { timeoutMs: Number.NaN },
      { maxResponseBytes: 0 },
      { maxResponseBytes: -1 },
      { maxResponseBytes: Number.POSITIVE_INFINITY },
    ];
    for (const options of invalidOptions) {
      const exit = await Effect.runPromiseExit(executeHttps(call, options));
      expect(Exit.isFailure(exit)).toBe(true);
      expect(failureDetails(exit)).toContain("invalid https transport options");
    }
  });

  it("declassifies with audit, forwards options, redacts body, and provides redact helper", async () => {
    const seenCalls: HttpCall[] = [];
    const seenOptions: Array<ExecuteHttpsOptions | undefined> = [];
    const audit = makeMemoryAuditLog();
    const layer = Layer.mergeAll(
      Layer.succeed(HttpTransport, {
        request: (call, options) =>
          Effect.sync(() => {
            seenCalls.push(call);
            seenOptions.push(options);
            return {
              status: 200,
              body: `ok secret=${sampleCredential}`,
            };
          }),
      }),
      Layer.succeed(AuditLog, audit),
      Layer.succeed(Clock, { nowIso: () => fixedTime }),
    );
    const response = await Effect.runPromise(
      executeAuthorizedHttp(token(), sampleCall, {
        timeoutMs: 5_000,
        maxResponseBytes: 2_048,
      }).pipe(Effect.provide(layer)),
    );
    expect(response.status).toBe(200);
    expect(response.body).toBe(`ok secret=${REDACTED_TOKEN}`);
    expect(response.body).not.toContain(sampleCredential);
    expect(response.redact(`decoded ${sampleCredential}`)).toBe(`decoded ${REDACTED_TOKEN}`);
    expect(seenCalls[0]?.headers["authorization"]).toBe(`Bearer ${sampleCredential}`);
    expect(seenOptions[0]).toEqual({ timeoutMs: 5_000, maxResponseBytes: 2_048 });
    const entries = await Effect.runPromise(audit.read());
    expect(entries).toEqual([
      {
        event: "declassify",
        tag: "ClassifiedToken",
        purpose: "auth-handshake",
        actor: LLM_HTTP_ACTOR,
        at: fixedTime,
      },
    ]);
  });
});

describe("capabilities/llm-http redaction and custom auth", () => {
  it("redacts URL-encoded and base64 copies echoed by a transport error", async () => {
    const echoed = "ironcage-plus+slash/pad=end";
    const encoded = encodeURIComponent(echoed);
    const encoded64 = Buffer.from(echoed, "utf8").toString("base64");
    const audit = makeMemoryAuditLog();
    const failingLayer = Layer.mergeAll(
      Layer.succeed(HttpTransport, {
        request: () =>
          Effect.fail(
            new HttpTransportError({ details: `socket ${encoded} blob ${encoded64} raw ${echoed}` }),
          ),
      }),
      Layer.succeed(AuditLog, audit),
      Layer.succeed(Clock, { nowIso: () => fixedTime }),
    );
    const transportExit = await Effect.runPromiseExit(
      executeAuthorizedHttp(ClassifiedToken.parse(echoed), sampleCall).pipe(
        Effect.provide(failingLayer),
      ),
    );
    const details = failureDetails(transportExit);
    expect(details.includes(REDACTED_TOKEN)).toBe(true);
    expect(details.includes(echoed)).toBe(false);
    expect(details.includes(encoded)).toBe(false);
    expect(details.includes(encoded64)).toBe(false);
  });

  it("returns a fixed tagged refusal message without revealing the token when declassify fails", async () => {
    const echoed = "ironcage-plus+slash/pad=end";
    const sealed = ClassifiedToken.parse(echoed);

    const audit = makeMemoryAuditLog();
    const layer = Layer.mergeAll(
      Layer.succeed(HttpTransport, {
        request: () => Effect.succeed({ status: 200, body: "ok" }),
      }),
      Layer.succeed(AuditLog, audit),
      Layer.succeed(Clock, { nowIso: () => echoed }),
    );
    const exit = await Effect.runPromiseExit(
      executeAuthorizedHttp(sealed, sampleCall).pipe(Effect.provide(layer)),
    );
    const details = failureDetails(exit);
    expect(details.includes(echoed)).toBe(false);
    expect(details).toBe("credential declassification refused (AuditError)");
    expect(await Effect.runPromise(audit.read())).toHaveLength(0);
  });

  it("redacts secrets from HttpTransportError and fails closed on forged tokens", async () => {
    const audit = makeMemoryAuditLog();
    const failingLayer = Layer.mergeAll(
      Layer.succeed(HttpTransport, {
        request: () => Effect.fail(new HttpTransportError({ details: `socket ${sampleCredential}` })),
      }),
      Layer.succeed(AuditLog, audit),
      Layer.succeed(Clock, { nowIso: () => fixedTime }),
    );
    const transportExit = await Effect.runPromiseExit(
      executeAuthorizedHttp(token(), sampleCall).pipe(Effect.provide(failingLayer)),
    );
    expect(Exit.isFailure(transportExit)).toBe(true);
    const details = failureDetails(transportExit);
    expect(details).toContain(REDACTED_TOKEN);
    expect(details).not.toContain(sampleCredential);

    const forged: ClassifiedToken = {
      _tag: "ClassifiedToken",
      toJSON: () => "",
      toString: () => "",
      valueOf: () => "",
    };
    const forgedExit = await Effect.runPromiseExit(
      executeAuthorizedHttp(forged, sampleCall).pipe(Effect.provide(failingLayer)),
    );
    expect(Exit.isFailure(forgedExit)).toBe(true);
    expect(failureDetails(forgedExit)).toContain("not issued");
  });

  it("supports custom auth headers such as x-goog-api-key and redacts them", async () => {
    const seenCalls: HttpCall[] = [];
    const audit = makeMemoryAuditLog();
    const layer = Layer.mergeAll(
      Layer.succeed(HttpTransport, {
        request: (call) =>
          Effect.sync(() => {
            seenCalls.push(call);
            return { status: 200, body: `echo=${sampleCredential}` };
          }),
      }),
      Layer.succeed(AuditLog, audit),
      Layer.succeed(Clock, { nowIso: () => fixedTime }),
    );
    const response = await Effect.runPromise(
      executeAuthorizedHttp(token(), (secret) => ({
        method: "POST",
        url: "https://api.example.com/v1beta/models/m:generateContent",
        headers: { "content-type": "application/json", "x-goog-api-key": secret },
        body: JSON.stringify({ prompt: "review" }),
      })).pipe(Effect.provide(layer)),
    );
    expect(seenCalls[0]?.headers["x-goog-api-key"]).toBe(sampleCredential);
    expect(seenCalls[0]?.url).not.toContain(sampleCredential);
    expect(seenCalls[0]?.body).not.toContain(sampleCredential);
    expect(response.body).toBe(`echo=${REDACTED_TOKEN}`);
  });

  it("cancels executeHttps cleanly on Fiber.interrupt without hanging", async () => {
    const exit = await Effect.runPromise(
      Effect.gen(function* () {
        const fiber = yield* Effect.forkChild(
          executeHttps(
            {
              method: "POST",
              url: "https://api.example.com/v1beta/decisions",
              headers: { "content-type": "application/json" },
              body: "{}",
            },
            {
              timeoutMs: 5_000,
              maxResponseBytes: 1024,
              lookup: () => new Promise(() => undefined),
            },
          ),
        );
        yield* Fiber.interrupt(fiber);
        return yield* Fiber.await(fiber);
      }),
    );
    expect(Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)).toBe(true);
  });

  it("blocks internal literals, documentation CIDRs, and private DNS answers in executeHttps", async () => {
    let lookupCalled = 0;
    for (const blockedUrl of [
      "https://[::ffff:127.0.0.1]/v1",
      "https://0.0.0.0/v1",
      "https://localhost./v1",
      "https://[fd00::1]/v1",
      "https://192.0.2.1/v1",
      "https://198.51.100.1/v1",
      "https://203.0.113.1/v1",
    ]) {
      const exit = await Effect.runPromiseExit(
        executeHttps(
          {
            method: "POST",
            url: blockedUrl,
            headers: { "content-type": "application/json" },
            body: "{}",
          },
          {
            lookup: () => {
              lookupCalled += 1;
              return Promise.resolve([{ address: "93.184.216.34", family: 4 }]);
            },
          },
        ),
      );
      expect(Exit.isFailure(exit)).toBe(true);
      expect(failureDetails(exit)).toContain("public host");
    }
    expect(lookupCalled).toBe(0);

    for (const [host, resolved] of [
      ["127.0.0.1.nip.io", [{ address: "127.0.0.1", family: 4 }] as const],
      ["localtest.me", [{ address: "0.0.0.0", family: 4 }] as const],
      ["169.254.169.254.sslip.io", [{ address: "169.254.169.254", family: 4 }] as const],
      ["cgnat.example.com", [{ address: "100.64.0.10", family: 4 }] as const],
      ["doc1.example.com", [{ address: "192.0.2.5", family: 4 }] as const],
      ["doc2.example.com", [{ address: "198.51.100.5", family: 4 }] as const],
      ["doc3.example.com", [{ address: "203.0.113.5", family: 4 }] as const],
      ["mapped.example.com", [{ address: "::ffff:127.0.0.1", family: 6 }] as const],
      ["ula.example.com", [{ address: "fd12:3456::1", family: 6 }] as const],
      [
        "mixed.example.com",
        [
          { address: "93.184.216.34", family: 4 },
          { address: "10.0.0.5", family: 4 },
        ] as const,
      ],
    ] as const) {
      const exit = await Effect.runPromiseExit(
        executeHttps(
          {
            method: "POST",
            url: `https://${host}/v1`,
            headers: { "content-type": "application/json" },
            body: "{}",
          },
          { lookup: () => Promise.resolve(resolved) },
        ),
      );
      expect(Exit.isFailure(exit)).toBe(true);
      expect(failureDetails(exit)).toContain("non-public address");
    }
  });
  it("blocks RFC 9637 3fff::/20 prefix, enforces pre-DNS timeout in executeHttps and probeHttps, and rejects non-public URLs/DNS in probeHttps (security-5)", async () => {
    // 1. 3fff::/20 RFC 9637 documentation prefix rejected as literal URL and DNS answer
    for (const blockedUrl of ["https://[3fff::1]/v1", "https://[3fff:0fff::1]/v1"]) {
      const exit = await Effect.runPromiseExit(
        executeHttps(
          {
            method: "POST",
            url: blockedUrl,
            headers: { "content-type": "application/json" },
            body: "{}",
          },
          { lookup: () => Promise.resolve([{ address: "127.0.0.1", family: 4 }]) },
        ),
      );
      expect(Exit.isFailure(exit)).toBe(true);
      expect(failureDetails(exit)).toContain("public host");
    }

    for (const docAddr of ["3fff::1", "3fff:0fff::abcd"]) {
      const exit = await Effect.runPromiseExit(
        executeHttps(
          {
            method: "POST",
            url: "https://rfc9637.example.com/v1",
            headers: { "content-type": "application/json" },
            body: "{}",
          },
          { lookup: () => Promise.resolve([{ address: docAddr, family: 6 }]) },
        ),
      );
      expect(Exit.isFailure(exit)).toBe(true);
      expect(failureDetails(exit)).toContain("non-public address");
    }

    // 2. Pre-DNS timeout in executeHttps (slow lookup resolves at 150ms > 30ms timeout)
    const slowLookup = (): Promise<readonly [{ readonly address: string; readonly family: 4 }]> =>
      new Promise((resolve) => {
        setTimeout(() => {
          resolve([{ address: "127.0.0.1", family: 4 }]);
        }, 150);
      });

    const slowHttpExit = await Effect.runPromiseExit(
      executeHttps(
        {
          method: "POST",
          url: "https://slow-dns.example.com/v1",
          headers: { "content-type": "application/json" },
          body: "{}",
        },
        { timeoutMs: 30, lookup: slowLookup },
      ),
    );
    expect(Exit.isFailure(slowHttpExit)).toBe(true);
    expect(failureDetails(slowHttpExit)).toContain("timed out");

    // 3. Pre-DNS timeout in probeHttps
    const slowProbe = await Effect.runPromise(
      probeHttps("https://slow-dns.example.com/v1", { timeoutMs: 30, lookup: slowLookup }),
    );
    expect(slowProbe).toEqual({
      outcome: "unreachable",
      httpStatus: null,
      reason: "timeout",
    });

    // 4. Non-public literal URL and non-public DNS rejection in probeHttps
    let probeLookupCalls = 0;
    const literalPrivateProbe = await Effect.runPromise(
      probeHttps("https://[3fff::1]/v1", {
        timeoutMs: 500,
        lookup: () => {
          probeLookupCalls += 1;
          return Promise.resolve([{ address: "93.184.216.34", family: 4 }]);
        },
      }),
    );
    expect(literalPrivateProbe).toEqual({
      outcome: "unreachable",
      httpStatus: null,
      reason: "connection",
    });
    expect(probeLookupCalls).toBe(0);

    const dnsPrivateProbe = await Effect.runPromise(
      probeHttps("https://rebind.example.com/v1", {
        timeoutMs: 500,
        lookup: () => {
          probeLookupCalls += 1;
          return Promise.resolve([{ address: "169.254.169.254", family: 4 }]);
        },
      }),
    );
    expect(dnsPrivateProbe).toEqual({
      outcome: "unreachable",
      httpStatus: null,
      reason: "connection",
    });
    expect(probeLookupCalls).toBe(1);
  });
});

describe("capabilities reachability & secret-exec option bounds", () => {
  it("validates timeoutMs in probeHttps and exposes capability default", async () => {
    expect(DEFAULT_REACHABILITY_TIMEOUT_MS).toBe(10_000);
    for (const timeoutMs of [0, -1, Number.NaN]) {
      const result = await Effect.runPromise(
        probeHttps("https://example.com", { timeoutMs }),
      );
      expect(result).toEqual({
        outcome: "unreachable",
        httpStatus: null,
        reason: "timeout",
      });
    }
  });

  it("validates maxBytes and timeoutMs in executeSecretCommand", async () => {
    expect(DEFAULT_MAX_SECRET_BYTES).toBe(4_096);
    for (const bad of [
      { command: "", args: [], stdin: "", timeoutMs: 1_000 },
      { command: "node", args: [], stdin: "", timeoutMs: 0 },
      { command: "node", args: [], stdin: "", timeoutMs: Number.NaN },
      { command: "node", args: [], stdin: "", timeoutMs: 1_000, maxBytes: 0 },
      { command: "node", args: [], stdin: "", timeoutMs: 1_000, maxBytes: -10 },
      { command: "node", args: [], stdin: "", timeoutMs: 1_000, maxBytes: Number.NaN },
    ]) {
      const exit = await Effect.runPromiseExit(executeSecretCommand(bad));
      expect(Exit.isFailure(exit)).toBe(true);
      if (Exit.isFailure(exit)) {
        const error = Cause.findErrorOption(exit.cause);
        expect(Option.isSome(error)).toBe(true);
        if (Option.isSome(error)) {
          expect(error.value).toBeInstanceOf(SecretExecError);
          if (error.value instanceof SecretExecError) {
            expect(error.value.code).toBe("spawn-failed");
          }
        }
      }
    }
  });
});
