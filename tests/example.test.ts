import { Effect, Exit, Layer } from "effect";
import { describe, expect, it } from "vitest";
import { Logger } from "../src/capabilities/logger.js";
import { processUserPayload, runnableWorkflow } from "../src/example.js";
import { AuditLogLive, ClockLive } from "../src/security/audit.js";

describe("example workflow", () => {
  it("validates a payload through the live capability stack", async () => {
    const payload = await Effect.runPromise(runnableWorkflow);
    expect(payload.id).toBe("usr_1024");
    expect(payload.email._tag).toBe("ClassifiedEmail");
    expect(payload.token._tag).toBe("ClassifiedToken");
    expect(JSON.stringify(payload)).not.toContain("operator@ironcage.dev");
    expect(JSON.stringify(payload)).not.toContain("sec_tok_84920491");
  });

  it("fails closed on an invalid payload", async () => {
    const layer = Layer.mergeAll(LoggerLiveStandIn(), ClockLive, AuditLogLive.pipe(Layer.provide(LoggerLiveStandIn())));
    const exit = await Effect.runPromiseExit(processUserPayload({ id: "" }).pipe(Effect.provide(layer)));
    expect(Exit.isFailure(exit)).toBe(true);
  });
});

const LoggerLiveStandIn = () =>
  Layer.succeed(Logger, {
    log: () => Effect.void,
    info: () => Effect.void,
    warn: () => Effect.void,
    error: () => Effect.void,
  });
