import { Effect, Exit } from "effect";
import { describe, expect, it } from "vitest";
import {
  buildAuthorManifest,
  parseAuthorManifest,
  parsePrMetadata,
  renderAuthorManifest,
  resolveAuthor,
  type AuthorManifest,
} from "../../src/review/author-manifest.js";
import { renderFailure } from "../../src/review/errors.js";

const leakedSample = "sk-leaked-ironcage-author-fixture";
const SESSION = "22222222-2222-4222-8222-222222222222";

const details = (exit: Exit.Exit<unknown, unknown>): string => {
  if (!Exit.isFailure(exit)) {
    return "";
  }
  return renderFailure(exit.cause);
};

const manifest = (model: string, sessionId: string): AuthorManifest => ({
  schema: "ironcage.author/v1",
  model,
  sessionId,
});

describe("author manifest", () => {
  it("round-trips a manifest and rejects extra fields without echoing them", async () => {
    const built = await Effect.runPromise(buildAuthorManifest("cursor-author", SESSION));
    const text = renderAuthorManifest(built);
    const parsed = await Effect.runPromise(parseAuthorManifest(text));
    expect(parsed).toEqual(manifest("cursor-author", SESSION));
    expect(text.includes(leakedSample)).toBe(false);

    const extra = JSON.stringify({
      schema: "ironcage.author/v1",
      model: "cursor-author",
      sessionId: SESSION,
      secret: leakedSample,
    });
    const rejected = await Effect.runPromiseExit(parseAuthorManifest(extra));
    const message = details(rejected);
    expect(message).toContain("ironcage.author/v1");
    expect(message.includes(leakedSample)).toBe(false);
  });

  it("prefers the manifest over pull-request metadata and the environment", async () => {
    const metadata = await Effect.runPromise(
      parsePrMetadata(
        [
          "Reviewed by hand.",
          "Ironcage-Author-Model: pr-model",
          `Ironcage-Author-Session: ${SESSION}`,
        ].join("\n"),
      ),
    );
    expect(metadata.present).toBe(true);
    const selected = resolveAuthor({
      manifest: manifest("manifest-model", "manifest-session"),
      prMetadata: metadata,
      envModel: "env-model",
      envSession: "env-session",
    });
    expect(selected).toEqual({
      source: "manifest",
      model: "manifest-model",
      sessionId: "manifest-session",
    });

    const fromPr = resolveAuthor({
      manifest: null,
      prMetadata: metadata,
      envModel: "env-model",
      envSession: "env-session",
    });
    expect(fromPr.source).toBe("pr-metadata");
    expect(fromPr.model).toBe("pr-model");

    const fromEnv = resolveAuthor({
      manifest: null,
      prMetadata: null,
      envModel: "env-model",
      envSession: "",
    });
    expect(fromEnv).toEqual({ source: "env", model: "env-model", sessionId: "" });

    const absent = resolveAuthor({
      manifest: null,
      prMetadata: { model: null, sessionId: null, present: false },
      envModel: "  ",
      envSession: "",
    });
    expect(absent.source).toBe("none");
  });

  it("rejects a repeated pull-request field without copying the value", async () => {
    const exit = await Effect.runPromiseExit(
      parsePrMetadata(
        `Ironcage-Author-Model: ${leakedSample}\nIroncage-Author-Model: other-model\n`,
      ),
    );
    const message = details(exit);
    expect(message).toContain("repeats an author field");
    expect(message.includes(leakedSample)).toBe(false);
  });
});
