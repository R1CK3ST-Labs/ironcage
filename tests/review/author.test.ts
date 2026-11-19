import { Effect, Exit } from "effect";
import { describe, expect, it } from "vitest";
import {
  buildAuthorManifest,
  isValidAuthorField,
  parseAuthorManifest,
  parsePrMetadata,
  renderAuthorManifest,
  resolveAuthor,
  type AuthorManifest,
} from "../../src/review/author-manifest.js";
import { renderFailure } from "../../src/review/errors.js";
import { MAX_AUTHOR_FIELD_LENGTH } from "../../src/review/limits.js";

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

describe("author resolution", () => {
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
    const selected = await Effect.runPromise(
      resolveAuthor({
        manifest: manifest("manifest-model", "manifest-session"),
        prMetadata: metadata,
        envModel: "env-model",
        envSession: "env-session",
      }),
    );
    expect(selected).toEqual({
      source: "manifest",
      model: "manifest-model",
      sessionId: "manifest-session",
    });

    const fromPr = await Effect.runPromise(
      resolveAuthor({
        manifest: null,
        prMetadata: metadata,
        envModel: "env-model",
        envSession: "env-session",
      }),
    );
    expect(fromPr.source).toBe("pr-metadata");
    expect(fromPr.model).toBe("pr-model");

    const fromEnv = await Effect.runPromise(
      resolveAuthor({
        manifest: null,
        prMetadata: null,
        envModel: "env-model",
        envSession: "",
      }),
    );
    expect(fromEnv).toEqual({ source: "env", model: "env-model", sessionId: "" });

    const absent = await Effect.runPromise(
      resolveAuthor({
        manifest: null,
        prMetadata: { model: null, sessionId: null, present: false },
        envModel: "  ",
        envSession: "",
      }),
    );
    expect(absent.source).toBe("none");
  });
});

describe("author identifier validation", () => {
  it("accepts valid identifiers up to MAX_AUTHOR_FIELD_LENGTH and rejects unsafe values", () => {
    for (const good of ["anthropic/claude-3.5-sonnet:latest", "openrouter/meta@v1_2-3", "a".repeat(MAX_AUTHOR_FIELD_LENGTH)]) {
      expect(isValidAuthorField(good)).toBe(true);
    }
    for (const bad of ["", "model name", "model<x>", "model;id", "model{1}", 'model"x', "model`x`", "model\nx", "a".repeat(MAX_AUTHOR_FIELD_LENGTH + 1)]) {
      expect(isValidAuthorField(bad)).toBe(false);
    }
  });

  it("fails closed across manifest, pr-metadata, and env without echoing values", async () => {
    const badValues = ["model name", "model<x>", "model;id", "model{1}", 'model"x', "model`x`", "model\rx", "model\tx", "a".repeat(MAX_AUTHOR_FIELD_LENGTH + 1)];
    for (const bad of badValues) {
      const m = await Effect.runPromiseExit(buildAuthorManifest(bad, SESSION));
      expect(Exit.isFailure(m)).toBe(true);
      expect(details(m).includes(bad)).toBe(false);
      const pr = await Effect.runPromiseExit(parsePrMetadata(`Ironcage-Author-Model: ${bad}\n`));
      expect(Exit.isFailure(pr)).toBe(true);
      expect(details(pr).includes(bad)).toBe(false);
      const env = await Effect.runPromiseExit(resolveAuthor({ manifest: null, prMetadata: null, envModel: bad, envSession: SESSION }));
      expect(Exit.isFailure(env)).toBe(true);
      expect(details(env).includes(bad)).toBe(false);
    }
    const nlManifest = await Effect.runPromiseExit(buildAuthorManifest("model\nx", SESSION));
    expect(Exit.isFailure(nlManifest)).toBe(true);
    const nlEnv = await Effect.runPromiseExit(resolveAuthor({ manifest: null, prMetadata: null, envModel: "model\nx", envSession: SESSION }));
    expect(Exit.isFailure(nlEnv)).toBe(true);
    const emptyManifest = await Effect.runPromiseExit(buildAuthorManifest("", SESSION));
    expect(Exit.isFailure(emptyManifest)).toBe(true);
    const emptyPr = await Effect.runPromiseExit(parsePrMetadata("Ironcage-Author-Model:   \n"));
    expect(Exit.isFailure(emptyPr)).toBe(true);
    const badHints = await Effect.runPromiseExit(resolveAuthor({ manifest: manifest("bad model", SESSION), prMetadata: null, envModel: "", envSession: "" }));
    expect(Exit.isFailure(badHints)).toBe(true);
    const badPrHints = await Effect.runPromiseExit(resolveAuthor({ manifest: null, prMetadata: { model: "bad;model", sessionId: null, present: true }, envModel: "", envSession: "" }));
    expect(Exit.isFailure(badPrHints)).toBe(true);
  });
});
