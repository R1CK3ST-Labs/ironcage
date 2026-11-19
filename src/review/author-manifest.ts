import { Effect, type Schema } from "effect";
import { z } from "zod";
import { AuthorManifestError, JsonParseError } from "./errors.js";
import { parseJsonValue } from "./json.js";
import { MAX_AUTHOR_FIELD_LENGTH } from "./limits.js";

export const AUTHOR_MANIFEST_SCHEMA = "ironcage.author/v1";

export const AUTHOR_MANIFEST_FILENAME = "ironcage.author.json";

export const PR_AUTHOR_MODEL_KEY = "Ironcage-Author-Model";

export const PR_AUTHOR_SESSION_KEY = "Ironcage-Author-Session";

export type AuthorSource = "manifest" | "pr-metadata" | "env" | "none";

export interface AuthorManifest {
  readonly schema: typeof AUTHOR_MANIFEST_SCHEMA;
  readonly model: string;
  readonly sessionId: string;
}

export interface AuthorRecord {
  readonly source: AuthorSource;
  readonly model: string;
  readonly sessionId: string;
}

export interface PrAuthorMetadata {
  readonly model: string | null;
  readonly sessionId: string | null;
  readonly present: boolean;
}

export interface AuthorHints {
  readonly manifest: AuthorManifest | null;
  readonly prMetadata: PrAuthorMetadata | null;
  readonly envModel: string;
  readonly envSession: string;
}

const ManifestSchema = z.object({
  schema: z.literal(AUTHOR_MANIFEST_SCHEMA),
  model: z.string(),
  sessionId: z.string(),
});

const MANIFEST_KEYS = ["schema", "model", "sessionId"];

const isRecord = (value: Schema.MutableJson): value is Schema.MutableJsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const AUTHOR_FIELD_PATTERN = /^[A-Za-z0-9._:/@-]+$/;

export const isValidAuthorField = (value: string): boolean =>
  value.length > 0 &&
  value.length <= MAX_AUTHOR_FIELD_LENGTH &&
  AUTHOR_FIELD_PATTERN.test(value);

const fieldOk = isValidAuthorField;

const manifestFromRecord = (
  value: Schema.MutableJsonObject,
): Effect.Effect<AuthorManifest, AuthorManifestError> => {
  for (const key of Object.keys(value)) {
    if (!MANIFEST_KEYS.includes(key)) {
      return Effect.fail(
        new AuthorManifestError({
          details: "author manifest did not match ironcage.author/v1",
        }),
      );
    }
  }
  const parsed = ManifestSchema.safeParse(value);
  if (!parsed.success) {
    return Effect.fail(
      new AuthorManifestError({
        details: "author manifest did not match ironcage.author/v1",
      }),
    );
  }
  if (!fieldOk(parsed.data.model) || !fieldOk(parsed.data.sessionId)) {
    return Effect.fail(
      new AuthorManifestError({
        details: "author manifest model and session must be single-line text",
      }),
    );
  }
  const manifest: AuthorManifest = {
    schema: AUTHOR_MANIFEST_SCHEMA,
    model: parsed.data.model,
    sessionId: parsed.data.sessionId,
  };
  return Effect.succeed(manifest);
};

/** Parse `ironcage.author.json`. Failures name the problem and not the file text. */
export const parseAuthorManifest = (
  text: string,
): Effect.Effect<AuthorManifest, AuthorManifestError> =>
  Effect.gen(function* () {
    const json = yield* parseJsonValue(text).pipe(
      Effect.mapError(
        (error: JsonParseError) => new AuthorManifestError({ details: error.details }),
      ),
    );
    if (!isRecord(json)) {
      return yield* Effect.fail(
        new AuthorManifestError({
          details: "author manifest did not match ironcage.author/v1",
        }),
      );
    }
    return yield* manifestFromRecord(json);
  });

export const buildAuthorManifest = (
  model: string,
  sessionId: string,
): Effect.Effect<AuthorManifest, AuthorManifestError> => {
  if (!fieldOk(model) || !fieldOk(sessionId)) {
    return Effect.fail(
      new AuthorManifestError({
        details: "author model and session must be single-line text",
      }),
    );
  }
  const manifest: AuthorManifest = {
    schema: AUTHOR_MANIFEST_SCHEMA,
    model,
    sessionId,
  };
  return Effect.succeed(manifest);
};

export const renderAuthorManifest = (manifest: AuthorManifest): string =>
  `${JSON.stringify(
    {
      schema: manifest.schema,
      model: manifest.model,
      sessionId: manifest.sessionId,
    },
    null,
    2,
  )}\n`;

const emptyMetadata = (): PrAuthorMetadata => ({
  model: null,
  sessionId: null,
  present: false,
});

/**
 * Read author lines from a pull-request body.
 *
 * Other lines are ignored. A repeated key is an error, and the line value is
 * not copied into the error text.
 */
export const parsePrMetadata = (
  text: string,
): Effect.Effect<PrAuthorMetadata, AuthorManifestError> => {
  if (text.trim().length === 0) {
    return Effect.succeed(emptyMetadata());
  }
  let model: string | null = null;
  let sessionId: string | null = null;
  let sawModel = false;
  let sawSession = false;
  for (const line of text.split("\n")) {
    const trimmed = line.endsWith("\r") ? line.slice(0, -1) : line;
    const separator = trimmed.indexOf(":");
    if (separator <= 0) {
      continue;
    }
    const key = trimmed.slice(0, separator).trim();
    const rawValue = trimmed.slice(separator + 1).trim();
    if (key !== PR_AUTHOR_MODEL_KEY && key !== PR_AUTHOR_SESSION_KEY) {
      continue;
    }
    if (key === PR_AUTHOR_MODEL_KEY && sawModel) {
      return Effect.fail(
        new AuthorManifestError({
          details: "pull request metadata repeats an author field",
        }),
      );
    }
    if (key === PR_AUTHOR_SESSION_KEY && sawSession) {
      return Effect.fail(
        new AuthorManifestError({
          details: "pull request metadata repeats an author field",
        }),
      );
    }
    if (!fieldOk(rawValue)) {
      return Effect.fail(
        new AuthorManifestError({
          details: "pull request metadata author field is empty or not a single line",
        }),
      );
    }
    if (key === PR_AUTHOR_MODEL_KEY) {
      sawModel = true;
      model = rawValue;
    } else {
      sawSession = true;
      sessionId = rawValue;
    }
  }
  if (!sawModel && !sawSession) {
    return Effect.succeed(emptyMetadata());
  }
  return Effect.succeed({ model, sessionId, present: true });
};

/**
 * Pick one author record.
 *
 * The manifest wins over pull-request metadata, which wins over the
 * environment. Fields are not mixed across sources.
 */
export const resolveAuthor = (
  hints: AuthorHints,
): Effect.Effect<AuthorRecord, AuthorManifestError> => {
  if (hints.manifest !== null) {
    if (!fieldOk(hints.manifest.model) || !fieldOk(hints.manifest.sessionId)) {
      return Effect.fail(
        new AuthorManifestError({
          details: "author manifest model and session must be valid identifiers",
        }),
      );
    }
    return Effect.succeed({
      source: "manifest",
      model: hints.manifest.model,
      sessionId: hints.manifest.sessionId,
    });
  }
  if (hints.prMetadata !== null && hints.prMetadata.present) {
    if (
      (hints.prMetadata.model !== null && !fieldOk(hints.prMetadata.model)) ||
      (hints.prMetadata.sessionId !== null && !fieldOk(hints.prMetadata.sessionId))
    ) {
      return Effect.fail(
        new AuthorManifestError({
          details: "pull request metadata author field must be a valid identifier",
        }),
      );
    }
    return Effect.succeed({
      source: "pr-metadata",
      model: hints.prMetadata.model ?? "",
      sessionId: hints.prMetadata.sessionId ?? "",
    });
  }
  const envModel = hints.envModel.trim();
  const envSession = hints.envSession.trim();
  if (envModel.length > 0 || envSession.length > 0) {
    if (
      (envModel.length > 0 && !fieldOk(envModel)) ||
      (envSession.length > 0 && !fieldOk(envSession))
    ) {
      return Effect.fail(
        new AuthorManifestError({
          details: "author environment field must be a valid identifier",
        }),
      );
    }
    return Effect.succeed({ source: "env", model: envModel, sessionId: envSession });
  }
  return Effect.succeed({ source: "none", model: "", sessionId: "" });
};
