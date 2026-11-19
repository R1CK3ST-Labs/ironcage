import { Effect } from "effect";
import { isValidAuthorField, type AuthorSource } from "./author-manifest.js";
import { IndependenceError } from "./errors.js";

export interface ReviewerIdentity {
  readonly role: "independent-reviewer";
  readonly model: string;
  readonly sessionId: string;
  readonly authorModel: string | null;
  readonly authorSessionId: string | null;
  readonly authorSource: AuthorSource;
}

const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export interface IdentityInput {
  readonly reviewerModel: string;
  readonly authorModel: string;
  readonly authorSessionId: string;
  readonly authorSource: AuthorSource;
  readonly sessionId: string;
}

const modelSourceLabel = (source: AuthorSource): string => {
  if (source === "manifest") {
    return "the author manifest";
  }
  if (source === "pr-metadata") {
    return "pull request metadata";
  }
  if (source === "env") {
    return "IRONCAGE_AUTHOR_MODEL";
  }
  return "the author record";
};

const sessionSourceLabel = (source: AuthorSource): string => {
  if (source === "manifest") {
    return "the author manifest";
  }
  if (source === "pr-metadata") {
    return "pull request metadata";
  }
  if (source === "env") {
    return "IRONCAGE_AUTHOR_SESSION";
  }
  return "the author record";
};

/**
 * The reviewer is a new session on a caller-supplied model.
 *
 * The session id is minted by the CLI for this run. It is refused when it
 * matches the author session, and the model is refused when it matches the
 * author model. An omitted author model still gets a fresh session.
 */
export const establishIdentity = (
  input: IdentityInput,
): Effect.Effect<ReviewerIdentity, IndependenceError> => {
  const model = input.reviewerModel.trim();
  if (model.length === 0) {
    return Effect.fail(
      new IndependenceError({ details: "IRONCAGE_REVIEW_MODEL is not set" }),
    );
  }
  if (!isValidAuthorField(model)) {
    return Effect.fail(
      new IndependenceError({
        details: "IRONCAGE_REVIEW_MODEL must be a valid identifier",
      }),
    );
  }
  if (!UUID_V4.test(input.sessionId)) {
    return Effect.fail(
      new IndependenceError({
        details: "reviewer session must be a new UUID v4",
      }),
    );
  }
  const authorModel = input.authorModel.trim();
  if (authorModel.length > 0 && !isValidAuthorField(authorModel)) {
    return Effect.fail(
      new IndependenceError({
        details: `${modelSourceLabel(input.authorSource)} must be a valid identifier`,
      }),
    );
  }
  if (authorModel.length > 0 && authorModel.toLowerCase() === model.toLowerCase()) {
    return Effect.fail(
      new IndependenceError({
        details: `reviewer model must differ from ${modelSourceLabel(input.authorSource)}`,
      }),
    );
  }
  const authorSession = input.authorSessionId.trim();
  if (authorSession.length > 0 && !isValidAuthorField(authorSession)) {
    return Effect.fail(
      new IndependenceError({
        details: `${sessionSourceLabel(input.authorSource)} must be a valid identifier`,
      }),
    );
  }
  if (authorSession.length > 0 && authorSession.toLowerCase() === input.sessionId.toLowerCase()) {
    return Effect.fail(
      new IndependenceError({
        details: `reviewer session must differ from ${sessionSourceLabel(input.authorSource)}`,
      }),
    );
  }
  const identity: ReviewerIdentity = {
    role: "independent-reviewer",
    model,
    sessionId: input.sessionId,
    authorModel: authorModel.length === 0 ? null : authorModel,
    authorSessionId: authorSession.length === 0 ? null : authorSession,
    authorSource: input.authorSource,
  };
  return Effect.succeed(identity);
};
