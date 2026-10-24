import { Effect } from "effect";
import { IndependenceError } from "./errors.js";

export interface ReviewerIdentity {
  readonly role: "independent-reviewer";
  readonly model: string;
  readonly sessionId: string;
  readonly authorModel: string | null;
}

const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export interface IdentityInput {
  readonly reviewerModel: string;
  readonly authorModel: string;
  readonly authorSessionId: string;
  readonly sessionId: string;
}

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
  if (!UUID_V4.test(input.sessionId)) {
    return Effect.fail(
      new IndependenceError({
        details: "reviewer session must be a new UUID v4",
      }),
    );
  }
  const authorModel = input.authorModel.trim();
  if (authorModel.length > 0 && authorModel.toLowerCase() === model.toLowerCase()) {
    return Effect.fail(
      new IndependenceError({
        details: "reviewer model must differ from IRONCAGE_AUTHOR_MODEL",
      }),
    );
  }
  const authorSession = input.authorSessionId.trim();
  if (authorSession.length > 0 && authorSession.toLowerCase() === input.sessionId.toLowerCase()) {
    return Effect.fail(
      new IndependenceError({
        details: "reviewer session must differ from IRONCAGE_AUTHOR_SESSION",
      }),
    );
  }
  const identity: ReviewerIdentity = {
    role: "independent-reviewer",
    model,
    sessionId: input.sessionId,
    authorModel: authorModel.length === 0 ? null : authorModel,
  };
  return Effect.succeed(identity);
};
