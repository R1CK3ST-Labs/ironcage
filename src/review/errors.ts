import { Cause, Data, Option } from "effect";
import { freezeErrorClass } from "../shared/type-guards.js";

export class ChecklistError extends Data.TaggedError("ChecklistError")<{
  readonly details: string;
}> {}
freezeErrorClass(ChecklistError);

export class DiffError extends Data.TaggedError("DiffError")<{
  readonly details: string;
}> {}
freezeErrorClass(DiffError);

export class IndependenceError extends Data.TaggedError("IndependenceError")<{
  readonly details: string;
}> {}
freezeErrorClass(IndependenceError);

export class ReviewConfigError extends Data.TaggedError("ReviewConfigError")<{
  readonly details: string;
}> {}
freezeErrorClass(ReviewConfigError);

export class ReviewProviderError extends Data.TaggedError("ReviewProviderError")<{
  readonly details: string;
}> {}
freezeErrorClass(ReviewProviderError);

export class FindingsError extends Data.TaggedError("FindingsError")<{
  readonly details: string;
}> {}
freezeErrorClass(FindingsError);

export class JsonParseError extends Data.TaggedError("JsonParseError")<{
  readonly details: string;
}> {}
freezeErrorClass(JsonParseError);

export class AuthorManifestError extends Data.TaggedError("AuthorManifestError")<{
  readonly details: string;
}> {}
freezeErrorClass(AuthorManifestError);

export type ReviewError =
  | ChecklistError
  | DiffError
  | IndependenceError
  | ReviewConfigError
  | ReviewProviderError
  | FindingsError
  | AuthorManifestError;

const reviewDetails = (error: ReviewError): string => `${error._tag}: ${error.details}`;

const asReviewError = (error: unknown): ReviewError | null =>
  error instanceof ChecklistError ||
  error instanceof DiffError ||
  error instanceof IndependenceError ||
  error instanceof ReviewConfigError ||
  error instanceof ReviewProviderError ||
  error instanceof FindingsError ||
  error instanceof AuthorManifestError
    ? error
    : null;

/** Render a failure without dumping the fiber, the request, or the API key. */
export const renderFailure = (cause: Cause.Cause<unknown>): string => {
  const found = Cause.findErrorOption(cause);
  if (Option.isSome(found)) {
    const reviewError = asReviewError(found.value);
    if (reviewError !== null) {
      return reviewDetails(reviewError);
    }
  }
  return "review failed with an unexpected defect";
};

/**
 * Exit 2 is a local problem (checklist, diff, identity, missing key).
 * Exit 1 is a review that did not pass or a provider that did not answer.
 */
export const exitCodeForError = (cause: Cause.Cause<unknown>): number => {
  const found = Cause.findErrorOption(cause);
  if (!Option.isSome(found)) {
    return 1;
  }
  const reviewError = asReviewError(found.value);
  if (reviewError === null) {
    return 1;
  }
  if (reviewError instanceof ReviewProviderError || reviewError instanceof FindingsError) {
    return 1;
  }
  return 2;
};
