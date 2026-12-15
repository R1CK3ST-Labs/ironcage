import { Context, type Effect } from "effect";
import type { ReviewProviderError } from "./errors.js";
import type { ReviewPrompt } from "./prompt.js";
import type { ClassifiedToken } from "../security/pii.js";
import { freezeServiceTag } from "../shared/type-guards.js";

/**
 * One completion from a provider that is not the authoring session.
 *
 * `complete` receives the API key as a ClassifiedBox. Implementations may
 * declassify it only to place it on the request, and must not log it.
 * Tests substitute a layer that never reveals the value.
 */
export interface ReviewProviderService {
  readonly id: string;
  readonly complete: (
    prompt: ReviewPrompt,
    apiKey: ClassifiedToken,
  ) => Effect.Effect<string, ReviewProviderError>;
}

export class ReviewProvider extends Context.Service<ReviewProvider, ReviewProviderService>()(
  "ironcage/ReviewProvider",
) {}
freezeServiceTag(ReviewProvider);
