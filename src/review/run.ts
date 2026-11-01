import { Effect } from "effect";
import type { AuthorRecord } from "./author-manifest.js";
import { parseChecklist, type ChecklistFile } from "./checklist.js";
import { parseDiff } from "./diff.js";
import { ReviewConfigError, type ReviewError } from "./errors.js";
import { parseFindings, verdictFor, type ReviewReport } from "./findings.js";
import { establishIdentity } from "./identity.js";
import { buildPrompt } from "./prompt.js";
import { ReviewProvider } from "./provider.js";
import { ClassifiedToken, type ClassifiedBox } from "../security/pii.js";

export interface ReviewInput {
  readonly diffText: string;
  readonly checklistFiles: readonly ChecklistFile[];
  readonly apiKey: ClassifiedBox<"ClassifiedToken"> | string;
  readonly reviewerModel: string;
  readonly author: AuthorRecord;
  readonly sessionId: string;
}

/**
 * Review one diff with the provider in the environment.
 *
 * The API key is sealed into a ClassifiedToken before the provider sees it.
 * Independence is checked first, so a shared author model never spends the key.
 * A verdict of fail means at least one finding has severity error.
 */
export const runReview = (
  input: ReviewInput,
): Effect.Effect<ReviewReport, ReviewError, ReviewProvider> =>
  Effect.gen(function* () {
    const checklist = yield* parseChecklist(input.checklistFiles);
    const diff = yield* parseDiff(input.diffText);
    const identity = yield* establishIdentity({
      reviewerModel: input.reviewerModel,
      authorModel: input.author.model,
      authorSessionId: input.author.sessionId,
      authorSource: input.author.source,
      sessionId: input.sessionId,
    });
    const sealed =
      typeof input.apiKey === "string"
        ? ClassifiedToken.safeParse(input.apiKey.trim())
        : { success: true, data: input.apiKey };
    if (!sealed.success) {
      return yield* Effect.fail(
        new ReviewConfigError({ details: "IRONCAGE_API_KEY is missing or empty" }),
      );
    }
    const prompt = yield* buildPrompt(checklist, diff, identity);
    const provider = yield* ReviewProvider;
    const raw = yield* provider.complete(prompt, sealed.data);
    const findings = yield* parseFindings(raw, checklist);
    const report: ReviewReport = {
      verdict: verdictFor(findings),
      provider: provider.id,
      checklistVersion: checklist.version,
      reviewer: {
        role: identity.role,
        model: identity.model,
        sessionId: identity.sessionId,
        authorModel: identity.authorModel,
        authorSessionId: identity.authorSessionId,
        authorSource: identity.authorSource,
      },
      findings,
    };
    return report;
  });
