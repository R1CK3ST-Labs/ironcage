import { Cause, Effect, Exit, Layer, Option } from "effect";
import { describe, expect, it } from "vitest";
import { parseArgs } from "../../src/review/cli.js";
import { parseDiff } from "../../src/review/diff.js";
import {
  exitCodeForError,
  FindingsError,
  IndependenceError,
  renderFailure,
  ReviewConfigError,
} from "../../src/review/errors.js";
import { establishIdentity } from "../../src/review/identity.js";
import { ReviewProvider } from "../../src/review/provider.js";
import { runReview, type ReviewInput } from "../../src/review/run.js";
import { PROVIDER_CREDENTIAL_ENV } from "../../src/review/env-names.js";
import { redactSecret, REDACTED_TOKEN } from "../../src/security/redact.js";

const sampleCredential = "ironcage-review-test-key";
const SESSION = "11111111-1111-4111-8111-111111111111";
const AUTHOR_SESSION = "22222222-2222-4222-8222-222222222222";

const DIFF = [
  "diff --git a/src/new.ts b/src/new.ts",
  "index 1111111..2222222 100644",
  "--- a/src/new.ts",
  "+++ b/src/new.ts",
  "@@ -0,0 +1,2 @@",
  "+export const value = 1;",
  "+",
].join("\n");

const checklist = [
  { name: "version.yaml", text: "version: 1\n" },
  {
    name: "unvalidated-input.yaml",
    text: [
      "id: unvalidated-input",
      "enforcement: reviewer",
      "description: >",
      "  Input crosses a boundary without a schema.",
      "example: |",
      "  export const greet = (input: { name: string }): string => input.name;",
      "",
    ].join("\n"),
  },
];

const input = (overrides: Partial<ReviewInput> = {}): ReviewInput => ({
  diffText: DIFF,
  checklistFiles: checklist,
  apiKey: sampleCredential,
  reviewerModel: "reviewer-model",
  author: {
    source: "env",
    model: "author-model",
    sessionId: AUTHOR_SESSION,
  },
  sessionId: SESSION,
  ...overrides,
});

interface SeenCall {
  readonly system: string;
  readonly user: string;
  readonly boxed: string;
}

const details = (exit: Exit.Exit<unknown, unknown>): string => {
  if (!Exit.isFailure(exit)) {
    return "";
  }
  return renderFailure(exit.cause);
};

const runWith = (response: string, reviewInput: ReviewInput) => {
  const seen: SeenCall[] = [];
  const layer = Layer.succeed(ReviewProvider, {
    id: "mock",
    complete: (prompt, apiKey) =>
      Effect.sync(() => {
        seen.push({
          system: prompt.system,
          user: prompt.user,
          boxed: JSON.stringify(apiKey),
        });
        return response;
      }),
  });
  return {
    seen,
    exit: Effect.runPromiseExit(runReview(reviewInput).pipe(Effect.provide(layer))),
  };
};

describe("diff and identity", () => {
  it("lists files in a unified diff", async () => {
    const parsed = await Effect.runPromise(parseDiff(DIFF));
    expect(parsed.files).toEqual(["src/new.ts"]);
  });

  it("refuses an empty diff and a shared author model", async () => {
    const empty = await Effect.runPromiseExit(parseDiff("  \n"));
    expect(details(empty)).toContain("diff is empty");
    const shared = await Effect.runPromiseExit(
      establishIdentity({
        reviewerModel: "Author-Model",
        authorModel: "author-model",
        authorSessionId: "",
        authorSource: "env",
        sessionId: SESSION,
      }),
    );
    expect(details(shared)).toContain("must differ");
    expect(Exit.isFailure(shared)).toBe(true);
    if (Exit.isFailure(shared)) {
      const error = Cause.findErrorOption(shared.cause);
      expect(Option.isSome(error) && error.value instanceof IndependenceError).toBe(true);
    }
  });
});

describe("runReview", () => {
  it("passes when the mock returns no findings and keeps the key classified", async () => {
    const run = runWith('{"findings":[]}', input());
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (!Exit.isSuccess(exit)) {
      return;
    }
    expect(exit.value.verdict).toBe("pass");
    expect(exit.value.provider).toBe("mock");
    expect(exit.value.reviewer.role).toBe("independent-reviewer");
    expect(exit.value.reviewer.sessionId).toBe(SESSION);
    expect(exit.value.reviewer.authorModel).toBe("author-model");
    expect(exit.value.reviewer.authorSessionId).toBe(AUTHOR_SESSION);
    expect(exit.value.reviewer.authorSource).toBe("env");
    expect(exit.value.checklistVersion).toBe(1);
    const report = JSON.stringify(exit.value);
    expect(report.includes(sampleCredential)).toBe(false);
    const call = run.seen[0];
    expect(call?.boxed.includes(sampleCredential)).toBe(false);
    expect(call?.boxed.includes(REDACTED_TOKEN)).toBe(true);
    expect(call?.system.includes(sampleCredential)).toBe(false);
    expect(call?.user.includes(sampleCredential)).toBe(false);
    expect(call?.system.includes("independent reviewer")).toBe(true);
    expect(call?.system.includes("not the author")).toBe(true);
    expect(call?.system.includes(SESSION)).toBe(true);
    expect(call?.system.includes("unvalidated-input")).toBe(true);
    expect(call?.system.includes("author-model")).toBe(true);
    expect(call?.system.includes(AUTHOR_SESSION)).toBe(true);
    expect(call?.system.includes("Author record: env")).toBe(true);
    expect(call?.user.includes("src/new.ts")).toBe(true);
  });

  it("fails when a finding has severity error", async () => {
    const body = JSON.stringify({
      findings: [
        {
          severity: "error",
          file: "src/new.ts",
          line: 1,
          rule: "unvalidated-input",
          explanation: "the export takes a raw object",
        },
      ],
    });
    const run = runWith(body, input());
    const exit = await run.exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (!Exit.isSuccess(exit)) {
      return;
    }
    expect(exit.value.verdict).toBe("fail");
    expect(exit.value.findings[0]?.rule).toBe("unvalidated-input");
  });

  it("passes on warnings and accepts a fenced JSON body", async () => {
    const fenced = [
      "```json",
      JSON.stringify({
        findings: [
          {
            severity: "warning",
            file: "src/new.ts",
            line: 1,
            rule: "unvalidated-input",
            explanation: "worth a look",
          },
        ],
      }),
      "```",
    ].join("\n");
    const exit = await runWith(fenced, input()).exit;
    expect(Exit.isSuccess(exit)).toBe(true);
    if (Exit.isSuccess(exit)) {
      expect(exit.value.verdict).toBe("pass");
      expect(exit.value.findings).toHaveLength(1);
    }
  });

  it("does not call the provider when the reviewer is not independent", async () => {
    const run = runWith('{"findings":[]}', input({ reviewerModel: "author-model" }));
    const exit = await run.exit;
    expect(run.seen).toHaveLength(0);
    expect(details(exit)).toContain("must differ");
    expect(details(exit)).toContain("IRONCAGE_AUTHOR_MODEL");
    expect(Exit.isFailure(exit) && exitCodeForError(exit.cause)).toBe(2);
  });

  it("treats the recorded author manifest as the independence source", async () => {
    const blocked = runWith(
      '{"findings":[]}',
      input({
        reviewerModel: "cursor-author",
        author: {
          source: "manifest",
          model: "cursor-author",
          sessionId: AUTHOR_SESSION,
        },
      }),
    );
    const blockedExit = await blocked.exit;
    expect(blocked.seen).toHaveLength(0);
    expect(details(blockedExit)).toContain("author manifest");

    const allowed = runWith(
      '{"findings":[]}',
      input({
        reviewerModel: "author-model",
        author: {
          source: "manifest",
          model: "cursor-author",
          sessionId: AUTHOR_SESSION,
        },
      }),
    );
    const allowedExit = await allowed.exit;
    expect(allowed.seen).toHaveLength(1);
    expect(Exit.isSuccess(allowedExit)).toBe(true);
    if (Exit.isSuccess(allowedExit)) {
      expect(allowedExit.value.reviewer.authorSource).toBe("manifest");
      expect(allowedExit.value.reviewer.authorModel).toBe("cursor-author");
      expect(JSON.stringify(allowedExit.value).includes(sampleCredential)).toBe(false);
    }
  });

  it("fails closed on an unknown rule and on a missing key", async () => {
    const unknown = await runWith(
      JSON.stringify({
        findings: [
          {
            severity: "error",
            file: "src/new.ts",
            line: 1,
            rule: "invented-rule",
            explanation: "no",
          },
        ],
      }),
      input(),
    ).exit;
    expect(details(unknown)).toContain("unknown checklist rule");
    expect(Exit.isFailure(unknown)).toBe(true);
    if (Exit.isFailure(unknown)) {
      const error = Cause.findErrorOption(unknown.cause);
      expect(Option.isSome(error) && error.value instanceof FindingsError).toBe(true);
      expect(exitCodeForError(unknown.cause)).toBe(1);
    }
    const missing = await runWith('{"findings":[]}', input({ apiKey: "  " })).exit;
    expect(details(missing)).toContain("IRONCAGE_API_KEY");
    expect(Exit.isFailure(missing)).toBe(true);
    if (Exit.isFailure(missing)) {
      const error = Cause.findErrorOption(missing.cause);
      expect(Option.isSome(error) && error.value instanceof ReviewConfigError).toBe(true);
    }
  });
});

describe("cli arguments", () => {
  it("reads paths and refuses an API key argument without echoing it", () => {
    expect(parseArgs(["review", "--diff", "change.diff", "--checklist", "rules"])._tag).toBe(
      "review",
    );
    const review = parseArgs(["review", "--diff", "change.diff"]);
    expect(review._tag === "review" && review.diffPath).toBe("change.diff");
    const rejected = parseArgs(["review", "--api-key", sampleCredential]);
    expect(rejected._tag).toBe("invalid");
    if (rejected._tag === "invalid") {
      expect(rejected.details.includes(sampleCredential)).toBe(false);
      expect(rejected.details.includes(PROVIDER_CREDENTIAL_ENV)).toBe(true);
    }
    const positional = parseArgs(["review", sampleCredential]);
    expect(positional._tag).toBe("invalid");
    if (positional._tag === "invalid") {
      expect(positional.details.includes(sampleCredential)).toBe(false);
    }
    const doctorKey = parseArgs(["doctor", "--api-key", sampleCredential]);
    expect(doctorKey._tag).toBe("invalid");
    if (doctorKey._tag === "invalid") {
      expect(doctorKey.details.includes(sampleCredential)).toBe(false);
    }
    const author = parseArgs([
      "author",
      "--model",
      "author-model",
      "--session",
      AUTHOR_SESSION,
    ]);
    expect(author._tag === "author" && author.outPath).toBe("ironcage.author.json");
    const doctor = parseArgs(["doctor", "--offline", "--key-source", "env"]);
    expect(doctor._tag === "doctor" && doctor.offline && doctor.keySource).toBe("env");
    const badSource = parseArgs(["doctor", "--key-source", sampleCredential]);
    expect(badSource._tag).toBe("invalid");
    if (badSource._tag === "invalid") {
      expect(badSource.details.includes(sampleCredential)).toBe(false);
    }
  });
});

describe("redaction", () => {
  it("replaces every copy of a secret and ignores an empty needle", () => {
    expect(redactSecret(`prefix ${sampleCredential} suffix ${sampleCredential}`, sampleCredential)).toBe(
      `prefix ${REDACTED_TOKEN} suffix ${REDACTED_TOKEN}`,
    );
    expect(redactSecret("untouched", "")).toBe("untouched");
  });
});
