import { Effect, type Schema } from "effect";
import { z } from "zod";
import type { AuthorSource } from "./author-manifest.js";
import type { Checklist } from "./checklist.js";
import { FindingsError, JsonParseError } from "./errors.js";
import { parseJsonValue } from "./json.js";
import {
  MAX_FINDING_EXPLANATION,
  MAX_FINDING_FILE,
  MAX_FINDING_LINE,
  MAX_FINDING_RULE,
} from "./limits.js";
export type Severity = "error" | "warning" | "info";

export interface Finding {
  readonly severity: Severity;
  readonly file: string;
  readonly line: number;
  readonly rule: string;
  readonly explanation: string;
}

export interface ReviewerReportIdentity {
  readonly role: "independent-reviewer";
  readonly model: string;
  readonly sessionId: string;
  readonly authorModel: string | null;
  readonly authorSessionId: string | null;
  readonly authorSource: AuthorSource;
}

export interface ReviewReport {
  readonly verdict: "pass" | "fail";
  readonly provider: string;
  readonly checklistVersion: number;
  readonly reviewer: ReviewerReportIdentity;
  readonly findings: readonly Finding[];
}

const FindingSchema = z.object({
  severity: z.enum(["error", "warning", "info"]),
  file: z.string().min(1).max(MAX_FINDING_FILE),
  line: z.int().positive().max(MAX_FINDING_LINE),
  rule: z.string().min(1).max(MAX_FINDING_RULE),
  explanation: z.string().min(1).max(MAX_FINDING_EXPLANATION),
});

const ResponseSchema = z.object({
  findings: z.array(FindingSchema),
});

/** Drop a surrounding markdown fence. The body is still schema-checked. */
export const unwrapJsonDocument = (text: string): string => {
  const trimmed = text.trim();
  if (!trimmed.startsWith("```")) {
    return trimmed;
  }
  const lines = trimmed.split("\n");
  const first = lines[0];
  const last = lines[lines.length - 1];
  if (first === undefined || last === undefined || lines.length < 2) {
    return trimmed;
  }
  if (!first.startsWith("```") || last.trim() !== "```") {
    return trimmed;
  }
  return lines.slice(1, -1).join("\n").trim();
};

const isRecord = (value: Schema.MutableJson): value is Schema.MutableJsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const shapeDetails = (path: readonly PropertyKey[]): string => {
  if (path.length === 0) {
    return "reviewer findings did not match the expected shape";
  }
  const rendered = path.map((part) => String(part)).join(".");
  return `reviewer findings did not match the expected shape at ${rendered}`;
};

export const verdictFor = (findings: readonly Finding[]): "pass" | "fail" =>
  findings.some((finding) => finding.severity === "error") ? "fail" : "pass";

export const parseFindings = (
  text: string,
  checklist: Checklist,
): Effect.Effect<readonly Finding[], FindingsError> =>
  Effect.gen(function* () {
    const json = yield* parseJsonValue(unwrapJsonDocument(text)).pipe(
      Effect.mapError((error: JsonParseError) => new FindingsError({ details: error.details })),
    );
    if (!isRecord(json)) {
      return yield* Effect.fail(
        new FindingsError({ details: "reviewer findings did not match the expected shape" }),
      );
    }
    const parsed = ResponseSchema.safeParse(json);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      return yield* Effect.fail(
        new FindingsError({
          details: shapeDetails(issue === undefined ? [] : issue.path),
        }),
      );
    }
    const known = new Set(checklist.rules.map((rule) => rule.id));
    const findings: Finding[] = [];
    for (const finding of parsed.data.findings) {
      if (!known.has(finding.rule)) {
        return yield* Effect.fail(
          new FindingsError({
            details: `unknown checklist rule ${finding.rule.slice(0, MAX_FINDING_RULE)}`,
          }),
        );
      }
      if (finding.file.includes("\n") || finding.explanation.includes("\u0000")) {
        return yield* Effect.fail(
          new FindingsError({ details: "finding file must be a single path" }),
        );
      }
      findings.push({
        severity: finding.severity,
        file: finding.file,
        line: finding.line,
        rule: finding.rule,
        explanation: finding.explanation,
      });
    }
    return findings;
  });
