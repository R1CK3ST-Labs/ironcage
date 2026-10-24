#!/usr/bin/env node

import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Effect, Exit } from "effect";
import { makeReviewLayer } from "../dist/capabilities/llm-http.js";
import { helpText, parseArgs } from "../dist/review/cli.js";
import {
  PROVIDER_CREDENTIAL_ENV,
  AUTHOR_MODEL_ENV,
  AUTHOR_SESSION_ENV,
  REVIEW_BASE_URL_ENV,
  REVIEW_MODEL_ENV,
  REVIEW_PROVIDER_ENV,
} from "../dist/review/env-names.js";
import { exitCodeForError, renderFailure } from "../dist/review/errors.js";
import { resolveEndpoint } from "../dist/review/llm-request.js";
import { runReview } from "../dist/review/run.js";
import { makeMemoryAuditLog } from "../dist/security/audit.js";
import { readChecklistDir } from "./load-checklist.mjs";

const writeOut = (text) => {
  process.stdout.write(text);
};

const writeErr = (text) => {
  process.stderr.write(text);
};

const readEnv = (name) => {
  const value = process.env[name];
  if (typeof value !== "string") {
    return "";
  }
  return value.trim();
};

const readErrorCode = (error) => {
  if (typeof error === "object" && error !== null && "code" in error) {
    return String(error.code);
  }
  return "read-failed";
};

const readDiff = (diffPath) => {
  if (diffPath === null && process.stdin.isTTY === true) {
    return { ok: false, details: "a unified diff is required. Pass --diff or pipe a diff on stdin." };
  }
  try {
    const text = diffPath === null ? readFileSync(0, "utf8") : readFileSync(diffPath, "utf8");
    return { ok: true, text };
  } catch (error) {
    return { ok: false, details: `unable to read the diff (${readErrorCode(error)})` };
  }
};

const main = async () => {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed._tag === "help") {
    writeOut(helpText);
    return 0;
  }
  if (parsed._tag === "invalid") {
    writeErr(`${parsed.details}\n`);
    return 2;
  }

  const diff = readDiff(parsed.diffPath);
  if (!diff.ok) {
    writeErr(`${diff.details}\n`);
    return 2;
  }

  let checklistFiles;
  try {
    checklistFiles = readChecklistDir(parsed.checklistDir);
  } catch (error) {
    writeErr(`unable to read the checklist directory (${readErrorCode(error)})\n`);
    return 2;
  }

  const apiKey = readEnv(PROVIDER_CREDENTIAL_ENV);
  if (apiKey.length === 0) {
    writeErr(`${PROVIDER_CREDENTIAL_ENV} is not set.\n`);
    return 2;
  }
  const reviewerModel = readEnv(REVIEW_MODEL_ENV);
  if (reviewerModel.length === 0) {
    writeErr(`${REVIEW_MODEL_ENV} is not set.\n`);
    return 2;
  }

  const endpointExit = await Effect.runPromiseExit(
    resolveEndpoint(readEnv(REVIEW_PROVIDER_ENV), readEnv(REVIEW_BASE_URL_ENV)),
  );
  if (Exit.isFailure(endpointExit)) {
    writeErr(`${renderFailure(endpointExit.cause)}\n`);
    return exitCodeForError(endpointExit.cause);
  }

  const audit = makeMemoryAuditLog();
  const program = runReview({
    diffText: diff.text,
    checklistFiles,
    apiKey,
    reviewerModel,
    authorModel: readEnv(AUTHOR_MODEL_ENV),
    authorSessionId: readEnv(AUTHOR_SESSION_ENV),
    sessionId: randomUUID(),
  }).pipe(Effect.provide(makeReviewLayer(endpointExit.value, audit)));
  const exit = await Effect.runPromiseExit(program);
  const entries = await Effect.runPromise(audit.read());
  for (const entry of entries) {
    writeErr(
      `audit event=${entry.event} tag=${entry.tag} purpose=${entry.purpose} actor=${entry.actor} at=${entry.at}\n`,
    );
  }
  if (Exit.isFailure(exit)) {
    writeErr(`${renderFailure(exit.cause)}\n`);
    return exitCodeForError(exit.cause);
  }
  writeOut(`${JSON.stringify(exit.value, null, 2)}\n`);
  return exit.value.verdict === "pass" ? 0 : 1;
};

process.exitCode = await main();
