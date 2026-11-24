#!/usr/bin/env node

import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Effect, Exit, Layer } from "effect";
import { ReachabilityLive } from "../dist/capabilities/reachability.js";
import { SecretExecLive } from "../dist/capabilities/secret-exec.js";
import {
  AUTHOR_MANIFEST_FILENAME,
  buildAuthorManifest,
  parseAuthorManifest,
  parsePrMetadata,
  renderAuthorManifest,
  resolveAuthor,
} from "../dist/review/author-manifest.js";
import { helpText, parseArgs } from "../dist/review/cli.js";
import { resolveCredentialForCli } from "../dist/review/credentials.js";
import { doctorExitCode, renderDoctorJson, runDoctor } from "../dist/review/doctor.js";
import {
  AUTHOR_MODEL_ENV,
  AUTHOR_SESSION_ENV,
  CREDENTIAL_HELPER_ENV,
  DECISION_BASE_URL_ENV,
  DECISION_CREDENTIAL_ENV,
  KEY_SOURCE_ENV,
  PR_BODY_ENV,
  PROVIDER_CREDENTIAL_ENV,
  REVIEW_BASE_URL_ENV,
  REVIEW_MODEL_ENV,
  REVIEW_PROVIDER_ENV,
} from "../dist/review/env-names.js";
import { exitCodeForError, renderFailure } from "../dist/review/errors.js";
import { establishIdentity } from "../dist/review/identity.js";
import { isSourceMode } from "../dist/review/key-sources.js";
import { makeReviewLayer } from "../dist/review/llm-provider.js";
import { resolveEndpoint } from "../dist/review/llm-request.js";
import { runReview } from "../dist/review/run.js";
import { makeMemoryAuditLog } from "../dist/security/audit.js";
import { runFastGatePreflight, runGateCommand } from "./cli-gate.mjs";
import { runInitCommand } from "./cli-init.mjs";
import { readChecklistDir } from "./load-checklist.mjs";

const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url));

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

const readTextFile = (filePath) => {
  try {
    return { ok: true, text: readFileSync(filePath, "utf8") };
  } catch (error) {
    return { ok: false, code: readErrorCode(error) };
  }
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

const resolveMode = (flagMode) => {
  if (flagMode !== null) {
    return { ok: true, mode: flagMode };
  }
  const env = readEnv(KEY_SOURCE_ENV);
  if (env.length === 0) {
    return { ok: true, mode: "auto" };
  }
  if (!isSourceMode(env)) {
    return { ok: false, details: "key source must be auto, env, keychain, or helper" };
  }
  return { ok: true, mode: env };
};

const missingCredentialText = (credential) => {
  const lines = ["provider credential is missing"];
  for (const attempt of credential.attempts) {
    lines.push(`${attempt.id}: ${attempt.presence}`);
  }
  return lines.join("\n");
};

const loadAuthorRecord = async (parsed) => {
  let manifest = null;
  const manifestPath = parsed.authorManifestPath ?? AUTHOR_MANIFEST_FILENAME;
  const manifestRequired = parsed.authorManifestPath !== null;
  const manifestRead = readTextFile(manifestPath);
  if (!manifestRead.ok) {
    if (!(manifestRead.code === "ENOENT" && !manifestRequired)) {
      return { ok: false, details: "unable to read the author manifest" };
    }
  } else {
    const parsedManifest = await Effect.runPromiseExit(parseAuthorManifest(manifestRead.text));
    if (Exit.isFailure(parsedManifest)) {
      return { ok: false, details: renderFailure(parsedManifest.cause) };
    }
    manifest = parsedManifest.value;
  }

  let prMetadata = null;
  let prText = "";
  if (parsed.prMetadataPath !== null) {
    const prRead = readTextFile(parsed.prMetadataPath);
    if (!prRead.ok) {
      return { ok: false, details: "unable to read pull request metadata" };
    }
    prText = prRead.text;
  } else {
    prText = readEnv(PR_BODY_ENV);
  }
  if (prText.length > 0) {
    const parsedPr = await Effect.runPromiseExit(parsePrMetadata(prText));
    if (Exit.isFailure(parsedPr)) {
      return { ok: false, details: renderFailure(parsedPr.cause) };
    }
    prMetadata = parsedPr.value;
  }

  const resolved = await Effect.runPromiseExit(
    resolveAuthor({
      manifest,
      prMetadata,
      envModel: readEnv(AUTHOR_MODEL_ENV),
      envSession: readEnv(AUTHOR_SESSION_ENV),
    }),
  );
  if (Exit.isFailure(resolved)) {
    return { ok: false, details: renderFailure(resolved.cause) };
  }
  return { ok: true, author: resolved.value };
};

const credentialRequest = (mode, endpoint) => ({
  mode,
  platform: process.platform,
  helperPath: readEnv(CREDENTIAL_HELPER_ENV),
  envSecret: readEnv(PROVIDER_CREDENTIAL_ENV),
  endpoint,
});

const loadCredential = async (mode, endpoint) => {
  const exit = await Effect.runPromiseExit(
    resolveCredentialForCli(credentialRequest(mode, endpoint)).pipe(Effect.provide(SecretExecLive)),
  );
  if (Exit.isFailure(exit)) {
    return { ok: false, details: renderFailure(exit.cause) };
  }
  return { ok: true, credential: exit.value };
};

const buildGateContext = (mode) => ({
  mode,
  platform: process.platform,
  helperPath: readEnv(CREDENTIAL_HELPER_ENV),
  decisionEnvSecret: readEnv(DECISION_CREDENTIAL_ENV),
  providerEnvSecret: readEnv(PROVIDER_CREDENTIAL_ENV),
  reviewProvider: readEnv(REVIEW_PROVIDER_ENV),
  decisionBaseUrl: readEnv(DECISION_BASE_URL_ENV),
  isStdinTty: process.stdin.isTTY === true,
  stdinStream: process.stdin,
  writeOut,
  writeErr,
});

const writeAuthor = async (parsed) => {
  const built = await Effect.runPromiseExit(
    buildAuthorManifest(parsed.model, parsed.sessionId),
  );
  if (Exit.isFailure(built)) {
    writeErr(`${renderFailure(built.cause)}\n`);
    return 2;
  }
  try {
    writeFileSync(parsed.outPath, renderAuthorManifest(built.value), {
      encoding: "utf8",
      mode: 0o600,
    });
  } catch (error) {
    writeErr(`unable to write the author manifest (${readErrorCode(error)})\n`);
    return 2;
  }
  writeOut(`wrote ${parsed.outPath}\n`);
  return 0;
};

const runDoctorCommand = async (parsed) => {
  const endpointExit = await Effect.runPromiseExit(
    resolveEndpoint(readEnv(REVIEW_PROVIDER_ENV), readEnv(REVIEW_BASE_URL_ENV)),
  );
  if (Exit.isFailure(endpointExit)) {
    writeErr(`${renderFailure(endpointExit.cause)}\n`);
    return exitCodeForError(endpointExit.cause);
  }
  const author = await loadAuthorRecord(parsed);
  if (!author.ok) {
    writeErr(`${author.details}\n`);
    return 2;
  }
  const mode = resolveMode(parsed.keySource);
  if (!mode.ok) {
    writeErr(`${mode.details}\n`);
    return 2;
  }
  const doctorExit = await Effect.runPromiseExit(
    runDoctor({
      mode: mode.mode,
      platform: process.platform,
      helperPath: readEnv(CREDENTIAL_HELPER_ENV),
      envSecret: readEnv(PROVIDER_CREDENTIAL_ENV),
      endpoint: endpointExit.value,
      offline: parsed.offline,
      author: author.author,
    }).pipe(Effect.provide(Layer.mergeAll(SecretExecLive, ReachabilityLive))),
  );
  if (Exit.isFailure(doctorExit)) {
    writeErr(`${renderFailure(doctorExit.cause)}\n`);
    return exitCodeForError(doctorExit.cause);
  }
  writeOut(`${renderDoctorJson(doctorExit.value.report, doctorExit.value.redact)}\n`);
  return doctorExitCode(doctorExit.value.report);
};

const resolveChecklistDir = (requestedDir) =>
  !existsSync(requestedDir) && requestedDir === "checklist"
    ? path.join(PACKAGE_ROOT, "checklist")
    : requestedDir;

const loadChecklistFiles = (requestedDir) => {
  try {
    return { ok: true, files: readChecklistDir(resolveChecklistDir(requestedDir)) };
  } catch (error) {
    return { ok: false, details: `unable to read the checklist directory (${readErrorCode(error)})` };
  }
};

const runFastGateStep = async (diffText, checklistFiles, sessionId, mode) => {
  const gate = await runFastGatePreflight(
    diffText,
    checklistFiles,
    sessionId,
    buildGateContext(mode),
  );
  if (!gate.ok) {
    writeErr(`${gate.details}\n`);
    return { proceed: false, exitCode: 2 };
  }
  writeErr(
    gate.redact(`fast-gate verdict=${gate.decision.verdict} reason=${gate.decision.reason}\n`),
  );
  if (gate.decision.verdict === "deny") {
    writeOut(`${gate.redact(JSON.stringify({ verdict: "fail", fastGate: gate.decision }, null, 2))}\n`);
    return { proceed: false, exitCode: 1 };
  }
  return { proceed: true, exitCode: 0 };
};

const runReviewCommand = async (parsed) => {
  const diff = readDiff(parsed.diffPath);
  if (!diff.ok) {
    writeErr(`${diff.details}\n`);
    return 2;
  }
  const checklist = loadChecklistFiles(parsed.checklistDir);
  if (!checklist.ok) {
    writeErr(`${checklist.details}\n`);
    return 2;
  }
  const endpointExit = await Effect.runPromiseExit(
    resolveEndpoint(readEnv(REVIEW_PROVIDER_ENV), readEnv(REVIEW_BASE_URL_ENV)),
  );
  if (Exit.isFailure(endpointExit)) {
    writeErr(`${renderFailure(endpointExit.cause)}\n`);
    return exitCodeForError(endpointExit.cause);
  }
  const author = await loadAuthorRecord(parsed);
  if (!author.ok) {
    writeErr(`${author.details}\n`);
    return 2;
  }
  const mode = resolveMode(parsed.keySource);
  if (!mode.ok) {
    writeErr(`${mode.details}\n`);
    return 2;
  }
  const sessionId = randomUUID();
  const reviewerModel = readEnv(REVIEW_MODEL_ENV);
  if (parsed.fastGate) {
    if (reviewerModel.length === 0) {
      writeErr(`${REVIEW_MODEL_ENV} is not set.\n`);
      return 2;
    }
    const identityExit = await Effect.runPromiseExit(
      establishIdentity({
        reviewerModel,
        authorModel: author.author.model,
        authorSessionId: author.author.sessionId,
        authorSource: author.author.source,
        sessionId,
      }),
    );
    if (Exit.isFailure(identityExit)) {
      writeErr(`${renderFailure(identityExit.cause)}\n`);
      return exitCodeForError(identityExit.cause);
    }
    const preflight = await runFastGateStep(diff.text, checklist.files, sessionId, mode.mode);
    if (!preflight.proceed) {
      return preflight.exitCode;
    }
  }
  const loaded = await loadCredential(mode.mode, endpointExit.value);
  if (!loaded.ok) {
    writeErr(`${loaded.details}\n`);
    return 2;
  }
  if (loaded.credential.presence !== "set" || loaded.credential.token === null) {
    writeErr(`${missingCredentialText(loaded.credential)}\n`);
    return 2;
  }
  if (loaded.credential.format.format !== "ok") {
    writeErr(`provider credential format is ${loaded.credential.format.formatReason}\n`);
    return 2;
  }
  if (reviewerModel.length === 0) {
    writeErr(`${REVIEW_MODEL_ENV} is not set.\n`);
    return 2;
  }
  const audit = makeMemoryAuditLog();
  const program = runReview({
    diffText: diff.text,
    checklistFiles: checklist.files,
    apiKey: loaded.credential.token,
    reviewerModel,
    author: author.author,
    sessionId,
  }).pipe(Effect.provide(makeReviewLayer(endpointExit.value, audit)));
  const exit = await Effect.runPromiseExit(program);
  const entries = await Effect.runPromise(audit.read());
  for (const entry of entries) {
    writeErr(
      loaded.credential.redact(`audit event=${entry.event} tag=${entry.tag} purpose=${entry.purpose} actor=${entry.actor} at=${entry.at}\n`),
    );
  }
  if (Exit.isFailure(exit)) {
    writeErr(`${loaded.credential.redact(renderFailure(exit.cause))}\n`);
    return exitCodeForError(exit.cause);
  }
  writeOut(`${loaded.credential.redact(JSON.stringify(exit.value, null, 2))}\n`);
  return exit.value.verdict === "pass" ? 0 : 1;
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
  if (parsed._tag === "author") {
    return writeAuthor(parsed);
  }
  if (parsed._tag === "doctor") {
    return runDoctorCommand(parsed);
  }
  if (parsed._tag === "init") {
    return runInitCommand(parsed, PACKAGE_ROOT, writeOut, writeErr);
  }
  if (parsed._tag === "gate") {
    const mode = resolveMode(parsed.keySource);
    if (!mode.ok) {
      writeErr(`${mode.details}\n`);
      return 2;
    }
    return runGateCommand(parsed, buildGateContext(mode.mode));
  }
  return runReviewCommand(parsed);
};

process.exitCode = await main();
