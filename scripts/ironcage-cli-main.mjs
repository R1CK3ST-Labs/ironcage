import { realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Effect, Exit, Layer } from "effect";
import { ReachabilityLive } from "../dist/capabilities/reachability.js";
import { makeSecretExecLive } from "../dist/capabilities/secret-exec.js";
import {
  buildAuthorManifest,
  renderAuthorManifest,
} from "../dist/review/author-manifest.js";
import { helpText, parseArgs } from "../dist/review/cli.js";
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
  SYSTEM_ROOT_ENV,
  WINDIR_ENV,
} from "../dist/review/env-names.js";
import { exitCodeForError, renderFailure } from "../dist/review/errors.js";
import { isSourceMode } from "../dist/review/key-sources.js";
import { resolveEndpoint } from "../dist/review/llm-request.js";
import { runGateCommand } from "./cli-gate.mjs";
import { runInitCommand } from "./cli-init.mjs";
import { loadAuthorRecord, readErrorCode, runReviewCommand } from "./cli-review.mjs";
import { runContainedPromiseExit } from "./cli-runtime.mjs";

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

const secretExecLive = makeSecretExecLive(process.env, readEnv(CREDENTIAL_HELPER_ENV));

const readWinDir = () => {
  const lower = readEnv(WINDIR_ENV);
  return lower.length > 0 ? lower : readEnv(WINDIR_ENV.toUpperCase());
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

const buildGateContext = (mode) => ({
  mode,
  platform: process.platform,
  helperPath: readEnv(CREDENTIAL_HELPER_ENV),
  decisionEnvSecret: readEnv(DECISION_CREDENTIAL_ENV),
  providerEnvSecret: readEnv(PROVIDER_CREDENTIAL_ENV),
  reviewProvider: readEnv(REVIEW_PROVIDER_ENV),
  decisionBaseUrl: readEnv(DECISION_BASE_URL_ENV),
  systemRoot: readEnv(SYSTEM_ROOT_ENV),
  windir: readWinDir(),
  secretExecLayer: secretExecLive,
  isStdinTty: process.stdin.isTTY === true,
  stdinStream: process.stdin,
  writeOut,
  writeErr,
});

const writeAuthor = async (parsed) => {
  const built = await runContainedPromiseExit(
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
  const endpointExit = await runContainedPromiseExit(
    resolveEndpoint(readEnv(REVIEW_PROVIDER_ENV), readEnv(REVIEW_BASE_URL_ENV)),
  );
  if (Exit.isFailure(endpointExit)) {
    writeErr(`${renderFailure(endpointExit.cause)}\n`);
    return exitCodeForError(endpointExit.cause);
  }
  const author = await loadAuthorRecord(parsed, {
    prBody: readEnv(PR_BODY_ENV),
    envAuthorModel: readEnv(AUTHOR_MODEL_ENV),
    envAuthorSession: readEnv(AUTHOR_SESSION_ENV),
  });
  if (!author.ok) {
    writeErr(`${author.details}\n`);
    return 2;
  }
  const mode = resolveMode(parsed.keySource);
  if (!mode.ok) {
    writeErr(`${mode.details}\n`);
    return 2;
  }
  const doctorExit = await runContainedPromiseExit(
    runDoctor({
      mode: mode.mode,
      platform: process.platform,
      helperPath: readEnv(CREDENTIAL_HELPER_ENV),
      envSecret: readEnv(PROVIDER_CREDENTIAL_ENV),
      endpoint: endpointExit.value,
      offline: parsed.offline,
      author: author.author,
      systemRoot: readEnv(SYSTEM_ROOT_ENV),
      windir: readWinDir(),
    }).pipe(Effect.provide(Layer.mergeAll(secretExecLive, ReachabilityLive))),
  );
  if (Exit.isFailure(doctorExit)) {
    writeErr(`${renderFailure(doctorExit.cause)}\n`);
    return exitCodeForError(doctorExit.cause);
  }
  writeOut(`${renderDoctorJson(doctorExit.value.report, doctorExit.value.redact)}\n`);
  return doctorExitCode(doctorExit.value.report);
};

const buildReviewContext = (mode) => ({
  packageRoot: PACKAGE_ROOT,
  mode,
  platform: process.platform,
  helperPath: readEnv(CREDENTIAL_HELPER_ENV),
  providerEnvSecret: readEnv(PROVIDER_CREDENTIAL_ENV),
  systemRoot: readEnv(SYSTEM_ROOT_ENV),
  windir: readWinDir(),
  secretExecLayer: secretExecLive,
  reviewProvider: readEnv(REVIEW_PROVIDER_ENV),
  reviewBaseUrl: readEnv(REVIEW_BASE_URL_ENV),
  reviewerModel: readEnv(REVIEW_MODEL_ENV),
  prBody: readEnv(PR_BODY_ENV),
  envAuthorModel: readEnv(AUTHOR_MODEL_ENV),
  envAuthorSession: readEnv(AUTHOR_SESSION_ENV),
  isStdinTty: process.stdin.isTTY === true,
  writeOut,
  writeErr,
  buildGateContext,
});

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
  const mode = resolveMode(parsed.keySource);
  if (!mode.ok) {
    writeErr(`${mode.details}\n`);
    return 2;
  }
  return runReviewCommand(parsed, buildReviewContext(mode.mode));
};

export const runCliMain = main;

const normalizeEntryPath = (filePath) => {
  try {
    return realpathSync(filePath);
  } catch {
    return path.resolve(filePath);
  }
};

const isCliEntrypoint = () => {
  const argv1 = process.argv[1];
  if (typeof argv1 !== "string" || argv1.length === 0) {
    return false;
  }
  const actual = normalizeEntryPath(argv1);
  const cliPath = normalizeEntryPath(fileURLToPath(new URL("./ironcage-cli.mjs", import.meta.url)));
  const binPath = normalizeEntryPath(fileURLToPath(new URL("./ironcage.mjs", import.meta.url)));
  return actual === cliPath || actual === binPath;
};

if (isCliEntrypoint()) {
  process.exitCode = await main();
}
