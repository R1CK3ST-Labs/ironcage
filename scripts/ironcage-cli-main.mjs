import { realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Effect, Exit, Layer } from "effect";
import { isEvalBlockedByBehavior, isReexecChildRunning } from "./bootstrap-codegen.mjs";
import "./bootstrap-harden.mjs";
import { runInitCommand } from "./cli-init.mjs";
import { runContainedPromiseExit } from "./cli-runtime.mjs";

const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url));

const loadCliDeps = async () => {
  if (isReexecChildRunning || !isEvalBlockedByBehavior()) {
    throw new Error("ironcage: refusing to load CLI dependencies without active codegen guard");
  }
  const [
    { ReachabilityLive },
    { makeSecretExecLive },
    { buildAuthorManifest, renderAuthorManifest },
    { helpText, parseArgs },
    { doctorExitCode, renderDoctorJson, runDoctor },
    {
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
    },
    { exitCodeForError, renderFailure },
    { isSourceMode },
    { resolveEndpoint },
    { runGateCommand },
    { loadAuthorRecord, readErrorCode, runReviewCommand },
  ] = await Promise.all([
    import("../dist/capabilities/reachability.js"),
    import("../dist/capabilities/secret-exec.js"),
    import("../dist/review/author-manifest.js"),
    import("../dist/review/cli.js"),
    import("../dist/review/doctor.js"),
    import("../dist/review/env-names.js"),
    import("../dist/review/errors.js"),
    import("../dist/review/key-sources.js"),
    import("../dist/review/llm-request.js"),
    import("./cli-gate.mjs"),
    import("./cli-review.mjs"),
  ]);
  return {
    ReachabilityLive,
    makeSecretExecLive,
    buildAuthorManifest,
    renderAuthorManifest,
    helpText,
    parseArgs,
    doctorExitCode,
    renderDoctorJson,
    runDoctor,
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
    exitCodeForError,
    renderFailure,
    isSourceMode,
    resolveEndpoint,
    runGateCommand,
    loadAuthorRecord,
    readErrorCode,
    runReviewCommand,
  };
};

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

const readWinDir = (deps) => {
  const lower = readEnv(deps.WINDIR_ENV);
  return lower.length > 0 ? lower : readEnv(deps.WINDIR_ENV.toUpperCase());
};

const resolveMode = (flagMode, deps) => {
  if (flagMode !== null) {
    return { ok: true, mode: flagMode };
  }
  const env = readEnv(deps.KEY_SOURCE_ENV);
  if (env.length === 0) {
    return { ok: true, mode: "auto" };
  }
  if (!deps.isSourceMode(env)) {
    return { ok: false, details: "key source must be auto, env, keychain, or helper" };
  }
  return { ok: true, mode: env };
};

const buildGateContext = (mode, deps, secretExecLive) => ({
  mode,
  platform: process.platform,
  helperPath: readEnv(deps.CREDENTIAL_HELPER_ENV),
  decisionEnvSecret: readEnv(deps.DECISION_CREDENTIAL_ENV),
  providerEnvSecret: readEnv(deps.PROVIDER_CREDENTIAL_ENV),
  reviewProvider: readEnv(deps.REVIEW_PROVIDER_ENV),
  decisionBaseUrl: readEnv(deps.DECISION_BASE_URL_ENV),
  systemRoot: readEnv(deps.SYSTEM_ROOT_ENV),
  windir: readWinDir(deps),
  secretExecLayer: secretExecLive,
  isStdinTty: process.stdin.isTTY === true,
  stdinStream: process.stdin,
  writeOut,
  writeErr,
});

const writeAuthor = async (parsed, deps) => {
  const built = await runContainedPromiseExit(
    deps.buildAuthorManifest(parsed.model, parsed.sessionId),
  );
  if (Exit.isFailure(built)) {
    writeErr(`${deps.renderFailure(built.cause)}\n`);
    return 2;
  }
  try {
    writeFileSync(parsed.outPath, deps.renderAuthorManifest(built.value), {
      encoding: "utf8",
      mode: 0o600,
    });
  } catch (error) {
    writeErr(`unable to write the author manifest (${deps.readErrorCode(error)})\n`);
    return 2;
  }
  writeOut(`wrote ${parsed.outPath}\n`);
  return 0;
};

const runDoctorCommand = async (parsed, deps, secretExecLive) => {
  const endpointExit = await runContainedPromiseExit(
    deps.resolveEndpoint(readEnv(deps.REVIEW_PROVIDER_ENV), readEnv(deps.REVIEW_BASE_URL_ENV)),
  );
  if (Exit.isFailure(endpointExit)) {
    writeErr(`${deps.renderFailure(endpointExit.cause)}\n`);
    return deps.exitCodeForError(endpointExit.cause);
  }
  const author = await deps.loadAuthorRecord(parsed, {
    prBody: readEnv(deps.PR_BODY_ENV),
    envAuthorModel: readEnv(deps.AUTHOR_MODEL_ENV),
    envAuthorSession: readEnv(deps.AUTHOR_SESSION_ENV),
  });
  if (!author.ok) {
    writeErr(`${author.details}\n`);
    return 2;
  }
  const mode = resolveMode(parsed.keySource, deps);
  if (!mode.ok) {
    writeErr(`${mode.details}\n`);
    return 2;
  }
  const doctorExit = await runContainedPromiseExit(
    deps.runDoctor({
      mode: mode.mode,
      platform: process.platform,
      helperPath: readEnv(deps.CREDENTIAL_HELPER_ENV),
      envSecret: readEnv(deps.PROVIDER_CREDENTIAL_ENV),
      endpoint: endpointExit.value,
      offline: parsed.offline,
      author: author.author,
      systemRoot: readEnv(deps.SYSTEM_ROOT_ENV),
      windir: readWinDir(deps),
    }).pipe(Effect.provide(Layer.mergeAll(secretExecLive, deps.ReachabilityLive))),
  );
  if (Exit.isFailure(doctorExit)) {
    writeErr(`${deps.renderFailure(doctorExit.cause)}\n`);
    return deps.exitCodeForError(doctorExit.cause);
  }
  writeOut(`${deps.renderDoctorJson(doctorExit.value.report, doctorExit.value.redact)}\n`);
  return deps.doctorExitCode(doctorExit.value.report);
};

const buildReviewContext = (mode, deps, secretExecLive) => ({
  packageRoot: PACKAGE_ROOT,
  mode,
  platform: process.platform,
  helperPath: readEnv(deps.CREDENTIAL_HELPER_ENV),
  providerEnvSecret: readEnv(deps.PROVIDER_CREDENTIAL_ENV),
  systemRoot: readEnv(deps.SYSTEM_ROOT_ENV),
  windir: readWinDir(deps),
  secretExecLayer: secretExecLive,
  reviewProvider: readEnv(deps.REVIEW_PROVIDER_ENV),
  reviewBaseUrl: readEnv(deps.REVIEW_BASE_URL_ENV),
  reviewerModel: readEnv(deps.REVIEW_MODEL_ENV),
  prBody: readEnv(deps.PR_BODY_ENV),
  envAuthorModel: readEnv(deps.AUTHOR_MODEL_ENV),
  envAuthorSession: readEnv(deps.AUTHOR_SESSION_ENV),
  isStdinTty: process.stdin.isTTY === true,
  writeOut,
  writeErr,
  buildGateContext: (gateMode) => buildGateContext(gateMode, deps, secretExecLive),
});

const main = async () => {
  const deps = await loadCliDeps();
  const secretExecLive = deps.makeSecretExecLive(
    process.env,
    readEnv(deps.CREDENTIAL_HELPER_ENV),
  );
  const parsed = deps.parseArgs(process.argv.slice(2));
  if (parsed._tag === "help") {
    writeOut(deps.helpText);
    return 0;
  }
  if (parsed._tag === "invalid") {
    writeErr(`${parsed.details}\n`);
    return 2;
  }
  if (parsed._tag === "author") {
    return writeAuthor(parsed, deps);
  }
  if (parsed._tag === "doctor") {
    return runDoctorCommand(parsed, deps, secretExecLive);
  }
  if (parsed._tag === "init") {
    return runInitCommand(parsed, PACKAGE_ROOT, writeOut, writeErr);
  }
  if (parsed._tag === "gate") {
    const mode = resolveMode(parsed.keySource, deps);
    if (!mode.ok) {
      writeErr(`${mode.details}\n`);
      return 2;
    }
    return deps.runGateCommand(parsed, buildGateContext(mode.mode, deps, secretExecLive));
  }
  const mode = resolveMode(parsed.keySource, deps);
  if (!mode.ok) {
    writeErr(`${mode.details}\n`);
    return 2;
  }
  return deps.runReviewCommand(parsed, buildReviewContext(mode.mode, deps, secretExecLive));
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
  const mainPath = normalizeEntryPath(fileURLToPath(new URL("./ironcage-cli-main.mjs", import.meta.url)));
  return actual === cliPath || actual === binPath || actual === mainPath;
};

if (!isReexecChildRunning && isCliEntrypoint()) {
  process.exitCode = await main();
}
