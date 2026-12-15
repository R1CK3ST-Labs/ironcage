import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { Effect, Exit } from "effect";
import { isEvalBlockedByBehavior } from "./bootstrap-codegen.mjs";
import { runFastGatePreflight } from "./cli-gate.mjs";
import { runContainedPromise, runContainedPromiseExit } from "./cli-runtime.mjs";
import { readChecklistDir } from "./load-checklist.mjs";

if (!isEvalBlockedByBehavior()) {
  throw new Error("ironcage: CLI module requires --disallow-code-generation-from-strings");
}

let cachedReviewDepsPromise = null;

const loadReviewDeps = () => {
  if (!isEvalBlockedByBehavior()) {
    throw new Error("ironcage: CLI module requires --disallow-code-generation-from-strings");
  }
  if (cachedReviewDepsPromise === null) {
    cachedReviewDepsPromise = Promise.all([
      import("../dist/review/author-manifest.js"),
      import("../dist/review/credentials.js"),
      import("../dist/review/env-names.js"),
      import("../dist/review/errors.js"),
      import("../dist/review/identity.js"),
      import("../dist/review/llm-provider.js"),
      import("../dist/review/llm-request.js"),
      import("../dist/review/run.js"),
      import("../dist/security/audit.js"),
    ]).then(
      ([
        { AUTHOR_MANIFEST_FILENAME, parseAuthorManifest, parsePrMetadata, resolveAuthor },
        { resolveCredentialForCli },
        { PROVIDER_CREDENTIAL_ENV, REVIEW_MODEL_ENV },
        { exitCodeForError, renderFailure },
        { establishIdentity },
        { makeReviewLayer },
        { resolveEndpoint },
        { runReview },
        { makeMemoryAuditLog },
      ]) => ({
        AUTHOR_MANIFEST_FILENAME,
        parseAuthorManifest,
        parsePrMetadata,
        resolveAuthor,
        resolveCredentialForCli,
        PROVIDER_CREDENTIAL_ENV,
        REVIEW_MODEL_ENV,
        exitCodeForError,
        renderFailure,
        establishIdentity,
        makeReviewLayer,
        resolveEndpoint,
        runReview,
        makeMemoryAuditLog,
      }),
    );
  }
  return cachedReviewDepsPromise;
};

export const readErrorCode = (error) => {
  if (typeof error === "object" && error !== null && "code" in error) {
    return String(error.code);
  }
  return "read-failed";
};

export const readTextFile = (filePath) => {
  try {
    return { ok: true, text: readFileSync(filePath, "utf8") };
  } catch (error) {
    return { ok: false, code: readErrorCode(error) };
  }
};

const readDiff = (diffPath, ctx) => {
  if (typeof ctx.diffText === "string") {
    return { ok: true, text: ctx.diffText };
  }
  if (diffPath === null && ctx.isStdinTty === true) {
    return {
      ok: false,
      details: "a unified diff is required. Pass --diff or pipe a diff on stdin.",
    };
  }
  try {
    const text = diffPath === null ? readFileSync(0, "utf8") : readFileSync(diffPath, "utf8");
    return { ok: true, text };
  } catch (error) {
    return { ok: false, details: `unable to read the diff (${readErrorCode(error)})` };
  }
};

const missingCredentialText = (credential) => {
  const lines = ["provider credential is missing"];
  for (const attempt of credential.attempts) {
    lines.push(`${attempt.id}: ${attempt.presence}`);
  }
  return lines.join("\n");
};

export const loadAuthorRecord = async (parsed, ctx) => {
  const {
    AUTHOR_MANIFEST_FILENAME,
    parseAuthorManifest,
    parsePrMetadata,
    renderFailure,
    resolveAuthor,
  } = await loadReviewDeps();
  let manifest = null;
  const manifestPath = parsed.authorManifestPath ?? AUTHOR_MANIFEST_FILENAME;
  const manifestRequired = parsed.authorManifestPath !== null;
  const manifestRead = readTextFile(manifestPath);
  if (!manifestRead.ok) {
    if (!(manifestRead.code === "ENOENT" && !manifestRequired)) {
      return { ok: false, details: "unable to read the author manifest" };
    }
  } else {
    const parsedManifest = await runContainedPromiseExit(parseAuthorManifest(manifestRead.text));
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
    prText = ctx.prBody;
  }
  if (prText.length > 0) {
    const parsedPr = await runContainedPromiseExit(parsePrMetadata(prText));
    if (Exit.isFailure(parsedPr)) {
      return { ok: false, details: renderFailure(parsedPr.cause) };
    }
    prMetadata = parsedPr.value;
  }

  const resolved = await runContainedPromiseExit(
    resolveAuthor({
      manifest,
      prMetadata,
      envModel: ctx.envAuthorModel,
      envSession: ctx.envAuthorSession,
    }),
  );
  if (Exit.isFailure(resolved)) {
    return { ok: false, details: renderFailure(resolved.cause) };
  }
  return { ok: true, author: resolved.value };
};

const loadCredential = async (mode, endpoint, ctx, deps) => {
  if (ctx.secretExecLayer === undefined) {
    return { ok: false, details: "no SecretExec layer wired in ReviewCliContext" };
  }
  const exit = await runContainedPromiseExit(
    deps.resolveCredentialForCli({
      mode,
      platform: ctx.platform,
      helperPath: ctx.helperPath,
      envSecret: ctx.providerEnvSecret,
      endpoint,
      systemRoot: ctx.systemRoot ?? "",
      windir: ctx.windir ?? "",
    }).pipe(Effect.provide(ctx.secretExecLayer)),
  );
  if (Exit.isFailure(exit)) {
    return { ok: false, details: deps.renderFailure(exit.cause) };
  }
  return { ok: true, credential: exit.value };
};

const resolveChecklistDir = (requestedDir, packageRoot) =>
  !existsSync(requestedDir) && requestedDir === "checklist"
    ? path.join(packageRoot, "checklist")
    : requestedDir;

const loadChecklistFiles = (requestedDir, packageRoot) => {
  try {
    return { ok: true, files: readChecklistDir(resolveChecklistDir(requestedDir, packageRoot)) };
  } catch (error) {
    return {
      ok: false,
      details: `unable to read the checklist directory (${readErrorCode(error)})`,
    };
  }
};

const runFastGateStep = async (diffText, checklistFiles, sessionId, mode, ctx) => {
  const gate = await runFastGatePreflight(
    diffText,
    checklistFiles,
    sessionId,
    ctx.buildGateContext(mode),
  );
  if (!gate.ok) {
    ctx.writeErr(`${gate.details}\n`);
    return { proceed: false, exitCode: 2 };
  }
  ctx.writeErr(
    gate.redact(`fast-gate verdict=${gate.decision.verdict} reason=${gate.decision.reason}\n`),
  );
  if (gate.decision.verdict === "deny") {
    ctx.writeOut(
      `${gate.redact(JSON.stringify({ verdict: "fail", fastGate: gate.decision }, null, 2))}\n`,
    );
    return { proceed: false, exitCode: 1 };
  }
  return { proceed: true, exitCode: 0 };
};

export const runReviewCommand = async (parsed, ctx) => {
  const deps = await loadReviewDeps();
  const diff = readDiff(parsed.diffPath ?? null, ctx);
  if (!diff.ok) {
    ctx.writeErr(`${diff.details}\n`);
    return 2;
  }
  const checklist = loadChecklistFiles(parsed.checklistDir, ctx.packageRoot);
  if (!checklist.ok) {
    ctx.writeErr(`${checklist.details}\n`);
    return 2;
  }
  const endpointExit = await runContainedPromiseExit(
    deps.resolveEndpoint(ctx.reviewProvider, ctx.reviewBaseUrl),
  );
  if (Exit.isFailure(endpointExit)) {
    ctx.writeErr(`${deps.renderFailure(endpointExit.cause)}\n`);
    return deps.exitCodeForError(endpointExit.cause);
  }
  const author = await loadAuthorRecord(parsed, ctx);
  if (!author.ok) {
    ctx.writeErr(`${author.details}\n`);
    return 2;
  }
  const sessionId = randomUUID();
  const reviewerModel = ctx.reviewerModel;
  if (parsed.fastGate) {
    if (reviewerModel.length === 0) {
      ctx.writeErr(`${deps.REVIEW_MODEL_ENV} is not set.\n`);
      return 2;
    }
    const identityExit = await runContainedPromiseExit(
      deps.establishIdentity({
        reviewerModel,
        authorModel: author.author.model,
        authorSessionId: author.author.sessionId,
        authorSource: author.author.source,
        sessionId,
      }),
    );
    if (Exit.isFailure(identityExit)) {
      ctx.writeErr(`${deps.renderFailure(identityExit.cause)}\n`);
      return deps.exitCodeForError(identityExit.cause);
    }
    const preflight = await runFastGateStep(diff.text, checklist.files, sessionId, ctx.mode, ctx);
    if (!preflight.proceed) {
      return preflight.exitCode;
    }
  }
  const loaded = await loadCredential(ctx.mode, endpointExit.value, ctx, deps);
  if (!loaded.ok) {
    ctx.writeErr(`${loaded.details}\n`);
    return 2;
  }
  if (loaded.credential.presence !== "set" || loaded.credential.token === null) {
    ctx.writeErr(`${missingCredentialText(loaded.credential)}\n`);
    return 2;
  }
  if (loaded.credential.format.format !== "ok") {
    ctx.writeErr(
      `provider credential format is ${loaded.credential.format.formatReason} (${deps.PROVIDER_CREDENTIAL_ENV})\n`,
    );
    return 2;
  }
  if (reviewerModel.length === 0) {
    ctx.writeErr(`${deps.REVIEW_MODEL_ENV} is not set.\n`);
    return 2;
  }
  const audit = deps.makeMemoryAuditLog();
  const reviewLayer = ctx.reviewLayer ?? deps.makeReviewLayer(endpointExit.value, audit);
  const program = deps.runReview({
    diffText: diff.text,
    checklistFiles: checklist.files,
    apiKey: loaded.credential.token,
    reviewerModel,
    author: author.author,
    sessionId,
  }).pipe(Effect.provide(reviewLayer));
  const exit = await runContainedPromiseExit(program);
  const entries = await runContainedPromise(audit.read());
  for (const entry of entries) {
    ctx.writeErr(
      loaded.credential.redact(
        `audit event=${entry.event} tag=${entry.tag} purpose=${entry.purpose} actor=${entry.actor} at=${entry.at}\n`,
      ),
    );
  }
  if (Exit.isFailure(exit)) {
    ctx.writeErr(`${loaded.credential.redact(deps.renderFailure(exit.cause))}\n`);
    return deps.exitCodeForError(exit.cause);
  }
  ctx.writeOut(`${loaded.credential.redact(JSON.stringify(exit.value, null, 2))}\n`);
  return exit.value.verdict === "pass" ? 0 : 1;
};
