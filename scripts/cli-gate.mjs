import { closeSync, openSync, readSync } from "node:fs";
import { Cause, Effect, Exit, Option } from "effect";
import { isEvalBlockedByBehavior } from "./bootstrap-codegen.mjs";
import { runContainedPromise, runContainedPromiseExit } from "./cli-runtime.mjs";

if (!isEvalBlockedByBehavior()) {
  throw new Error("ironcage: CLI module requires --disallow-code-generation-from-strings");
}

let cachedGateDepsPromise = null;

const loadGateDeps = () => {
  if (!isEvalBlockedByBehavior()) {
    throw new Error("ironcage: CLI module requires --disallow-code-generation-from-strings");
  }
  if (cachedGateDepsPromise === null) {
    cachedGateDepsPromise = Promise.all([
      import("../dist/decision/index.js"),
      import("../dist/review/checklist.js"),
      import("../dist/review/credentials.js"),
      import("../dist/review/diff.js"),
      import("../dist/review/errors.js"),
      import("../dist/review/key-sources.js"),
      import("../dist/security/audit.js"),
    ]).then(
      ([
        {
          buildActionGateRequest,
          buildDiffChecklistRequest,
          evaluateActionGateResult,
          evaluateDiffChecklistResult,
          gateExitCode,
          makeDecisionLayer,
          parseGatePolicyFile,
          resolveDecisionEndpoint,
          runFailClosedGate,
          STEALTH_UNICODE_QUESTION_ID,
          validateDecisionRequest,
        },
        { parseChecklist },
        { resolveCredentialForCli },
        { parseDiff },
        { renderFailure },
        { DECISION_KEYCHAIN_ACCOUNT },
        { makeMemoryAuditLog },
      ]) => ({
        buildActionGateRequest,
        buildDiffChecklistRequest,
        evaluateActionGateResult,
        evaluateDiffChecklistResult,
        gateExitCode,
        makeDecisionLayer,
        parseGatePolicyFile,
        resolveDecisionEndpoint,
        runFailClosedGate,
        STEALTH_UNICODE_QUESTION_ID,
        validateDecisionRequest,
        parseChecklist,
        resolveCredentialForCli,
        parseDiff,
        renderFailure,
        DECISION_KEYCHAIN_ACCOUNT,
        makeMemoryAuditLog,
      }),
    );
  }
  return cachedGateDepsPromise;
};

const MAX_POLICY_READ_BYTES = 256_000;
const MAX_INPUT_READ_BYTES = 2_000_000;

const readErrorCode = (error) => {
  if (typeof error === "object" && error !== null && "code" in error) {
    return String(error.code);
  }
  return "read-failed";
};

const readBoundedFd = (fd, maxBytes) => {
  const chunks = [];
  const scratch = Buffer.alloc(16_384);
  let total = 0;
  for (;;) {
    const n = readSync(fd, scratch, 0, scratch.length, null);
    if (n === 0) {
      break;
    }
    total += n;
    if (total > maxBytes) {
      return { ok: false, code: "too-large" };
    }
    chunks.push(Buffer.from(scratch.subarray(0, n)));
  }
  return { ok: true, text: Buffer.concat(chunks).toString("utf8") };
};

const readBoundedFile = (filePath, maxBytes) => {
  let fd = null;
  try {
    fd = openSync(filePath, "r");
    return readBoundedFd(fd, maxBytes);
  } catch (error) {
    return { ok: false, code: readErrorCode(error) };
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
};

const readBoundedStream = async (stream, maxBytes) => {
  const chunks = [];
  let total = 0;
  try {
    for await (const raw of stream) {
      const buf = typeof raw === "string" ? Buffer.from(raw, "utf8") : Buffer.from(raw);
      total += buf.length;
      if (total > maxBytes) {
        return { ok: false, code: "too-large" };
      }
      chunks.push(buf);
    }
    return { ok: true, text: Buffer.concat(chunks).toString("utf8") };
  } catch (error) {
    return { ok: false, code: readErrorCode(error) };
  }
};

const readGateInput = async (inputPath, ctx) => {
  if (inputPath === null && (ctx.isStdinTty === true || ctx.stdinStream === undefined)) {
    return { ok: false, details: "gate input is required. Pass --input or pipe input on stdin." };
  }
  if (inputPath === null) {
    const read = await readBoundedStream(ctx.stdinStream, MAX_INPUT_READ_BYTES);
    if (!read.ok) {
      return {
        ok: false,
        details:
          read.code === "too-large"
            ? `gate input exceeds ${String(MAX_INPUT_READ_BYTES)} bytes`
            : `unable to read gate input (${read.code})`,
      };
    }
    return read;
  }
  const read = readBoundedFile(inputPath, MAX_INPUT_READ_BYTES);
  if (!read.ok) {
    return {
      ok: false,
      details:
        read.code === "too-large"
          ? `gate input exceeds ${String(MAX_INPUT_READ_BYTES)} bytes`
          : `unable to read gate input (${read.code})`,
    };
  }
  return read;
};

const renderDecisionCause = (cause, renderFailure) => {
  const err = Cause.findErrorOption(cause);
  if (Option.isSome(err) && typeof err.value === "object" && err.value !== null && "details" in err.value) {
    return String(err.value.details);
  }
  return renderFailure(cause);
};

const missingCredentialText = (credential) => {
  const lines = ["decision credential is missing"];
  for (const attempt of credential.attempts) {
    lines.push(`${attempt.id}: ${attempt.presence}`);
  }
  return lines.join("\n");
};

const resolveDecisionCredential = async (mode, endpointUrl, ctx, deps) => {
  const fallbackEnv =
    ctx.decisionEnvSecret.length > 0
      ? ctx.decisionEnvSecret
      : ctx.reviewProvider === "gemini"
        ? ctx.providerEnvSecret
        : "";
  const baseEndpointUrl = endpointUrl.endsWith("/decisions")
    ? endpointUrl.slice(0, -"/decisions".length)
    : endpointUrl;
  const endpoint = { kind: "gemini", url: baseEndpointUrl };
  const execLayer = ctx.secretExecLayer;
  if (execLayer === undefined || execLayer === null) {
    return { ok: false, details: "no SecretExec layer wired in GateCliContext" };
  }
  const exit = await runContainedPromiseExit(
    deps.resolveCredentialForCli({
      mode,
      platform: ctx.platform,
      helperPath: ctx.helperPath,
      envSecret: fallbackEnv,
      endpoint,
      account: deps.DECISION_KEYCHAIN_ACCOUNT,
      systemRoot: ctx.systemRoot,
      windir: ctx.windir,
    }).pipe(Effect.provide(execLayer)),
  );
  if (Exit.isFailure(exit)) {
    return { ok: false, details: deps.renderFailure(exit.cause) };
  }
  const cred = exit.value;
  if (cred.presence !== "set" || cred.token === null) {
    return { ok: false, details: missingCredentialText(cred) };
  }
  if (cred.format.format !== "ok") {
    return { ok: false, details: `decision credential format is ${cred.format.formatReason}` };
  }
  return { ok: true, credential: cred };
};

const emitAuditEntries = async (audit, redact, writeErr) => {
  const entries = await runContainedPromise(audit.read());
  for (const entry of entries) {
    writeErr(
      redact(`audit event=${entry.event} tag=${entry.tag} purpose=${entry.purpose} actor=${entry.actor} at=${entry.at}\n`),
    );
  }
};

export const runGateCommand = async (parsed, ctx) => {
  const deps = await loadGateDeps();
  const policyRead = readBoundedFile(parsed.policyPath, MAX_POLICY_READ_BYTES);
  if (!policyRead.ok) {
    ctx.writeErr(`unable to read policy file (${policyRead.code})\n`);
    return 2;
  }
  const policyExit = await runContainedPromiseExit(deps.parseGatePolicyFile(policyRead.text));
  if (Exit.isFailure(policyExit)) {
    ctx.writeErr(`${renderDecisionCause(policyExit.cause, deps.renderFailure)}\n`);
    return 2;
  }
  const inputRead = await readGateInput(parsed.inputPath, ctx);
  if (!inputRead.ok) {
    ctx.writeErr(`${inputRead.details}\n`);
    return 2;
  }
  const endpointExit = await runContainedPromiseExit(deps.resolveDecisionEndpoint(ctx.decisionBaseUrl));
  if (Exit.isFailure(endpointExit)) {
    ctx.writeErr(`${renderDecisionCause(endpointExit.cause, deps.renderFailure)}\n`);
    return 2;
  }
  const loaded = await resolveDecisionCredential(ctx.mode, endpointExit.value, ctx, deps);
  if (!loaded.ok) {
    ctx.writeErr(`${loaded.details}\n`);
    return 2;
  }
  const reqExit = await runContainedPromiseExit(
    deps.buildActionGateRequest(inputRead.text, policyExit.value.checks),
  );
  if (Exit.isFailure(reqExit)) {
    ctx.writeErr(`${renderDecisionCause(reqExit.cause, deps.renderFailure)}\n`);
    return 2;
  }
  const request =
    policyExit.value.model !== undefined
      ? { ...reqExit.value, model: policyExit.value.model }
      : reqExit.value;
  const validReqExit = await runContainedPromiseExit(deps.validateDecisionRequest(request));
  if (Exit.isFailure(validReqExit)) {
    ctx.writeErr(`${renderDecisionCause(validReqExit.cause, deps.renderFailure)}\n`);
    return 2;
  }
  const audit = deps.makeMemoryAuditLog();
  const layer = ctx.providerLayer ?? deps.makeDecisionLayer(audit, endpointExit.value);
  let summary = null;
  const decision = await runContainedPromise(
    deps.runFailClosedGate(request, loaded.credential.token, (result) => {
      summary = deps.evaluateActionGateResult(result, policyExit.value);
      return {
        verdict: summary.verdict,
        reason: summary.reason,
        value: summary.value,
        confidence: summary.confidence,
      };
    }).pipe(Effect.provide(layer)),
  );
  await emitAuditEntries(audit, loaded.credential.redact, ctx.writeErr);
  const payload = summary ?? decision;
  ctx.writeOut(`${loaded.credential.redact(JSON.stringify(payload, null, 2))}\n`);
  return deps.gateExitCode(decision.verdict);
};

export const runFastGatePreflight = async (diffText, checklistFiles, sessionId, ctx) => {
  const deps = await loadGateDeps();
  const endpointExit = await runContainedPromiseExit(deps.resolveDecisionEndpoint(ctx.decisionBaseUrl));
  if (Exit.isFailure(endpointExit)) {
    return { ok: false, details: renderDecisionCause(endpointExit.cause, deps.renderFailure) };
  }
  const loaded = await resolveDecisionCredential(ctx.mode, endpointExit.value, ctx, deps);
  if (!loaded.ok) {
    return { ok: false, details: loaded.details };
  }
  const parsedChecklist = await runContainedPromiseExit(deps.parseChecklist(checklistFiles));
  if (Exit.isFailure(parsedChecklist)) {
    return { ok: false, details: deps.renderFailure(parsedChecklist.cause) };
  }
  const parsedDiff = await runContainedPromiseExit(deps.parseDiff(diffText));
  if (Exit.isFailure(parsedDiff)) {
    return { ok: false, details: deps.renderFailure(parsedDiff.cause) };
  }
  const req = deps.buildDiffChecklistRequest(parsedChecklist.value, parsedDiff.value, sessionId);
  const expectedRuleIds = parsedChecklist.value.rules
    .filter((rule) => rule.enforcement === "reviewer")
    .map((rule) => rule.id);
  const audit = deps.makeMemoryAuditLog();
  const layer = ctx.providerLayer ?? deps.makeDecisionLayer(audit, endpointExit.value);
  const decision = await runContainedPromise(
    deps.runFailClosedGate(req, loaded.credential.token, (result) =>
      deps.evaluateDiffChecklistResult(result, undefined, expectedRuleIds, {
        requireStealthUnicode: Object.hasOwn(req.questions, deps.STEALTH_UNICODE_QUESTION_ID),
      }),
    ).pipe(Effect.provide(layer)),
  );
  await emitAuditEntries(audit, loaded.credential.redact, ctx.writeErr);
  return { ok: true, decision, redact: loaded.credential.redact };
};
