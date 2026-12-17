import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import * as nodeModule from "node:module";
const { createRequire } = nodeModule;
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as EffectPkg from "effect";
import { z } from "zod";
import { isEvalBlockedByBehavior } from "./bootstrap-codegen.mjs";
import {
  assertRegisterHooksSupported,
  CLI_CONTAINMENT_LAYER,
  CONTAINED_CONFIG_PROVIDER,
  CONTAINED_LOGGER_LAYER,
  getCliContainmentFallback,
  isRegisteredCliContainmentDefaultValue,
  isRegisteredCliContainmentGetter,
  notifyHardeningCompleted,
  notifyHardeningStarted,
  runContainedFork,
  runContainedSync,
  silentConsole,
  upgradeCliContainmentDefault,
} from "./effect-containment.mjs";
import {
  ALLOWED_SRC_EFFECT_IMPORTS,
  collectProvenanceNativeGlobals,
  EAGER_KNOWN_GLOBAL_ACCESSORS,
  EXPLICIT_INTRINSIC_NAMES,
  getInitialEligibleHostGlobalValue,
  isInitialGlobalSnapshotValue,
  isNativeFunction,
  isNativePlatformObject,
  isWebIdlConstructor,
  KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS,
  LOCKED_GLOBAL_CROWN_JEWELS,
  LOCKED_GLOBAL_DENYLIST,
  LOCKED_HOST_GLOBAL_NAMES,
  OBJECT_PROTOTYPE_LEGACY_ACCESSORS,
  REGEXP_LEGACY_STATICS,
  UNLOCK_ELIGIBLE_HOST_GLOBALS,
  UNLOCKED_GLOBAL_BINDING_ALLOWLIST,
  VALUE_FREEZE_EXEMPT_GLOBALS,
} from "./fence-constants.mjs";

export {
  ALLOWED_SRC_EFFECT_IMPORTS,
  EXPLICIT_INTRINSIC_NAMES,
  KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS,
  LOCKED_GLOBAL_CROWN_JEWELS,
  LOCKED_GLOBAL_DENYLIST,
  LOCKED_HOST_GLOBAL_NAMES,
  OBJECT_PROTOTYPE_LEGACY_ACCESSORS,
  REGEXP_LEGACY_STATICS,
  UNLOCK_ELIGIBLE_HOST_GLOBALS,
  UNLOCKED_GLOBAL_BINDING_ALLOWLIST,
  VALUE_FREEZE_EXEMPT_GLOBALS,
};

export const SUPPORTED_EFFECT_RANGE = ">=4.1.4 <4.1.7";
const SUPPORTED_EFFECT_VERSION_RE = /^(\d+)\.(\d+)\.(\d+)(?:\+[0-9A-Za-z.-]+)?$/;
const SEMVER_COMPARATOR_RE = /^(>=|<=|>|<|=)?(\d+)\.(\d+)\.(\d+)$/;

const parseSemverTuple = (majorStr, minorStr, patchStr) => {
  const major = Number(majorStr);
  const minor = Number(minorStr);
  const patch = Number(patchStr);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    return null;
  }
  return [major, minor, patch];
};

const compareSemverTuples = (left, right) => {
  if (left[0] !== right[0]) {
    return left[0] - right[0];
  }
  if (left[1] !== right[1]) {
    return left[1] - right[1];
  }
  return left[2] - right[2];
};

const parseSemverRange = (range) => {
  if (typeof range !== "string" || range.trim().length === 0) {
    return null;
  }
  const rawClauses = range.split("||");
  const clauses = [];
  for (const rawClause of rawClauses) {
    const trimmed = rawClause.trim();
    if (trimmed.length === 0) {
      return null;
    }
    const tokens = trimmed.split(/\s+/);
    const comparators = [];
    for (const token of tokens) {
      const match = SEMVER_COMPARATOR_RE.exec(token);
      if (match === null) {
        return null;
      }
      const tuple = parseSemverTuple(match[2], match[3], match[4]);
      if (tuple === null) {
        return null;
      }
      comparators.push({
        op: match[1] ?? "=",
        version: tuple,
      });
    }
    clauses.push(comparators);
  }
  return clauses;
};

export const isSupportedEffectVersion = (version, range = SUPPORTED_EFFECT_RANGE) => {
  if (typeof version !== "string") {
    return false;
  }
  const match = SUPPORTED_EFFECT_VERSION_RE.exec(version);
  if (match === null) {
    return false;
  }
  const parsedVersion = parseSemverTuple(match[1], match[2], match[3]);
  if (parsedVersion === null) {
    return false;
  }
  const clauses = parseSemverRange(range);
  if (clauses === null) {
    return false;
  }
  return clauses.some((comparators) =>
    comparators.every(({ op, version: bound }) => {
      const cmp = compareSemverTuples(parsedVersion, bound);
      if (op === ">=") {
        return cmp >= 0;
      }
      if (op === "<=") {
        return cmp <= 0;
      }
      if (op === ">") {
        return cmp > 0;
      }
      if (op === "<") {
        return cmp < 0;
      }
      return cmp === 0;
    }),
  );
};

const normalizeComparablePath = (p) =>
  process.platform === "win32" ? p.toLowerCase() : p;

const sameRealPath = (left, right) =>
  normalizeComparablePath(left) === normalizeComparablePath(right);

const isPathInsideDir = (candidate, dir) => {
  const rel = path.relative(normalizeComparablePath(dir), normalizeComparablePath(candidate));
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};

const OWN_REQUIRE = createRequire(import.meta.url);

let INSPECTOR_LOAD_ERROR = null;
const INSPECTOR_MODULE = (() => {
  try {
    return OWN_REQUIRE("node:inspector");
  } catch (error) {
    INSPECTOR_LOAD_ERROR = error;
    return null;
  }
})();

const INSPECTOR_REMEDIATION =
  "run without --permission, or pass --allow-inspector on Node 24+ (Node 22.x --permission restricts node:inspector with no allow flag)";

const formatErrorDetail = (error) => {
  if (error !== null && typeof error === "object") {
    const code = typeof error.code === "string" && error.code.length > 0 ? error.code : null;
    const name = typeof error.name === "string" && error.name.length > 0 ? error.name : "Error";
    const msg = typeof error.message === "string" ? error.message.trim() : String(error);
    const prefix = code !== null ? `${code} (${name})` : name;
    return msg.length > 0 ? `${prefix}: ${msg}` : prefix;
  }
  return String(error);
};

const stripUtf8Bom = (text) => (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);

const isPlainJsonObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const formatDuplicateCheckRemediation = (leg, options = {}) => {
  if (leg === "inspector") {
    return `; ${INSPECTOR_REMEDIATION}`;
  }
  if (
    leg === "package.json" &&
    typeof options.pkgJsonPath === "string" &&
    options.pkgJsonPath.length > 0
  ) {
    return `; ensure ${options.pkgJsonPath} is readable valid JSON, or under node --permission ensure --allow-fs-read covers ${options.pkgJsonPath}`;
  }
  if (leg === "realpath" && typeof options.fsPath === "string" && options.fsPath.length > 0) {
    return `; ensure ${options.fsPath} is accessible, or under node --permission ensure --allow-fs-read covers ${options.fsPath}`;
  }
  return "";
};

const formatDuplicateCheckUnavailableFailure = (leg, detail, options = {}) => ({
  label: "effect.duplicateCheckUnavailable",
  error: `Post-hardening duplicate Effect check unavailable (${leg} leg failed): ${detail}${formatDuplicateCheckRemediation(leg, options)}`,
});

const DUPLICATE_CHECK_LEG_ERROR_TAG = Symbol("ironcage.duplicateCheckLegError");

const createDuplicateCheckLegError = (leg, detail, options = {}) => {
  const failure = formatDuplicateCheckUnavailableFailure(leg, detail, options);
  const err = new Error(failure.error);
  err[DUPLICATE_CHECK_LEG_ERROR_TAG] = failure;
  return err;
};

const isDuplicateCheckLegError = (error) =>
  error !== null && typeof error === "object" && DUPLICATE_CHECK_LEG_ERROR_TAG in error;

const isMissingFsError = (error) =>
  error !== null &&
  typeof error === "object" &&
  (error.code === "ENOENT" || error.code === "ENOTDIR");

const readEffectPkgMeta = (requireFromPath) => {
  let pkgPath;
  try {
    const req = requireFromPath === import.meta.url ? OWN_REQUIRE : createRequire(requireFromPath);
    pkgPath = req.resolve("effect/package.json");
  } catch (error) {
    if (
      error !== null &&
      typeof error === "object" &&
      (error.code === "MODULE_NOT_FOUND" || error.code === "ERR_MODULE_NOT_FOUND")
    ) {
      return null;
    }
    throw error;
  }
  const realPath = realpathSync(pkgPath);
  const parsed = JSON.parse(stripUtf8Bom(readFileSync(realPath, "utf8")));
  const version =
    isPlainJsonObject(parsed) && typeof parsed.version === "string"
      ? parsed.version
      : "unknown";
  return Object.freeze({ version, realPath });
};

const OWN_EFFECT_PKG_META = (() => {
  try {
    return readEffectPkgMeta(import.meta.url);
  } catch {
    return null;
  }
})();

const OWN_EFFECT_VERSION = OWN_EFFECT_PKG_META?.version ?? "unknown";
const OWN_EFFECT_REALPATH = OWN_EFFECT_PKG_META?.realPath ?? "<unresolved>";
const OWN_EFFECT_DIR_REALPATH =
  OWN_EFFECT_PKG_META !== null ? path.dirname(OWN_EFFECT_PKG_META.realPath) : "<unresolved>";
const CONTEXT_REF_UPGRADE_GUIDANCE = `(installed effect@${OWN_EFFECT_VERSION}, tested effect@4.1.4; see docs/threat-model.md#upgrading-effect)`;

const formatContextRefVerificationError = (detail) =>
  `Post-hardening Context.Reference verification failed: ${detail} ${CONTEXT_REF_UPGRADE_GUIDANCE}`;

const checkEffectVersionSupport = () => {
  if (OWN_EFFECT_PKG_META === null || !isSupportedEffectVersion(OWN_EFFECT_VERSION)) {
    return {
      label: "effect.unsupportedVersion",
      error: `Post-hardening Effect version check failed: installed effect@${OWN_EFFECT_VERSION} at ${OWN_EFFECT_REALPATH} is outside supported peer range ${SUPPORTED_EFFECT_RANGE}; pin effect within "${SUPPORTED_EFFECT_RANGE}" (tested against effect@4.1.4; see docs/threat-model.md#upgrading-effect)`,
    };
  }
  return null;
};

const isEffectDirName = (dirPath) => {
  const base = path.basename(dirPath);
  return process.platform === "win32" ? base.toLowerCase() === "effect" : base === "effect";
};

const isNodeModulesDirName = (dirPath) => {
  const base = path.basename(dirPath);
  return process.platform === "win32"
    ? base.toLowerCase() === "node_modules"
    : base === "node_modules";
};

const isNodeModulesEffectPackageRoot = (dirPath) =>
  isEffectDirName(dirPath) && isNodeModulesDirName(path.dirname(dirPath));

const hasEffectPackageSignature = (parsed) => {
  if (!isPlainJsonObject(parsed)) {
    return false;
  }
  const { exports: pkgExports, repository } = parsed;
  if (
    isPlainJsonObject(pkgExports) &&
    Object.hasOwn(pkgExports, "./internal/*") &&
    pkgExports["./internal/*"] === null &&
    Object.hasOwn(pkgExports, "./schema") &&
    Object.hasOwn(pkgExports, "./cli")
  ) {
    return true;
  }
  if (
    isPlainJsonObject(repository) &&
    repository.url === "https://github.com/Effect-TS/effect.git" &&
    repository.directory === "packages/effect"
  ) {
    return true;
  }
  return false;
};

const hasNodeModulesSubdir = (dirPath) => {
  try {
    return statSync(path.join(dirPath, "node_modules")).isDirectory();
  } catch {
    return false;
  }
};

const resolveCandidateFsPath = (urlOrPath) => {
  if (typeof urlOrPath !== "string" || urlOrPath.length === 0) {
    return null;
  }
  let fsPath;
  if (urlOrPath.startsWith("file://")) {
    try {
      fsPath = fileURLToPath(new URL(urlOrPath));
    } catch (error) {
      throw createDuplicateCheckLegError(
        "path",
        `failed to convert file URL ${urlOrPath}: ${formatErrorDetail(error)}`,
      );
    }
  } else if (path.isAbsolute(urlOrPath)) {
    fsPath = urlOrPath;
  } else {
    return null;
  }
  try {
    const realFsPath = realpathSync(fsPath);
    return { fsPath, realFsPath };
  } catch (error) {
    if (isMissingFsError(error)) {
      return null;
    }
    throw createDuplicateCheckLegError(
      "realpath",
      `failed to realpath ${fsPath}: ${formatErrorDetail(error)}`,
      { fsPath },
    );
  }
};

const MAX_DIR_EFFECT_META_CACHE_ENTRIES = 256;
let dirToEffectPkgMetaCache = new Map();

const setDirEffectPkgMetaCache = (key, value) => {
  if (
    !dirToEffectPkgMetaCache.has(key) &&
    dirToEffectPkgMetaCache.size >= MAX_DIR_EFFECT_META_CACHE_ENTRIES
  ) {
    const oldestKey = dirToEffectPkgMetaCache.keys().next().value;
    if (oldestKey !== undefined) {
      dirToEffectPkgMetaCache.delete(oldestKey);
    }
  }
  dirToEffectPkgMetaCache.set(key, value);
};

const findEnclosingEffectPkgMeta = (filePath) => {
  const startDir = path.dirname(path.resolve(filePath));
  let cur = startDir;
  const steps = [];
  let baseValue = null;
  let seenBoundary = false;
  while (true) {
    const key = normalizeComparablePath(cur);
    if (dirToEffectPkgMetaCache.has(key)) {
      baseValue = dirToEffectPkgMetaCache.get(key) ?? null;
      break;
    }
    const matchesByNmRoot = isNodeModulesEffectPackageRoot(cur);
    const pkgJsonPath = path.join(cur, "package.json");
    let pkgJsonExists = false;
    let parsed = null;
    let hadSkippedPkgError = false;
    try {
      const raw = readFileSync(pkgJsonPath, "utf8");
      pkgJsonExists = true;
      parsed = JSON.parse(stripUtf8Bom(raw));
      if (!isPlainJsonObject(parsed)) {
        throw createDuplicateCheckLegError(
          "package.json",
          `invalid JSON object in ${pkgJsonPath}`,
          { pkgJsonPath },
        );
      }
    } catch (error) {
      if (isMissingFsError(error)) {
        pkgJsonExists = false;
      } else if (!seenBoundary || matchesByNmRoot) {
        if (isDuplicateCheckLegError(error)) {
          throw error;
        }
        throw createDuplicateCheckLegError(
          "package.json",
          `failed to read or parse ${pkgJsonPath}: ${formatErrorDetail(error)}`,
          { pkgJsonPath },
        );
      } else {
        hadSkippedPkgError = true;
        pkgJsonExists = false;
        parsed = null;
      }
    }
    const rawPkgName =
      pkgJsonExists && typeof parsed.name === "string" ? parsed.name.trim() : "";
    const hasOtherPkgName = rawPkgName.length > 0 && rawPkgName !== "effect";
    const hasDistEffectMarker = () => {
      try {
        return statSync(path.join(cur, "dist", "Effect.js")).isFile();
      } catch {
        return false;
      }
    };
    const matchesByPkgName =
      rawPkgName === "effect" && (matchesByNmRoot || hasDistEffectMarker());
    const matchesBySignature =
      pkgJsonExists &&
      hasEffectPackageSignature(parsed) &&
      (!hasOtherPkgName || hasDistEffectMarker());
    let selfMatch = null;
    if (matchesByNmRoot || matchesByPkgName || matchesBySignature) {
      let pkgDirRealPath;
      let pkgJsonRealPath = null;
      try {
        pkgDirRealPath = realpathSync(cur);
        if (pkgJsonExists) {
          pkgJsonRealPath = realpathSync(pkgJsonPath);
        }
      } catch (error) {
        const failedPath = pkgDirRealPath === undefined ? cur : pkgJsonPath;
        throw createDuplicateCheckLegError(
          "realpath",
          `failed to resolve ${failedPath}: ${formatErrorDetail(error)}`,
          { fsPath: failedPath },
        );
      }
      const version =
        parsed !== null && typeof parsed.version === "string" && parsed.version.length > 0
          ? parsed.version
          : "unknown";
      selfMatch = Object.freeze({
        pkgName: rawPkgName.length > 0 ? rawPkgName : null,
        version,
        pkgDirRealPath,
        pkgJsonRealPath,
      });
    }
    if (pkgJsonExists || hasNodeModulesSubdir(cur)) {
      seenBoundary = true;
    }
    steps.push({ key, selfMatch, hadSkippedPkgError });
    if (isNodeModulesDirName(cur)) {
      baseValue = null;
      break;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      baseValue = null;
      break;
    }
    cur = parent;
  }
  let topMatch = baseValue;
  let anySkippedErrorAbove = false;
  for (let i = steps.length - 1; i >= 0; i -= 1) {
    if (steps[i].hadSkippedPkgError) {
      anySkippedErrorAbove = true;
    }
    if (topMatch === null && steps[i].selfMatch !== null) {
      topMatch = steps[i].selfMatch;
    }
    if (!anySkippedErrorAbove) {
      setDirEffectPkgMetaCache(steps[i].key, topMatch);
    }
  }
  return topMatch;
};

const findEnclosingEffectPkgMetaForCandidate = (urlOrPath) => {
  const resolved = resolveCandidateFsPath(urlOrPath);
  if (resolved === null) {
    return null;
  }
  const byLogical = findEnclosingEffectPkgMeta(resolved.fsPath);
  if (byLogical !== null) {
    return { meta: byLogical, triggerFilePath: resolved.realFsPath };
  }
  if (!sameRealPath(resolved.fsPath, resolved.realFsPath)) {
    const byReal = findEnclosingEffectPkgMeta(resolved.realFsPath);
    if (byReal !== null) {
      return { meta: byReal, triggerFilePath: resolved.realFsPath };
    }
  }
  return null;
};

const getOutermostNodeModulesParent = (filePath) => {
  const resolved = path.resolve(filePath);
  const parsed = path.parse(resolved);
  const rest = resolved.slice(parsed.root.length);
  const segments = rest.split(path.sep).filter((segment) => segment.length > 0);
  const idx = segments.findIndex((segment) =>
    process.platform === "win32"
      ? segment.toLowerCase() === "node_modules"
      : segment === "node_modules",
  );
  if (idx === -1) {
    return null;
  }
  return path.join(parsed.root, ...segments.slice(0, idx));
};

const getLowestCommonAncestorDir = (leftDir, rightDir) => {
  const leftResolved = path.resolve(leftDir);
  const rightResolved = path.resolve(rightDir);
  const leftParsed = path.parse(leftResolved);
  const rightParsed = path.parse(rightResolved);
  if (normalizeComparablePath(leftParsed.root) !== normalizeComparablePath(rightParsed.root)) {
    return null;
  }
  const leftSegs = leftResolved
    .slice(leftParsed.root.length)
    .split(path.sep)
    .filter((segment) => segment.length > 0);
  const rightSegs = rightResolved
    .slice(rightParsed.root.length)
    .split(path.sep)
    .filter((segment) => segment.length > 0);
  const common = [];
  const minLen = Math.min(leftSegs.length, rightSegs.length);
  for (let i = 0; i < minLen; i += 1) {
    if (normalizeComparablePath(leftSegs[i]) !== normalizeComparablePath(rightSegs[i])) {
      break;
    }
    common.push(leftSegs[i]);
  }
  if (common.length === 0) {
    return null;
  }
  return path.join(leftParsed.root, ...common);
};

const hasWorkspacesPackageJson = (dir) => {
  const pkgJsonPath = path.join(dir, "package.json");
  if (!existsSync(pkgJsonPath)) {
    return false;
  }
  try {
    const parsed = JSON.parse(stripUtf8Bom(readFileSync(pkgJsonPath, "utf8")));
    if (!isPlainJsonObject(parsed)) {
      return false;
    }
    const { workspaces } = parsed;
    return workspaces !== null && typeof workspaces === "object";
  } catch {
    return false;
  }
};

const shareCommonAncestorAboveNodeModules = (leftRealPath, rightRealPath) => {
  const leftRoot = getOutermostNodeModulesParent(leftRealPath);
  const rightRoot = getOutermostNodeModulesParent(rightRealPath);
  if (leftRoot === null || rightRoot === null) {
    return false;
  }
  if (
    sameRealPath(leftRoot, rightRoot) ||
    isPathInsideDir(leftRoot, rightRoot) ||
    isPathInsideDir(rightRoot, leftRoot)
  ) {
    return true;
  }
  let cur = getLowestCommonAncestorDir(leftRoot, rightRoot);
  while (cur !== null) {
    if (hasWorkspacesPackageJson(cur)) {
      return true;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }
  return false;
};

const formatDuplicateEffectFailure = (otherMeta, triggerFilePath) => {
  const dedupeHint = shareCommonAncestorAboveNodeModules(
    OWN_EFFECT_REALPATH,
    otherMeta.pkgJsonRealPath ?? otherMeta.pkgDirRealPath,
  )
    ? "; dedupe with 'npm ls effect', 'npm dedupe', or package.json overrides"
    : "";
  const loadedPkgLabel =
    otherMeta.pkgName !== null && otherMeta.pkgName !== "effect"
      ? `${otherMeta.pkgName}@${otherMeta.version}`
      : `effect@${otherMeta.version}`;
  const loadedDescriptor =
    otherMeta.pkgJsonRealPath !== null
      ? `loaded ${loadedPkgLabel} at ${otherMeta.pkgJsonRealPath} (triggered by ${triggerFilePath})`
      : `loaded ${loadedPkgLabel} from ${otherMeta.pkgDirRealPath} (no package.json; triggered by ${triggerFilePath})`;
  return {
    label: "effect.duplicateInstance",
    error: `Post-hardening duplicate Effect instance detected: ironcage resolved effect@${OWN_EFFECT_VERSION} at ${OWN_EFFECT_REALPATH}, ${loadedDescriptor}${dedupeHint}`,
  };
};

let hardeningCompleted = false;
const MAX_LOADED_MODULE_URLS = 4096;
const loadedModuleFileUrls = new Set();
let loadedModuleFileUrlsOverflowed = false;

const checkLoadedPathForDuplicateEffect = (urlOrPath) => {
  if (OWN_EFFECT_PKG_META === null) {
    return null;
  }
  let match;
  try {
    match = findEnclosingEffectPkgMetaForCandidate(urlOrPath);
  } catch (error) {
    return isDuplicateCheckLegError(error)
      ? error[DUPLICATE_CHECK_LEG_ERROR_TAG]
      : formatDuplicateCheckUnavailableFailure("loadHook", formatErrorDetail(error));
  }
  if (match === null || sameRealPath(match.meta.pkgDirRealPath, OWN_EFFECT_DIR_REALPATH)) {
    return null;
  }
  return formatDuplicateEffectFailure(match.meta, match.triggerFilePath);
};

const effectDuplicateLoadHook = (url, context, nextLoad) => {
  if (typeof url === "string" && url.startsWith("file://")) {
    if (hardeningCompleted) {
      const duplicateFailure = checkLoadedPathForDuplicateEffect(url);
      if (duplicateFailure !== null) {
        throw formatHardenFailureError(duplicateFailure);
      }
    }
    const loaded = nextLoad(url, context);
    if (!hardeningCompleted && !loadedModuleFileUrlsOverflowed) {
      if (loadedModuleFileUrls.size >= MAX_LOADED_MODULE_URLS) {
        loadedModuleFileUrlsOverflowed = true;
      } else {
        loadedModuleFileUrls.add(url);
      }
    }
    return loaded;
  }
  return nextLoad(url, context);
};

assertRegisterHooksSupported(nodeModule);
nodeModule.registerHooks({ load: effectDuplicateLoadHook });

const collectInspectorLoadedScriptUrls = (inspectorMod = INSPECTOR_MODULE) => {
  if (typeof inspectorMod?.Session !== "function") {
    const detail =
      inspectorMod === INSPECTOR_MODULE && INSPECTOR_LOAD_ERROR !== null
        ? `node:inspector.Session is unavailable (${formatErrorDetail(INSPECTOR_LOAD_ERROR)})`
        : "node:inspector.Session is unavailable";
    return {
      ok: false,
      failure: formatDuplicateCheckUnavailableFailure("inspector", detail),
    };
  }
  const urls = [];
  let session = null;
  let inspectorCollected = false;
  try {
    session = new inspectorMod.Session();
    session.connect();
    session.on("Debugger.scriptParsed", (message) => {
      const scriptUrl = message?.params?.url;
      if (typeof scriptUrl === "string" && scriptUrl.startsWith("file://")) {
        urls.push(scriptUrl);
      }
    });
    let enableError = null;
    session.post("Debugger.enable", { maxScriptsCacheSize: 0 }, (err) => {
      if (err !== null && err !== undefined) {
        enableError = err;
      }
    });
    if (enableError !== null) {
      throw enableError;
    }
    let disableError = null;
    session.post("Debugger.disable", (err) => {
      if (err !== null && err !== undefined) {
        disableError = err;
      }
    });
    if (disableError !== null) {
      throw disableError;
    }
    inspectorCollected = true;
    return { ok: true, urls };
  } catch (error) {
    return {
      ok: false,
      failure: formatDuplicateCheckUnavailableFailure("inspector", formatErrorDetail(error)),
    };
  } finally {
    if (session !== null) {
      try {
        session.disconnect();
      } catch {
        // normal post-collection disconnect cleanup when inspectorCollected === true
        void inspectorCollected;
      }
    }
  }
};

const checkEffectDuplicateInstancesImpl = (sources = Object.create(null)) => {
  const failures = [];
  if (OWN_EFFECT_PKG_META === null) {
    return failures;
  }

  const collectInspector =
    Object.hasOwn(sources, "collectInspectorUrls") &&
    typeof sources.collectInspectorUrls === "function"
      ? sources.collectInspectorUrls
      : () => collectInspectorLoadedScriptUrls(INSPECTOR_MODULE);

  let inspectorUrls = [];
  try {
    const inspectorResult = collectInspector();
    if (
      inspectorResult === null ||
      typeof inspectorResult !== "object" ||
      inspectorResult.ok !== true ||
      !Array.isArray(inspectorResult.urls)
    ) {
      failures.push(
        inspectorResult?.failure ??
          formatDuplicateCheckUnavailableFailure(
            "inspector",
            "inspector script collector returned invalid result",
          ),
      );
    } else {
      inspectorUrls = inspectorResult.urls;
    }
  } catch (error) {
    failures.push(formatDuplicateCheckUnavailableFailure("inspector", formatErrorDetail(error)));
  }

  let requireCacheKeys = [];
  if (Object.hasOwn(sources, "requireCacheKeys") && sources.requireCacheKeys !== undefined) {
    requireCacheKeys = Array.from(sources.requireCacheKeys);
  } else {
    try {
      const cache = OWN_REQUIRE?.cache;
      if (cache === null || cache === undefined || typeof cache !== "object") {
        failures.push(
          formatDuplicateCheckUnavailableFailure(
            "require.cache",
            "module.createRequire().cache is unavailable",
          ),
        );
      } else {
        requireCacheKeys = Object.keys(cache);
      }
    } catch (error) {
      failures.push(
        formatDuplicateCheckUnavailableFailure("require.cache", formatErrorDetail(error)),
      );
    }
  }

  const loadedUrls =
    Object.hasOwn(sources, "loadedUrls") && sources.loadedUrls !== undefined
      ? Array.from(sources.loadedUrls)
      : [...loadedModuleFileUrls];

  const candidates = [...inspectorUrls, ...requireCacheKeys, ...loadedUrls];
  const seenDirRealPaths = new Set();
  const seenUnavailableErrors = new Set();
  for (const candidate of candidates) {
    let match;
    try {
      match = findEnclosingEffectPkgMetaForCandidate(candidate);
    } catch (error) {
      const failure = isDuplicateCheckLegError(error)
        ? error[DUPLICATE_CHECK_LEG_ERROR_TAG]
        : formatDuplicateCheckUnavailableFailure("candidate", formatErrorDetail(error));
      if (!seenUnavailableErrors.has(failure.error)) {
        seenUnavailableErrors.add(failure.error);
        failures.push(failure);
      }
      continue;
    }
    if (match === null || sameRealPath(match.meta.pkgDirRealPath, OWN_EFFECT_DIR_REALPATH)) {
      continue;
    }
    const normalizedKey = normalizeComparablePath(match.meta.pkgDirRealPath);
    if (seenDirRealPaths.has(normalizedKey)) {
      continue;
    }
    seenDirRealPaths.add(normalizedKey);
    failures.push(formatDuplicateEffectFailure(match.meta, match.triggerFilePath));
  }
  return failures;
};

const checkEffectDuplicateInstances = () => checkEffectDuplicateInstancesImpl();

export const checkEffectDuplicateInstancesForTest = (overrides = Object.create(null)) => {
  const allowed = Object.create(null);
  if (overrides !== null && typeof overrides === "object") {
    if (Object.hasOwn(overrides, "collectInspectorUrls")) {
      allowed.collectInspectorUrls = overrides.collectInspectorUrls;
    }
    if (Object.hasOwn(overrides, "requireCacheKeys")) {
      allowed.requireCacheKeys = overrides.requireCacheKeys;
    }
    if (Object.hasOwn(overrides, "loadedUrls")) {
      allowed.loadedUrls = overrides.loadedUrls;
    }
  }
  const prevCache = dirToEffectPkgMetaCache;
  dirToEffectPkgMetaCache = new Map();
  try {
    return checkEffectDuplicateInstancesImpl(allowed);
  } finally {
    dirToEffectPkgMetaCache = prevCache;
  }
};

export const inspectDuplicateEffectHookStateForTest = () =>
  Object.freeze({
    loadedModuleFileUrlsSize: loadedModuleFileUrls.size,
    loadedModuleFileUrlsOverflowed,
    dirToEffectPkgMetaCacheSize: dirToEffectPkgMetaCache.size,
  });

const {
  Arbitrary,
  BigDecimal,
  Cache,
  Cause,
  Channel,
  Chunk,
  Config,
  ConfigProvider,
  Context,
  Cron,
  Data,
  DateTime,
  Deferred,
  Duration,
  Effect,
  Effectable,
  Equal,
  ErrorReporter,
  ExecutionPlan,
  Exit,
  Fiber,
  FiberHandle,
  FiberMap,
  FiberSet,
  Glob,
  Graph,
  Hash,
  HashMap,
  HashRing,
  HashSet,
  Latch,
  Layer,
  Logger,
  Match,
  Metric,
  MutableHashMap,
  MutableHashSet,
  MutableList,
  MutableRef,
  Newtype,
  Optic,
  Option,
  PartitionedSemaphore,
  PubSub,
  Queue,
  Rational,
  Redacted,
  Ref,
  RequestResolver,
  Resource,
  Result,
  Schedule,
  Schema,
  SchemaGetter,
  Scope,
  ScopedCache,
  ScopedRef,
  SemVer,
  SemVerRange,
  Semaphore,
  Sink,
  Stream,
  String: EffString,
  SubscriptionRef,
  SynchronizedRef,
  Tracer,
  Trie,
  TxChunk,
  TxDeferred,
  TxHashMap,
  TxHashSet,
  TxPriorityQueue,
  TxPubSub,
  TxQueue,
  TxReentrantLock,
  TxRef,
  TxSemaphore,
  TxSubscriptionRef,
} = EffectPkg;

export const DISCOVERY_EFFECT_NAMESPACE_NAMES = Object.freeze([
  ...new Set([
    ...ALLOWED_SRC_EFFECT_IMPORTS,
    ...Object.entries(EffectPkg)
      .filter(
        ([, v]) =>
          v !== null &&
          v !== undefined &&
          typeof v === "object" &&
          v[Symbol.toStringTag] === "Module",
      )
      .map(([k]) => k),
  ]),
]);

const fnToString = Function.prototype.toString;
const ES_CLASS_SOURCE_RE = /^class(?:[\s{]|$)/;

const isEsClassConstructor = (fn) => {
  if (typeof fn !== "function") {
    return false;
  }
  const protoDesc = Object.getOwnPropertyDescriptor(fn, "prototype");
  if (protoDesc === undefined || protoDesc.writable !== false) {
    return false;
  }
  try {
    return ES_CLASS_SOURCE_RE.test(fnToString.call(fn).trimStart());
  } catch {
    return false;
  }
};

const VALUE_FREEZE_EXEMPT_SET = new Set(VALUE_FREEZE_EXEMPT_GLOBALS);

const globalKeyLabel = (key) => (typeof key === "symbol" ? String(key) : key);

const collectIntrinsicValueTargets = (unlockedSet = new Set()) => {
  const targets = [];
  const seenLabels = new Set();
  const pushTarget = (label, target) => {
    if (
      target === null ||
      target === undefined ||
      (typeof target !== "object" && typeof target !== "function")
    ) {
      return;
    }
    if (seenLabels.has(label)) {
      return;
    }
    seenLabels.add(label);
    targets.push([label, target]);
  };
  const pushProtoChainUpToBuiltins = (baseLabel, startObj) => {
    const visited = new Set();
    let cur = startObj;
    let depth = 0;
    while (
      cur !== null &&
      cur !== undefined &&
      !visited.has(cur) &&
      cur !== Object.prototype &&
      cur !== Error.prototype &&
      cur !== Function.prototype
    ) {
      visited.add(cur);
      pushTarget(depth === 0 ? baseLabel : `${baseLabel}.proto#${String(depth)}`, cur);
      cur = Object.getPrototypeOf(cur);
      depth += 1;
    }
  };

  for (const name of collectGlobalIntrinsicNames()) {
    if (unlockedSet.has(name)) {
      continue;
    }
    const value = globalThis[name];
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "function" && typeof value !== "object")
    ) {
      continue;
    }
    pushTarget(name, value);
    if (typeof value === "function" && "prototype" in value) {
      pushTarget(`${name}.prototype`, value.prototype);
    }
  }

  for (const entry of collectProvenanceNativeGlobals()) {
    if (typeof entry.key === "string" && unlockedSet.has(entry.key)) {
      continue;
    }
    const { label, value, kind } = entry;
    pushTarget(label, value);
    if (kind === "native-fn" || kind === "webidl-ctor") {
      if (
        "prototype" in value &&
        value.prototype !== null &&
        value.prototype !== undefined &&
        (typeof value.prototype === "object" || typeof value.prototype === "function")
      ) {
        pushProtoChainUpToBuiltins(`${label}.prototype`, value.prototype);
      }
    } else if (kind === "native-obj") {
      const ctor = value.constructor;
      if (typeof ctor === "function" && ctor !== Object && isNativeFunction(ctor)) {
        pushTarget(`${label}.constructor`, ctor);
        if (
          "prototype" in ctor &&
          ctor.prototype !== null &&
          ctor.prototype !== undefined &&
          (typeof ctor.prototype === "object" || typeof ctor.prototype === "function")
        ) {
          pushProtoChainUpToBuiltins(`${label}.constructor.prototype`, ctor.prototype);
        }
      }
      pushProtoChainUpToBuiltins(`${label}.prototype`, Object.getPrototypeOf(value));
    }
  }

  return targets;
};

const LOCKED_GLOBAL_DENYLIST_SET = new Set(LOCKED_GLOBAL_DENYLIST);

const collectZodImportGlobalValues = () => {
  const values = new Set();
  const roots = [
    globalThis.__zod_globalConfig,
    globalThis.__zod_globalRegistry,
    z.globalRegistry,
    z,
    z.core,
  ];
  for (const root of roots) {
    if (
      root === null ||
      root === undefined ||
      (typeof root !== "object" && typeof root !== "function")
    ) {
      continue;
    }
    values.add(root);
    let memberKeys;
    try {
      memberKeys = Reflect.ownKeys(root);
    } catch {
      continue;
    }
    for (const memberKey of memberKeys) {
      let memberDesc;
      try {
        memberDesc = Object.getOwnPropertyDescriptor(root, memberKey);
      } catch {
        continue;
      }
      if (memberDesc === undefined || !("value" in memberDesc)) {
        continue;
      }
      const memberValue = memberDesc.value;
      if (
        memberValue !== null &&
        memberValue !== undefined &&
        (typeof memberValue === "object" || typeof memberValue === "function")
      ) {
        values.add(memberValue);
      }
    }
  }
  return values;
};

const ZOD_IMPORT_GLOBAL_VALUES = collectZodImportGlobalValues();
const boundSetHas = Function.prototype.call.bind(Set.prototype.has);
const SKIPPED_NODE_BUILTIN_IDS = new Set([
  "sys",
  "punycode",
  "domain",
  "sqlite",
  "wasi",
  "sea",
  "trace_events",
]);

let cachedNodeBuiltinValues = null;

const addBuiltinPrototypeChainMembers = (values, obj) => {
  const seenProtos = new Set();
  let proto;
  try {
    proto = Object.getPrototypeOf(obj);
  } catch {
    return;
  }
  while (
    proto !== null &&
    proto !== Object.prototype &&
    proto !== Function.prototype &&
    !seenProtos.has(proto)
  ) {
    seenProtos.add(proto);
    values.add(proto);
    let keys;
    try {
      keys = Reflect.ownKeys(proto);
    } catch {
      keys = [];
    }
    for (const key of keys) {
      let desc;
      try {
        desc = Object.getOwnPropertyDescriptor(proto, key);
      } catch {
        continue;
      }
      if (desc === undefined || !("value" in desc)) {
        continue;
      }
      const member = desc.value;
      if (
        member !== null &&
        member !== undefined &&
        (typeof member === "object" || typeof member === "function")
      ) {
        values.add(member);
      }
    }
    try {
      proto = Object.getPrototypeOf(proto);
    } catch {
      break;
    }
  }
};

const getCachedNodeBuiltinValues = () => {
  if (cachedNodeBuiltinValues !== null) {
    return cachedNodeBuiltinValues;
  }
  const values = new Set();
  const getBuiltin = globalThis.process?.getBuiltinModule;
  if (typeof getBuiltin === "function") {
    for (const id of nodeModule.builtinModules) {
      const bare = id.startsWith("node:") ? id.slice(5) : id;
      const top = bare.split("/")[0];
      if (
        bare.startsWith("_") ||
        SKIPPED_NODE_BUILTIN_IDS.has(bare) ||
        SKIPPED_NODE_BUILTIN_IDS.has(top)
      ) {
        continue;
      }
      let mod;
      try {
        mod = getBuiltin(id);
      } catch {
        continue;
      }
      if (
        mod === null ||
        mod === undefined ||
        (typeof mod !== "object" && typeof mod !== "function")
      ) {
        continue;
      }
      values.add(mod);
      addBuiltinPrototypeChainMembers(values, mod);
      let memberKeys;
      try {
        memberKeys = Reflect.ownKeys(mod);
      } catch {
        continue;
      }
      for (const memberKey of memberKeys) {
        let memberDesc;
        try {
          memberDesc = Object.getOwnPropertyDescriptor(mod, memberKey);
        } catch {
          continue;
        }
        if (memberDesc === undefined || !("value" in memberDesc)) {
          continue;
        }
        const memberVal = memberDesc.value;
        if (
          memberVal !== null &&
          memberVal !== undefined &&
          (typeof memberVal === "object" || typeof memberVal === "function")
        ) {
          values.add(memberVal);
          addBuiltinPrototypeChainMembers(values, memberVal);
        }
      }
    }
  }
  cachedNodeBuiltinValues = values;
  return cachedNodeBuiltinValues;
};

const isLockedNodeBuiltinOrRequireValue = (val) => {
  if (val === null || val === undefined || (typeof val !== "object" && typeof val !== "function")) {
    return false;
  }
  if (typeof val === "function") {
    try {
      if (
        Object.is(val.cache, OWN_REQUIRE.cache) ||
        Object.is(val.extensions, OWN_REQUIRE.extensions) ||
        (typeof val.resolve === "function" && typeof val.resolve.paths === "function")
      ) {
        return true;
      }
    } catch {
      // ignore property access errors on exotic functions
    }
  }
  const builtinValues = getCachedNodeBuiltinValues();
  if (boundSetHas(builtinValues, val)) {
    return true;
  }
  let isModuleNamespace = false;
  try {
    isModuleNamespace =
      typeof val === "object" &&
      val[Symbol.toStringTag] === "Module" &&
      Object.getPrototypeOf(val) === null;
  } catch {
    isModuleNamespace = false;
  }
  if (isModuleNamespace) {
    try {
      if ("default" in val && boundSetHas(builtinValues, val.default)) {
        return true;
      }
    } catch {
      // ignore
    }
    let keys;
    try {
      keys = Reflect.ownKeys(val);
    } catch {
      keys = [];
    }
    for (const key of keys) {
      if (typeof key === "symbol") {
        continue;
      }
      let desc;
      try {
        desc = Object.getOwnPropertyDescriptor(val, key);
      } catch {
        continue;
      }
      if (desc === undefined || !("value" in desc)) {
        continue;
      }
      const propVal = desc.value;
      if (
        propVal !== null &&
        propVal !== undefined &&
        (typeof propVal === "object" || typeof propVal === "function") &&
        (boundSetHas(builtinValues, propVal) ||
          isInitialGlobalSnapshotValue(propVal) ||
          isNativeFunction(propVal) ||
          isNativePlatformObject(propVal) ||
          isWebIdlConstructor(propVal))
      ) {
        return true;
      }
    }
  }
  return false;
};

const validateUnlockedGlobals = (unlockedGlobals) => {
  if (unlockedGlobals === undefined) {
    return [];
  }
  if (!Array.isArray(unlockedGlobals)) {
    throw new TypeError("ironcage/harden: unlockedGlobals must be an array of non-empty strings");
  }
  const normalized = [];
  const seen = new Set();
  for (const entry of unlockedGlobals) {
    if (typeof entry !== "string" || entry.trim().length === 0 || entry !== entry.trim()) {
      throw new TypeError(
        `ironcage/harden: unlockedGlobals entries must be non-empty global names (received ${JSON.stringify(entry)})`,
      );
    }
    if (LOCKED_GLOBAL_DENYLIST_SET.has(entry)) {
      throw new TypeError(
        `ironcage/harden: global '${entry}' is on LOCKED_GLOBAL_DENYLIST and cannot be left unlocked`,
      );
    }
    if (!Object.hasOwn(globalThis, entry)) {
      throw new TypeError(
        `ironcage/harden: unlockedGlobals entry '${entry}' is not an own property on globalThis`,
      );
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, entry);
    if (
      desc !== undefined &&
      desc.configurable === false &&
      ("value" in desc ? desc.writable === false : desc.set === undefined)
    ) {
      throw new TypeError(
        `ironcage/harden: global '${entry}' is already non-writable and non-configurable on globalThis and cannot be left unlocked`,
      );
    }
    let currentValue;
    try {
      currentValue = desc !== undefined && "value" in desc ? desc.value : globalThis[entry];
    } catch {
      currentValue = undefined;
    }
    const isEligibleOriginalHostGlobal =
      UNLOCK_ELIGIBLE_HOST_GLOBALS.includes(entry) &&
      Object.is(currentValue, getInitialEligibleHostGlobalValue(entry));
    if (
      !isEligibleOriginalHostGlobal &&
      (isInitialGlobalSnapshotValue(currentValue) ||
        boundSetHas(ZOD_IMPORT_GLOBAL_VALUES, currentValue) ||
        isLockedNodeBuiltinOrRequireValue(currentValue))
    ) {
      throw new TypeError(
        `ironcage/harden: global '${entry}' aliases a locked platform or runtime global value (or own member) and cannot be left unlocked`,
      );
    }
    if (
      !UNLOCK_ELIGIBLE_HOST_GLOBALS.includes(entry) &&
      (isNativeFunction(currentValue) ||
        isNativePlatformObject(currentValue) ||
        isWebIdlConstructor(currentValue))
    ) {
      throw new TypeError(
        `ironcage/harden: global '${entry}' resolves to a native or WebIDL platform value and cannot be left unlocked`,
      );
    }
    if (!seen.has(entry)) {
      seen.add(entry);
      normalized.push(entry);
    }
  }
  return normalized;
};

// Error.prototype and native Error subclass prototypes are override-mistake tamed
// (name, message, toString, constructor converted to receiver-assigning accessors) and frozen
// so Data.TaggedError and subclass assignments work while direct writes to the prototypes throw TypeError.
export const SKIPPED_PROTOTYPES = Object.freeze([]);

const ERROR_PROTOTYPE_TAMED_KEYS = ["name", "message", "toString", "constructor"];

const OBJECT_PROTOTYPE_TAMED_KEYS = [
  "constructor",
  "hasOwnProperty",
  "isPrototypeOf",
  "propertyIsEnumerable",
  "toString",
  "valueOf",
  "toLocaleString",
];

const FUNCTION_PROTOTYPE_TAMED_KEYS = ["constructor", "apply", "bind", "call", "toString"];

const NATIVE_ERROR_PROTOTYPES = [
  ["Error.prototype", Error.prototype],
  ["TypeError.prototype", TypeError.prototype],
  ["RangeError.prototype", RangeError.prototype],
  ["SyntaxError.prototype", SyntaxError.prototype],
  ["EvalError.prototype", EvalError.prototype],
  ["ReferenceError.prototype", ReferenceError.prototype],
  ["URIError.prototype", URIError.prototype],
  ["AggregateError.prototype", AggregateError.prototype],
];

const tameErrorPrototype = (
  proto,
  label,
  keys = proto !== null && proto !== undefined ? Object.getOwnPropertyNames(proto) : [],
  failed = null,
  nonEnumerableKeys = ERROR_PROTOTYPE_TAMED_KEYS,
) => {
  if (proto === null || proto === undefined || (typeof proto !== "object" && typeof proto !== "function")) {
    return;
  }
  for (const key of keys) {
    const desc = Object.getOwnPropertyDescriptor(proto, key);
    if (desc === undefined) {
      continue;
    }
    if ("get" in desc && typeof desc.set === "function") {
      continue;
    }
    if ("value" in desc && desc.configurable === false) {
      if (Array.isArray(failed)) {
        failed.push({
          label: `${label}.${String(key)}`,
          error: `Cannot tame non-configurable data property '${String(key)}' on ${label} (already frozen without override-mistake taming)`,
        });
      }
      continue;
    }
    if (!("value" in desc)) {
      continue;
    }
    const initialValue = desc.value;
    const instanceEnumerable = !nonEnumerableKeys.includes(key);
    Object.defineProperty(proto, key, {
      enumerable: desc.enumerable,
      configurable: true,
      get() {
        return initialValue;
      },
      set(value) {
        if (this === proto) {
          throw new TypeError(`Cannot assign to read only property '${key}' of ${label}`);
        }
        if (this === null || (typeof this !== "object" && typeof this !== "function")) {
          throw new TypeError(`Cannot create property '${key}' on ${typeof this}`);
        }
        Object.defineProperty(this, key, {
          value,
          writable: true,
          enumerable: instanceEnumerable,
          configurable: true,
        });
      },
    });
  }
};

const collectGlobalIntrinsicNames = () => {
  const discovered = new Set();
  for (const name of [...EXPLICIT_INTRINSIC_NAMES, ...KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS]) {
    if (!Object.hasOwn(globalThis, name)) {
      continue;
    }
    const value = globalThis[name];
    if (typeof value === "function" || (typeof value === "object" && value !== null)) {
      discovered.add(name);
    }
  }
  return [...discovered].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
};

export const INTRINSIC_NAMES = Object.freeze(collectGlobalIntrinsicNames());

const freezeIfPresent = (label, target, frozen, failed) => {
  if (
    target === null ||
    target === undefined ||
    (typeof target !== "object" && typeof target !== "function")
  ) {
    return;
  }
  try {
    Object.freeze(target);
    frozen.push(label);
  } catch (error) {
    failed.push({
      label,
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
};

const INTL_CONSTRUCTOR_NAMES = [
  "Collator",
  "DateTimeFormat",
  "DisplayNames",
  "DurationFormat",
  "ListFormat",
  "Locale",
  "NumberFormat",
  "PluralRules",
  "RelativeTimeFormat",
  "Segmenter",
];

const collectHiddenIntrinsics = (unlockedSet = new Set()) => {
  function* sampleGenerator() {}
  async function sampleAsync() {}
  async function* sampleAsyncGenerator() {}

  const typedArrayCtor = Object.getPrototypeOf(Uint8Array);
  const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
  const arrayIterProto = Object.getPrototypeOf([][Symbol.iterator]());
  const iteratorProto = Object.getPrototypeOf(arrayIterProto);
  const stringIterProto = Object.getPrototypeOf(""[Symbol.iterator]());
  const mapIterProto = Object.getPrototypeOf(new Map()[Symbol.iterator]());
  const setIterProto = Object.getPrototypeOf(new Set()[Symbol.iterator]());
  const regExpStringIterProto = Object.getPrototypeOf("a".matchAll(/a/g));
  const generatorFnProto = Object.getPrototypeOf(sampleGenerator);
  const generatorFnCtor = generatorFnProto.constructor;
  const generatorProto = generatorFnProto.prototype;
  const asyncFnProto = Object.getPrototypeOf(sampleAsync);
  const asyncFnCtor = asyncFnProto.constructor;
  const asyncGeneratorFnProto = Object.getPrototypeOf(sampleAsyncGenerator);
  const asyncGeneratorFnCtor = asyncGeneratorFnProto.constructor;
  const asyncGeneratorProto = asyncGeneratorFnProto.prototype;
  const asyncIteratorProto = Object.getPrototypeOf(asyncGeneratorProto);

  const hidden = [
    ["Object.prototype", Object.prototype],
    ["Function.prototype", Function.prototype],
    ["%TypedArray%", typedArrayCtor],
    ["%TypedArray%.prototype", typedArrayProto],
    ["%IteratorPrototype%", iteratorProto],
    ["%ArrayIteratorPrototype%", arrayIterProto],
    ["%StringIteratorPrototype%", stringIterProto],
    ["%MapIteratorPrototype%", mapIterProto],
    ["%SetIteratorPrototype%", setIterProto],
    ["%RegExpStringIteratorPrototype%", regExpStringIterProto],
    ["%GeneratorFunction%", generatorFnCtor],
    ["%GeneratorFunction%.prototype", generatorFnProto],
    ["%GeneratorPrototype%", generatorProto],
    ["%AsyncFunction%", asyncFnCtor],
    ["%AsyncFunction%.prototype", asyncFnProto],
    ["%AsyncGeneratorFunction%", asyncGeneratorFnCtor],
    ["%AsyncGeneratorFunction%.prototype", asyncGeneratorFnProto],
    ["%AsyncGeneratorPrototype%", asyncGeneratorProto],
    ["%AsyncIteratorPrototype%", asyncIteratorProto],
  ];

  if (typeof Intl === "object" && Intl !== null) {
    hidden.push(["Intl", Intl]);
    const intlKeys = new Set([
      ...INTL_CONSTRUCTOR_NAMES,
      ...Object.getOwnPropertyNames(Intl),
    ]);
    for (const key of [...intlKeys].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))) {
      const value = Intl[key];
      if (typeof value === "function") {
        hidden.push([`Intl.${key}`, value]);
        if ("prototype" in value && value.prototype !== undefined) {
          hidden.push([`Intl.${key}.prototype`, value.prototype]);
        }
      }
    }
    if (typeof Intl.Segmenter === "function") {
      const sampleSegments = new Intl.Segmenter().segment("a");
      hidden.push(["%IntlSegmentsPrototype%", Object.getPrototypeOf(sampleSegments)]);
      hidden.push([
        "%IntlSegmentIteratorPrototype%",
        Object.getPrototypeOf(sampleSegments[Symbol.iterator]()),
      ]);
    }
  }

  if (typeof Iterator === "function") {
    hidden.push(["Iterator", Iterator]);
    if ("prototype" in Iterator && Iterator.prototype !== undefined) {
      hidden.push(["Iterator.prototype", Iterator.prototype]);
    }
    const sampleValues = [].values();
    if (typeof sampleValues.map === "function") {
      hidden.push([
        "%IteratorHelperPrototype%",
        Object.getPrototypeOf(sampleValues.map((x) => x)),
      ]);
    }
    if (typeof Iterator.from === "function") {
      const wrapped = Iterator.from({ next: () => ({ done: true, value: undefined }) });
      hidden.push(["%WrapForValidIteratorPrototype%", Object.getPrototypeOf(wrapped)]);
    }
  }

  if (typeof globalThis.crypto === "object" && globalThis.crypto !== null) {
    hidden.push(["crypto", globalThis.crypto]);
    const cryptoProto = Object.getPrototypeOf(globalThis.crypto);
    if (cryptoProto !== null) {
      hidden.push(["%CryptoPrototype%", cryptoProto]);
    }
    if (typeof globalThis.crypto.subtle === "object" && globalThis.crypto.subtle !== null) {
      hidden.push(["crypto.subtle", globalThis.crypto.subtle]);
      const subtleProto = Object.getPrototypeOf(globalThis.crypto.subtle);
      if (subtleProto !== null) {
        hidden.push(["%SubtleCryptoPrototype%", subtleProto]);
      }
    }
  }

  if (
    !unlockedSet.has("performance") &&
    typeof globalThis.performance === "object" &&
    globalThis.performance !== null
  ) {
    hidden.push(["performance", globalThis.performance]);
    const perfProto = Object.getPrototypeOf(globalThis.performance);
    if (perfProto !== null) {
      hidden.push(["%PerformancePrototype%", perfProto]);
    }
  }

  if (
    !unlockedSet.has("navigator") &&
    typeof globalThis.navigator === "object" &&
    globalThis.navigator !== null
  ) {
    hidden.push(["navigator", globalThis.navigator]);
    const navProto = Object.getPrototypeOf(globalThis.navigator);
    if (navProto !== null) {
      hidden.push(["%NavigatorPrototype%", navProto]);
    }
  }

  for (const fnName of LOCKED_HOST_GLOBAL_NAMES) {
    if (VALUE_FREEZE_EXEMPT_SET.has(fnName) || unlockedSet.has(fnName)) {
      continue;
    }
    if (typeof globalThis[fnName] === "function") {
      hidden.push([fnName, globalThis[fnName]]);
    }
  }

  return hidden;
};

const EAGER_KNOWN_GLOBAL_ACCESSOR_SET = new Set(EAGER_KNOWN_GLOBAL_ACCESSORS);
const EFFECT_CURRENT_FIBER_GLOBAL_KEY = "~effect/Fiber/currentFiber";

const formatGlobalBindingLabel = (key) =>
  typeof key === "symbol" ? `globalThis.[${String(key)}]` : `globalThis.${key}`;

const lockGlobalThisBindings = (frozen, failed, unlockedSet = new Set()) => {
  const alreadyRecorded = new Set(frozen);
  for (const key of Reflect.ownKeys(globalThis)) {
    if (
      typeof key === "string" &&
      (UNLOCKED_GLOBAL_BINDING_ALLOWLIST.includes(key) ||
        unlockedSet.has(key) ||
        key === EFFECT_CURRENT_FIBER_GLOBAL_KEY)
    ) {
      continue;
    }
    const label = formatGlobalBindingLabel(key);
    const desc = Object.getOwnPropertyDescriptor(globalThis, key);
    if (desc === undefined) {
      continue;
    }
    const isDataOrEagerKnown =
      "value" in desc || (typeof key === "string" && EAGER_KNOWN_GLOBAL_ACCESSOR_SET.has(key));
    if (!isDataOrEagerKnown) {
      if ("get" in desc && desc.set === undefined && desc.configurable === false) {
        if (!alreadyRecorded.has(label)) {
          frozen.push(label);
          alreadyRecorded.add(label);
        }
        continue;
      }
      try {
        Object.defineProperty(globalThis, key, {
          get: desc.get,
          set: undefined,
          enumerable: desc.enumerable ?? false,
          configurable: false,
        });
        const after = Object.getOwnPropertyDescriptor(globalThis, key);
        if (
          after !== undefined &&
          "get" in after &&
          after.set === undefined &&
          after.configurable === false
        ) {
          if (!alreadyRecorded.has(label)) {
            frozen.push(label);
            alreadyRecorded.add(label);
          }
        } else {
          failed.push({
            label,
            error: "Failed to lock globalThis accessor descriptor as non-configurable read-only",
          });
        }
      } catch (error) {
        failed.push({
          label,
          error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
        });
      }
      continue;
    }
    let value;
    try {
      value = "value" in desc ? desc.value : globalThis[key];
    } catch (error) {
      failed.push({
        label,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
      continue;
    }
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "function" && typeof value !== "object")
    ) {
      continue;
    }
    if ("value" in desc && desc.writable === false && desc.configurable === false) {
      if (!alreadyRecorded.has(label)) {
        frozen.push(label);
        alreadyRecorded.add(label);
      }
      continue;
    }
    try {
      Object.defineProperty(globalThis, key, {
        value,
        writable: false,
        configurable: false,
        enumerable: desc.enumerable ?? false,
      });
      const after = Object.getOwnPropertyDescriptor(globalThis, key);
      if (
        after !== undefined &&
        "value" in after &&
        after.writable === false &&
        after.configurable === false
      ) {
        if (!alreadyRecorded.has(label)) {
          frozen.push(label);
          alreadyRecorded.add(label);
        }
      } else {
        failed.push({
          label,
          error: "Failed to lock globalThis descriptor as non-writable and non-configurable",
        });
      }
    } catch (error) {
      failed.push({
        label,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }
};

const formatHardenFailureError = (first) =>
  first.label === "process.codegenFlag" ||
  (typeof first.error === "string" && first.error.startsWith("Post-hardening "))
    ? new Error(`ironcage/harden check failed (${first.label}): ${first.error}`)
    : new Error(`ironcage/harden failed to freeze ${first.label}: ${first.error}`);

const isErrorConstructorHardened = (errCtor = Error) => {
  if (Object.isExtensible(errCtor)) {
    return false;
  }
  const stackLimitDesc = Object.getOwnPropertyDescriptor(errCtor, "stackTraceLimit");
  if (
    stackLimitDesc === undefined ||
    !("value" in stackLimitDesc) ||
    stackLimitDesc.writable !== true ||
    stackLimitDesc.configurable !== false
  ) {
    return false;
  }
  const prepareDesc = Object.getOwnPropertyDescriptor(errCtor, "prepareStackTrace");
  if (prepareDesc === undefined || prepareDesc.configurable !== false) {
    return false;
  }
  for (const key of Reflect.ownKeys(errCtor)) {
    if (key === "stackTraceLimit" || key === "prepareStackTrace") {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(errCtor, key);
    if (desc === undefined || desc.configurable !== false) {
      return false;
    }
    if ("value" in desc && desc.writable !== false) {
      return false;
    }
  }
  return true;
};

const hardenErrorConstructor = (lockPrepareStackTrace, frozen, failed) => {
  if (lockPrepareStackTrace) {
    try {
      Object.defineProperty(Error, "prepareStackTrace", {
        value: Error.prepareStackTrace,
        writable: false,
        configurable: false,
      });
    } catch (error) {
      failed.push({
        label: "Error.prepareStackTrace",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  } else {
    try {
      const existingDesc = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
      if (existingDesc === undefined || existingDesc.configurable === true) {
        let currentPrepareStackTrace = Error.prepareStackTrace;
        Object.defineProperty(Error, "prepareStackTrace", {
          enumerable: false,
          configurable: false,
          get() {
            return currentPrepareStackTrace;
          },
          set(value) {
            currentPrepareStackTrace = value;
          },
        });
      } else if (typeof existingDesc.set !== "function") {
        failed.push({
          label: "Error.prepareStackTrace",
          error: "TypeError: Error.prepareStackTrace is already locked non-configurable",
        });
      }
    } catch (error) {
      failed.push({
        label: "Error.prepareStackTrace",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  try {
    const stackLimitDesc = Object.getOwnPropertyDescriptor(Error, "stackTraceLimit");
    if (
      stackLimitDesc === undefined ||
      !("value" in stackLimitDesc) ||
      stackLimitDesc.writable !== true ||
      stackLimitDesc.configurable !== false
    ) {
      Object.defineProperty(Error, "stackTraceLimit", {
        value: Error.stackTraceLimit,
        writable: true,
        enumerable: stackLimitDesc?.enumerable ?? true,
        configurable: false,
      });
    }
  } catch (error) {
    failed.push({
      label: "Error.stackTraceLimit",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }

  for (const key of Reflect.ownKeys(Error)) {
    if (key === "prepareStackTrace" || key === "stackTraceLimit") {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(Error, key);
    if (desc === undefined) {
      continue;
    }
    if (desc.configurable === false && (!("value" in desc) || desc.writable === false)) {
      continue;
    }
    try {
      if ("value" in desc) {
        Object.defineProperty(Error, key, {
          value: desc.value,
          writable: false,
          enumerable: desc.enumerable ?? false,
          configurable: false,
        });
      } else {
        Object.defineProperty(Error, key, {
          get: desc.get,
          set: desc.set,
          enumerable: desc.enumerable ?? false,
          configurable: false,
        });
      }
    } catch (error) {
      failed.push({
        label: `Error.${globalKeyLabel(key)}`,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  try {
    Object.preventExtensions(Error);
    frozen.push("Error");
  } catch (error) {
    failed.push({
      label: "Error",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
};

export const hardenIntrinsics = (options = {}) => {
  const unlockedGlobals = validateUnlockedGlobals(options?.unlockedGlobals);
  const unlockedSet = new Set(unlockedGlobals);
  const throwOnFailure = options?.throwOnFailure ?? true;
  const lockPrepareStackTrace = options?.lockPrepareStackTrace ?? true;
  const requireCodegenFlag = options?.requireCodegenFlag === true;
  const extraTargets = Array.isArray(options?.extraTargets) ? options.extraTargets : [];
  const frozen = [];
  const failed = [];

  if (requireCodegenFlag && !isEvalBlockedByBehavior()) {
    const codegenFailure = {
      label: "process.codegenFlag",
      error: "--disallow-code-generation-from-strings is not active (EvalError guard inactive)",
    };
    if (throwOnFailure) {
      throw formatHardenFailureError(codegenFailure);
    }
    failed.push(codegenFailure);
  }

  notifyHardeningStarted();

  hardenErrorConstructor(lockPrepareStackTrace, frozen, failed);

  for (const [label, proto] of NATIVE_ERROR_PROTOTYPES) {
    try {
      tameErrorPrototype(proto, label, ERROR_PROTOTYPE_TAMED_KEYS, failed);
    } catch (error) {
      failed.push({
        label,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  const provenanceNativeGlobals = collectProvenanceNativeGlobals();
  for (const entry of provenanceNativeGlobals) {
    if (entry.kind !== "native-fn" && entry.kind !== "webidl-ctor") {
      continue;
    }
    if (typeof entry.key === "string" && unlockedSet.has(entry.key)) {
      continue;
    }
    const val = entry.value;
    let isNativeErrorCtor = val === Error;
    if (!isNativeErrorCtor) {
      try {
        isNativeErrorCtor =
          "prototype" in val &&
          val.prototype !== null &&
          val.prototype !== undefined &&
          val.prototype instanceof Error;
      } catch {
        isNativeErrorCtor = false;
      }
    }
    if (isNativeErrorCtor && val.prototype !== null && val.prototype !== undefined) {
      try {
        tameErrorPrototype(
          val.prototype,
          `${entry.label}.prototype`,
          ERROR_PROTOTYPE_TAMED_KEYS,
          failed,
        );
      } catch (error) {
        failed.push({
          label: `${entry.label}.prototype`,
          error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
        });
      }
    }
  }

  for (const prop of OBJECT_PROTOTYPE_LEGACY_ACCESSORS) {
    try {
      delete Object.prototype[prop];
      if (prop in Object.prototype || Object.hasOwn(Object.prototype, prop)) {
        failed.push({
          label: `Object.prototype.${prop}`,
          error: `Failed to delete Object.prototype legacy accessor '${prop}'`,
        });
      }
    } catch (error) {
      failed.push({
        label: `Object.prototype.${prop}`,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  try {
    tameErrorPrototype(
      Object.prototype,
      "Object.prototype",
      OBJECT_PROTOTYPE_TAMED_KEYS,
      failed,
      ["constructor"],
    );
  } catch (error) {
    failed.push({
      label: "Object.prototype",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }

  try {
    tameErrorPrototype(
      Function.prototype,
      "Function.prototype",
      FUNCTION_PROTOTYPE_TAMED_KEYS,
      failed,
      ["constructor"],
    );
  } catch (error) {
    failed.push({
      label: "Function.prototype",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }

  for (const [label, target] of collectHiddenIntrinsics(unlockedSet)) {
    freezeIfPresent(label, target, frozen, failed);
  }

  for (const prop of REGEXP_LEGACY_STATICS) {
    try {
      delete RegExp[prop];
      if (prop in RegExp || Object.hasOwn(RegExp, prop)) {
        failed.push({
          label: `RegExp.${prop}`,
          error: `Failed to delete RegExp legacy static '${prop}'`,
        });
      }
    } catch (error) {
      failed.push({
        label: `RegExp.${prop}`,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  try {
    delete RegExp.prototype.compile;
    if ("compile" in RegExp.prototype || Object.hasOwn(RegExp.prototype, "compile")) {
      failed.push({
        label: "RegExp.prototype.compile",
        error: "Failed to delete RegExp.prototype.compile",
      });
    }
  } catch (error) {
    failed.push({
      label: "RegExp.prototype.compile",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }

  for (const [methodName, wrapper] of [
    ["add", guardedSetAdd],
    ["delete", guardedSetDelete],
    ["clear", guardedSetClear],
  ]) {
    try {
      const curDesc = Object.getOwnPropertyDescriptor(Set.prototype, methodName);
      if (curDesc?.value !== wrapper) {
        Object.defineProperty(Set.prototype, methodName, {
          value: wrapper,
          writable: false,
          enumerable: false,
          configurable: false,
        });
      }
    } catch (error) {
      failed.push({
        label: `Set.prototype.${methodName}`,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }

  for (const [label, target] of collectIntrinsicValueTargets(unlockedSet)) {
    if (target !== Error) {
      freezeIfPresent(label, target, frozen, failed);
    }
  }

  lockGlobalThisBindings(frozen, failed, unlockedSet);

  for (const key of Reflect.ownKeys(globalThis)) {
    if (typeof key === "string" && (VALUE_FREEZE_EXEMPT_SET.has(key) || unlockedSet.has(key))) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, key);
    if (desc === undefined || !("value" in desc)) {
      continue;
    }
    const value = desc.value;
    if (!isNativeFunction(value) && !isWebIdlConstructor(value)) {
      continue;
    }
    const label = globalKeyLabel(key);
    const ctorHardened = value === Error ? isErrorConstructorHardened(Error) : Object.isFrozen(value);
    if (!ctorHardened) {
      failed.push({
        label,
        error: "Post-hardening native intrinsic constructor is not frozen",
      });
    }
    if (
      "prototype" in value &&
      value.prototype !== null &&
      value.prototype !== undefined &&
      (typeof value.prototype === "object" || typeof value.prototype === "function") &&
      !Object.isFrozen(value.prototype)
    ) {
      failed.push({
        label: `${label}.prototype`,
        error: "Post-hardening native intrinsic prototype is not frozen",
      });
    }
  }

  for (const entry of extraTargets) {
    if (Array.isArray(entry) && entry.length >= 2) {
      freezeIfPresent(String(entry[0]), entry[1], frozen, failed);
    }
  }

  if (throwOnFailure && failed.length > 0) {
    throw formatHardenFailureError(failed[0]);
  }

  return {
    frozen,
    skipped: [...SKIPPED_PROTOTYPES],
    sealedRegexes: [],
    unlockedGlobals,
    failed,
  };
};

export const inspectIntrinsicFreezeStatus = (options = {}) => {
  const unlockedSet = new Set(validateUnlockedGlobals(options?.unlockedGlobals));
  const frozenStatus = {};
  for (const [label, target] of collectHiddenIntrinsics(unlockedSet)) {
    frozenStatus[label] = Object.isFrozen(target);
  }
  for (const [label, target] of collectIntrinsicValueTargets(unlockedSet)) {
    if (SKIPPED_PROTOTYPES.includes(label)) {
      continue;
    }
    frozenStatus[label] =
      target === Error ? isErrorConstructorHardened(Error) : Object.isFrozen(target);
  }
  let globalBindingsLocked = true;
  const inspectedGlobalNames = new Set();
  for (const key of Reflect.ownKeys(globalThis)) {
    if (
      typeof key === "string" &&
      (UNLOCKED_GLOBAL_BINDING_ALLOWLIST.includes(key) ||
        unlockedSet.has(key) ||
        key === EFFECT_CURRENT_FIBER_GLOBAL_KEY)
    ) {
      continue;
    }
    const label = formatGlobalBindingLabel(key);
    const desc = Object.getOwnPropertyDescriptor(globalThis, key);
    if (desc === undefined) {
      continue;
    }
    const isDataOrEagerKnown =
      "value" in desc || (typeof key === "string" && EAGER_KNOWN_GLOBAL_ACCESSOR_SET.has(key));
    if (!isDataOrEagerKnown) {
      const locked = "get" in desc && desc.set === undefined && desc.configurable === false;
      frozenStatus[label] = locked;
      if (typeof key === "string") {
        inspectedGlobalNames.add(key);
      }
      if (!locked) {
        globalBindingsLocked = false;
      }
      continue;
    }
    let value;
    try {
      value = "value" in desc ? desc.value : globalThis[key];
    } catch {
      frozenStatus[label] = false;
      globalBindingsLocked = false;
      if (typeof key === "string") {
        inspectedGlobalNames.add(key);
      }
      continue;
    }
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "function" && typeof value !== "object")
    ) {
      continue;
    }
    const locked = "value" in desc && desc.writable === false && desc.configurable === false;
    frozenStatus[label] = locked;
    if (typeof key === "string") {
      inspectedGlobalNames.add(key);
    }
    if (!locked) {
      globalBindingsLocked = false;
    }
  }
  for (const name of new Set([...EXPLICIT_INTRINSIC_NAMES, ...LOCKED_HOST_GLOBAL_NAMES])) {
    if (
      inspectedGlobalNames.has(name) ||
      UNLOCKED_GLOBAL_BINDING_ALLOWLIST.includes(name) ||
      unlockedSet.has(name)
    ) {
      continue;
    }
    const desc = Object.getOwnPropertyDescriptor(globalThis, name);
    if (desc === undefined) {
      continue;
    }
    const locked = "value" in desc && desc.writable === false && desc.configurable === false;
    frozenStatus[`globalThis.${name}`] = locked;
    if (!locked) {
      globalBindingsLocked = false;
    }
  }
  const objectLegacyAccessorsRemoved = OBJECT_PROTOTYPE_LEGACY_ACCESSORS.every(
    (prop) => !(prop in Object.prototype) && !Object.hasOwn(Object.prototype, prop),
  );
  frozenStatus["Object.prototype.legacyAccessorsRemoved"] = objectLegacyAccessorsRemoved;
  const regexpLegacyStaticsRemoved = REGEXP_LEGACY_STATICS.every(
    (prop) => !(prop in RegExp) && !Object.hasOwn(RegExp, prop),
  );
  frozenStatus["RegExp.legacyStaticsRemoved"] = regexpLegacyStaticsRemoved;
  const regexpCompileRemoved =
    !("compile" in RegExp.prototype) && !Object.hasOwn(RegExp.prototype, "compile");
  frozenStatus["RegExp.prototype.compileRemoved"] = regexpCompileRemoved;
  const stackDesc = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
  return {
    weakMapProtoFrozen: Object.isFrozen(WeakMap.prototype),
    prepareStackTraceWritable: stackDesc?.writable ?? true,
    prepareStackTraceConfigurable: stackDesc?.configurable ?? true,
    objectLegacyAccessorsRemoved,
    regexpLegacyStaticsRemoved,
    regexpCompileRemoved,
    globalBindingsLocked,
    frozenStatus,
  };
};

const AUTHENTIC_COLLECTION_FACADES = new WeakSet();
const AUTHENTIC_SET_FACADE_DEFAULT_FNS = new WeakMap();

const mapProtoHas = Map.prototype.has;
const setProtoHas = Set.prototype.has;
const setProtoSizeGetter = Object.getOwnPropertyDescriptor(Set.prototype, "size")?.get;
const setProtoValues = Set.prototype.values;
const boundSetSize = (setObj) =>
  typeof setProtoSizeGetter === "function" ? setProtoSizeGetter.call(setObj) : -1;
const weakMapProtoHas = WeakMap.prototype.has;
const weakSetProtoHas = WeakSet.prototype.has;
const weakSetProtoAdd = WeakSet.prototype.add;
const origSetAdd = Set.prototype.add;
const origSetDelete = Set.prototype.delete;
const origSetClear = Set.prototype.clear;
const SEALED_RAW_SETS = new WeakSet();

const guardedSetAdd = function add(value) {
  if (weakSetProtoHas.call(SEALED_RAW_SETS, this)) {
    throw new TypeError("Cannot mutate hardened read-only Set");
  }
  return origSetAdd.call(this, value);
};
Object.defineProperties(guardedSetAdd, {
  name: { value: "add", writable: false, enumerable: false, configurable: false },
  length: { value: 1, writable: false, enumerable: false, configurable: false },
});
Object.freeze(guardedSetAdd);

const guardedSetDelete = function (value) {
  if (weakSetProtoHas.call(SEALED_RAW_SETS, this)) {
    throw new TypeError("Cannot mutate hardened read-only Set");
  }
  return origSetDelete.call(this, value);
};
Object.defineProperties(guardedSetDelete, {
  name: { value: "delete", writable: false, enumerable: false, configurable: false },
  length: { value: 1, writable: false, enumerable: false, configurable: false },
});
Object.freeze(guardedSetDelete);

const guardedSetClear = function clear() {
  if (weakSetProtoHas.call(SEALED_RAW_SETS, this)) {
    throw new TypeError("Cannot mutate hardened read-only Set");
  }
  return origSetClear.call(this);
};
Object.defineProperties(guardedSetClear, {
  name: { value: "clear", writable: false, enumerable: false, configurable: false },
  length: { value: 0, writable: false, enumerable: false, configurable: false },
});
Object.freeze(guardedSetClear);

const makeSealedSetMutator = (name, length) => {
  const fn = function () {
    throw new TypeError("Cannot mutate hardened read-only Set");
  };
  Object.defineProperties(fn, {
    name: { value: name, writable: false, enumerable: false, configurable: false },
    length: { value: length, writable: false, enumerable: false, configurable: false },
  });
  return Object.freeze(fn);
};

const SEALED_SET_MUTATORS = Object.freeze({
  add: makeSealedSetMutator("add", 1),
  delete: makeSealedSetMutator("delete", 1),
  clear: makeSealedSetMutator("clear", 0),
});

const isRawMap = (val) => {
  if (val === null || val === undefined || typeof val !== "object") {
    return false;
  }
  try {
    mapProtoHas.call(val, undefined);
    return true;
  } catch {
    return false;
  }
};

const isRawSet = (val) => {
  if (val === null || val === undefined || typeof val !== "object") {
    return false;
  }
  try {
    setProtoHas.call(val, undefined);
    return true;
  } catch {
    return false;
  }
};

const isRawWeakMap = (val) => {
  if (val === null || val === undefined || typeof val !== "object") {
    return false;
  }
  try {
    weakMapProtoHas.call(val, Object.prototype);
    return true;
  } catch {
    return false;
  }
};

const isRawWeakSet = (val) => {
  if (val === null || val === undefined || typeof val !== "object") {
    return false;
  }
  try {
    weakSetProtoHas.call(val, Object.prototype);
    return true;
  } catch {
    return false;
  }
};

export const hasRawCollectionInternalSlot = (val) =>
  isRawMap(val) || isRawSet(val) || isRawWeakMap(val) || isRawWeakSet(val);

const isSealedRawSet = (val) => {
  if (!isRawSet(val) || !weakSetProtoHas.call(SEALED_RAW_SETS, val)) {
    return false;
  }
  if (!Object.isFrozen(val) || Object.isExtensible(val)) {
    return false;
  }
  if (
    Set.prototype.add !== guardedSetAdd ||
    Set.prototype.delete !== guardedSetDelete ||
    Set.prototype.clear !== guardedSetClear ||
    !Object.isFrozen(Set.prototype)
  ) {
    return false;
  }
  for (const method of ["add", "delete", "clear"]) {
    const desc = Object.getOwnPropertyDescriptor(val, method);
    if (
      desc === undefined ||
      !("value" in desc) ||
      desc.value !== SEALED_SET_MUTATORS[method] ||
      desc.writable !== false ||
      desc.configurable !== false
    ) {
      return false;
    }
  }
  return true;
};

const snapshotRawSetContents = (setObj) => {
  if (!isRawSet(setObj)) {
    return null;
  }
  try {
    return Object.freeze(Array.from(setProtoValues.call(setObj)));
  } catch {
    return null;
  }
};

const ZOD_PRIMITIVE_TYPES_BASELINE = snapshotRawSetContents(z.core?.util?.primitiveTypes);
const ZOD_PROPERTY_KEY_TYPES_BASELINE = snapshotRawSetContents(z.core?.util?.propertyKeyTypes);

const hasExactRawSetContents = (setObj, expectedMembers) => {
  if (expectedMembers === null || !isRawSet(setObj)) {
    return false;
  }
  if (boundSetSize(setObj) !== expectedMembers.length) {
    return false;
  }
  for (const member of expectedMembers) {
    if (!setProtoHas.call(setObj, member)) {
      return false;
    }
  }
  return true;
};

const sealReadOnlySet = (setObj, label, frozen, failed, expectedMembers = null) => {
  if (!isRawSet(setObj)) {
    failed.push({
      label,
      error: `Post-hardening Zod verification failed: ${label} is not a raw Set`,
    });
    return;
  }
  if (expectedMembers !== null && !hasExactRawSetContents(setObj, expectedMembers)) {
    failed.push({
      label,
      error: `Post-hardening Zod verification failed: ${label} contents differ from import-time baseline`,
    });
    return;
  }
  try {
    weakSetProtoAdd.call(SEALED_RAW_SETS, setObj);
    for (const method of ["add", "delete", "clear"]) {
      const existingDesc = Object.getOwnPropertyDescriptor(setObj, method);
      if (
        existingDesc === undefined ||
        !("value" in existingDesc) ||
        existingDesc.value !== SEALED_SET_MUTATORS[method] ||
        existingDesc.writable !== false ||
        existingDesc.configurable !== false
      ) {
        Object.defineProperty(setObj, method, {
          value: SEALED_SET_MUTATORS[method],
          writable: false,
          enumerable: false,
          configurable: false,
        });
      }
    }
    Object.freeze(setObj);
    frozen.push(label);
  } catch (error) {
    failed.push({
      label,
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
};

const isAuthenticCollectionFacade = (val) =>
  val !== null &&
  val !== undefined &&
  typeof val === "object" &&
  AUTHENTIC_COLLECTION_FACADES.has(val) &&
  !hasRawCollectionInternalSlot(val) &&
  Object.isFrozen(val) &&
  !Object.isExtensible(val);

const makeReadOnlyMapFacade = (srcMap, label) => {
  const backing = new Map(srcMap);
  const getSize = Object.freeze(() => backing.size);
  const facade = {};
  Object.defineProperties(facade, {
    size: {
      get: getSize,
      set: undefined,
      enumerable: false,
      configurable: false,
    },
    get: {
      value: Object.freeze((key) => backing.get(key)),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    has: {
      value: Object.freeze((key) => backing.has(key)),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    forEach: {
      value: Object.freeze((callback, thisArg) => {
        backing.forEach((value, key) => {
          callback.call(thisArg, value, key, facade);
        });
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    keys: {
      value: Object.freeze(() => backing.keys()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    values: {
      value: Object.freeze(() => backing.values()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    entries: {
      value: Object.freeze(() => backing.entries()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    [Symbol.iterator]: {
      value: Object.freeze(() => backing[Symbol.iterator]()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    set: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.set() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    delete: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.delete() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    clear: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.clear() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
  });
  Object.freeze(facade);
  AUTHENTIC_COLLECTION_FACADES.add(facade);
  return facade;
};

const makeReadOnlyWeakMapFacade = (origWeakMap, label) => {
  const facade = {};
  Object.defineProperties(facade, {
    get: {
      value: Object.freeze((key) => origWeakMap.get(key)),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    has: {
      value: Object.freeze((key) => origWeakMap.has(key)),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    set: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.set() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    delete: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.delete() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
  });
  Object.freeze(facade);
  AUTHENTIC_COLLECTION_FACADES.add(facade);
  return facade;
};

const makeReadOnlySetFacade = (srcSet, label) => {
  const backing = new Set(srcSet);
  const getSize = Object.freeze(() => backing.size);
  const facade = {};
  Object.defineProperties(facade, {
    size: {
      get: getSize,
      set: undefined,
      enumerable: false,
      configurable: false,
    },
    has: {
      value: Object.freeze((value) => backing.has(value)),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    forEach: {
      value: Object.freeze((callback, thisArg) => {
        backing.forEach((value) => {
          callback.call(thisArg, value, value, facade);
        });
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    keys: {
      value: Object.freeze(() => backing.keys()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    values: {
      value: Object.freeze(() => backing.values()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    entries: {
      value: Object.freeze(() => backing.entries()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    [Symbol.iterator]: {
      value: Object.freeze(() => backing[Symbol.iterator]()),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    add: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.add() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    delete: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.delete() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
    clear: {
      value: Object.freeze(() => {
        throw new TypeError(`${label}.clear() is disabled after runtime hardening`);
      }),
      writable: false,
      enumerable: false,
      configurable: false,
    },
  });
  Object.freeze(facade);
  AUTHENTIC_COLLECTION_FACADES.add(facade);
  return facade;
};

const NEUTERED_REGISTRY_MUTATORS = Object.freeze({
  add: Object.freeze(() => {
    throw new TypeError(
      "z.globalRegistry.add() (used by .describe() and .meta()) is disabled after ironcage runtime hardening; register schema metadata before calling hardenRuntime()",
    );
  }),
  remove: Object.freeze(() => {
    throw new TypeError("z.globalRegistry.remove() is disabled after runtime hardening");
  }),
  clear: Object.freeze(() => {
    throw new TypeError("z.globalRegistry.clear() is disabled after runtime hardening");
  }),
});

class __ZodHardeningProbe {}

let cachedZodHardeningTargets = null;

export const allocateUniqueInventoryLabel = (seenLabels, rawLabel) => {
  let uniqueLabel = rawLabel;
  if (seenLabels.has(uniqueLabel)) {
    let suffix = 1;
    while (seenLabels.has(`${rawLabel}#${String(suffix)}`)) {
      suffix += 1;
    }
    uniqueLabel = `${rawLabel}#${String(suffix)}`;
  }
  seenLabels.add(uniqueLabel);
  return uniqueLabel;
};

export const collectZodHardeningTargets = () => {
  if (cachedZodHardeningTargets !== null) {
    return [...cachedZodHardeningTargets];
  }
  // One-time warmup so z.config().memoizer and z.core.util.allowsEval are populated before collection.
  z.object({ _: z.string() }).safeParse({});
  const samples = [
    z.string(),
    z.number(),
    z.int(),
    z.float32(),
    z.int64(),
    z.boolean(),
    z.bigint(),
    z.symbol(),
    z.undefined(),
    z.null(),
    z.any(),
    z.unknown(),
    z.never(),
    z.void(),
    z.date(),
    z.nan(),
    z.literal("x"),
    z.enum(["a"]),
    z.array(z.string()),
    z.object({ _: z.string() }),
    z.union([z.string(), z.number()]),
    z.xor([z.string(), z.number()]),
    z.discriminatedUnion("k", [z.object({ k: z.literal("a") })]),
    z.intersection(z.object({}), z.object({})),
    z.tuple([z.string()]),
    z.record(z.string(), z.string()),
    z.map(z.string(), z.string()),
    z.set(z.string()),
    z.lazy(() => z.string()),
    z.promise(z.string()),
    z.custom(() => true),
    z.instanceof(__ZodHardeningProbe),
    z.function(),
    z.file(),
    z.templateLiteral(["id-", z.string()]),
    z.codec(z.string(), z.string(), { decode: (x) => x, encode: (x) => x }),
    z.preprocess((x) => x, z.string()),
    z.stringbool(),
    z.success(z.string()),
    z.string().optional(),
    z.string().exactOptional(),
    z.string().nullable(),
    z.string().optional().nonoptional(),
    z.string().default("x"),
    z.string().prefault("x"),
    z.string().catch("x"),
    z.string().readonly(),
    z.string().refine(() => true),
    z.string().transform((x) => x),
    z.string().pipe(z.string()),
    z.email(),
    z.url(),
    z.uuid(),
    z.guid(),
    z.emoji(),
    z.nanoid(),
    z.cuid(),
    z.cuid2(),
    z.ulid(),
    z.xid(),
    z.ksuid(),
    z.ipv4(),
    z.ipv6(),
    z.cidrv4(),
    z.cidrv6(),
    z.mac(),
    z.creditCard(),
    z.iban(),
    z.base64(),
    z.base64url(),
    z.e164(),
    z.jwt(),
    z.stringFormat("ironcage-probe", /^[a-z]+$/),
    z.iso.date(),
    z.iso.time(),
    z.iso.datetime(),
    z.iso.duration(),
    new z.ZodType({ type: "any" }),
    new z.ZodStringFormat({ type: "string", format: "x", check: "string_format" }),
    new z.ZodError([]),
    new z.ZodRealError([]),
  ];
  const seen = new Set();
  const seenLabels = new Set();
  const targets = [];
  const recordTarget = (label, target, kind) => {
    if (
      target === null ||
      target === undefined ||
      (typeof target !== "object" && typeof target !== "function")
    ) {
      return;
    }
    if (
      target === globalThis ||
      target === globalThis.console ||
      target === globalThis.process ||
      target === Error ||
      target === Object.prototype ||
      target === Error.prototype ||
      target === Function.prototype ||
      NATIVE_BUILTIN_STOP_PROTOTYPES.has(target) ||
      EPHEMERAL_PROBE_OBJECTS.has(target)
    ) {
      return;
    }
    if (
      target instanceof RegExp ||
      target[Symbol.toStringTag] === "Module" ||
      hasRawCollectionInternalSlot(target)
    ) {
      return;
    }
    if (seen.has(target)) {
      return;
    }
    seen.add(target);
    const uniqueLabel = allocateUniqueInventoryLabel(seenLabels, label);
    targets.push(Object.freeze({ label: uniqueLabel, target, kind }));
  };
  const walkProtoChain = (fallbackPrefix, obj) => {
    let cur = Object.getPrototypeOf(obj);
    while (
      cur !== null &&
      cur !== Object.prototype &&
      cur !== Error.prototype &&
      cur !== Function.prototype &&
      !NATIVE_BUILTIN_STOP_PROTOTYPES.has(cur)
    ) {
      if (typeof cur === "function") {
        if (!isNativeFunction(cur)) {
          const fnName = cur.name || `${fallbackPrefix}#${String(targets.length)}`;
          recordTarget(`zod.${fnName}`, cur, "ctor");
        }
      } else {
        const ctorName =
          typeof cur.constructor === "function" && cur.constructor.name
            ? cur.constructor.name
            : `${fallbackPrefix}#${String(targets.length)}`;
        const baseLabel = `zod.${ctorName}.prototype`;
        const candidateLabel = seenLabels.has(baseLabel) ? `${baseLabel}.super` : baseLabel;
        recordTarget(candidateLabel, cur, "proto");
      }
      cur = Object.getPrototypeOf(cur);
    }
  };
  for (let i = 0; i < samples.length; i += 1) {
    walkProtoChain(`ZodSample${String(i)}`, samples[i]);
  }
  for (const [key, value] of Object.entries(z)) {
    if (!key.startsWith("Zod") || typeof value !== "function") {
      continue;
    }
    recordTarget(`zod.${key}`, value, "ctor");
    if ("prototype" in value && value.prototype !== null && typeof value.prototype === "object") {
      recordTarget(`zod.${key}.prototype`, value.prototype, "proto");
      walkProtoChain(key, value.prototype);
    }
  }
  if (z.core !== null && z.core !== undefined && typeof z.core === "object") {
    for (const [key, value] of Object.entries(z.core)) {
      if (!key.startsWith("$Zod") || typeof value !== "function") {
        continue;
      }
      recordTarget(`zod.core.${key}`, value, "ctor");
      if (
        "prototype" in value &&
        value.prototype !== null &&
        typeof value.prototype === "object"
      ) {
        recordTarget(`zod.core.${key}.prototype`, value.prototype, "proto");
        walkProtoChain(`core.${key}`, value.prototype);
      }
    }
  }
  const visitedZodGraph = new Set();
  const walkZodValueGraph = (label, val) => {
    if (
      val === null ||
      val === undefined ||
      (typeof val !== "object" && typeof val !== "function")
    ) {
      return;
    }
    if (
      val === globalThis ||
      val === globalThis.console ||
      val === globalThis.process ||
      val === Error ||
      val === z.globalRegistry ||
      NATIVE_BUILTIN_STOP_PROTOTYPES.has(val) ||
      EPHEMERAL_PROBE_OBJECTS.has(val)
    ) {
      return;
    }
    if (val instanceof RegExp || hasRawCollectionInternalSlot(val)) {
      return;
    }
    if (val[Symbol.toStringTag] === "Module") {
      if (visitedZodGraph.has(val)) {
        return;
      }
      visitedZodGraph.add(val);
      for (const [k, v] of Object.entries(val)) {
        walkZodValueGraph(`${label}.${k}`, v);
      }
      return;
    }
    recordTarget(label, val, "value");
    walkProtoChain(label, val);
    if (visitedZodGraph.has(val) || isNativeFunction(val)) {
      return;
    }
    visitedZodGraph.add(val);
    const proto = Object.getPrototypeOf(val);
    if (
      proto !== null &&
      !NATIVE_BUILTIN_STOP_PROTOTYPES.has(proto) &&
      !EPHEMERAL_PROBE_OBJECTS.has(proto)
    ) {
      walkZodValueGraph(`${label}.prototype`, proto);
    }
    for (const key of Reflect.ownKeys(val)) {
      if (
        typeof val === "function" &&
        (key === "length" || key === "name" || key === "arguments" || key === "caller")
      ) {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(val, key);
      if (desc === undefined || !("value" in desc)) {
        continue;
      }
      const child = desc.value;
      if (
        child === null ||
        child === undefined ||
        (typeof child !== "object" && typeof child !== "function")
      ) {
        continue;
      }
      const childLabel = `${label}.${typeof key === "symbol" ? String(key) : key}`;
      walkZodValueGraph(childLabel, child);
    }
  };
  walkZodValueGraph("zod.config", z.config());
  walkZodValueGraph("zod", z);
  if (z.core !== null && z.core !== undefined && typeof z.core === "object") {
    walkZodValueGraph("zod.core", z.core);
  }
  cachedZodHardeningTargets = Object.freeze(targets);
  return [...cachedZodHardeningTargets];
};

export const hardenZodGlobals = (options = {}) => {
  const unlockedSet = new Set(validateUnlockedGlobals(options?.unlockedGlobals));
  const frozen = [];
  const sealedRegexes = [];
  const failed = [];
  try {
    z.object({ _: z.string() }).safeParse({});
  } catch (error) {
    failed.push({
      label: "zod.warmup",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  try {
    for (const { label, target } of collectZodHardeningTargets()) {
      freezeIfPresent(label, target, frozen, failed);
    }
  } catch (error) {
    failed.push({
      label: "zod.prototypes",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  try {
    const cfg = z.config();
    freezeIfPresent("zod.config", cfg, frozen, failed);
  } catch (error) {
    failed.push({
      label: "zod.config",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  if ("__zod_globalConfig" in globalThis) {
    try {
      Object.defineProperty(globalThis, "__zod_globalConfig", {
        value: globalThis.__zod_globalConfig,
        writable: false,
        configurable: false,
      });
      frozen.push("globalThis.__zod_globalConfig");
    } catch (error) {
      failed.push({
        label: "globalThis.__zod_globalConfig",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }
  if (z.globalRegistry !== null && z.globalRegistry !== undefined && typeof z.globalRegistry === "object") {
    try {
      const mapDesc = Object.getOwnPropertyDescriptor(z.globalRegistry, "_map");
      const currentMap = mapDesc !== undefined && "value" in mapDesc ? mapDesc.value : undefined;
      if (!isAuthenticCollectionFacade(currentMap)) {
        if (!isRawWeakMap(currentMap)) {
          failed.push({
            label: "zod.globalRegistry._map",
            error: "Post-hardening Zod verification failed: z.globalRegistry._map is not a WeakMap or authentic facade",
          });
        } else {
          const weakMapFacade = makeReadOnlyWeakMapFacade(currentMap, "z.globalRegistry._map");
          Object.defineProperty(z.globalRegistry, "_map", {
            value: weakMapFacade,
            writable: false,
            configurable: false,
            enumerable: mapDesc.enumerable ?? true,
          });
          frozen.push("zod.globalRegistry._map");
        }
      } else {
        frozen.push("zod.globalRegistry._map");
      }
    } catch (error) {
      failed.push({
        label: "zod.globalRegistry._map",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
    try {
      const idMapDesc = Object.getOwnPropertyDescriptor(z.globalRegistry, "_idmap");
      const currentIdMap =
        idMapDesc !== undefined && "value" in idMapDesc ? idMapDesc.value : undefined;
      if (!isAuthenticCollectionFacade(currentIdMap)) {
        if (!isRawMap(currentIdMap)) {
          failed.push({
            label: "zod.globalRegistry._idmap",
            error: "Post-hardening Zod verification failed: z.globalRegistry._idmap is not a Map or authentic facade",
          });
        } else {
          const idMapFacade = makeReadOnlyMapFacade(currentIdMap, "z.globalRegistry._idmap");
          Object.defineProperty(z.globalRegistry, "_idmap", {
            value: idMapFacade,
            writable: false,
            configurable: false,
            enumerable: idMapDesc.enumerable ?? true,
          });
          frozen.push("zod.globalRegistry._idmap");
        }
      } else {
        frozen.push("zod.globalRegistry._idmap");
      }
    } catch (error) {
      failed.push({
        label: "zod.globalRegistry._idmap",
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
    for (const method of ["add", "remove", "clear"]) {
      try {
        Object.defineProperty(z.globalRegistry, method, {
          value: NEUTERED_REGISTRY_MUTATORS[method],
          writable: false,
          configurable: false,
          enumerable: false,
        });
      } catch (error) {
        failed.push({
          label: `zod.globalRegistry.${method}`,
          error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
        });
      }
    }
    freezeIfPresent("zod.globalRegistry", z.globalRegistry, frozen, failed);
    const regProto = Object.getPrototypeOf(z.globalRegistry);
    if (regProto !== null && regProto !== Object.prototype) {
      freezeIfPresent("zod.globalRegistry.prototype", regProto, frozen, failed);
    }
  }
  if (z.regexes !== null && z.regexes !== undefined && typeof z.regexes === "object") {
    if (z.regexes[Symbol.toStringTag] === "Module") {
      // ES Module Namespace objects are non-extensible and reject all property writes with
      // TypeError, but Object.freeze throws because module bindings report writable: true.
      if (!Object.isExtensible(z.regexes)) {
        frozen.push("zod.regexes");
      } else {
        failed.push({
          label: "zod.regexes",
          error: "Expected module namespace zod.regexes to be non-extensible",
        });
      }
    } else {
      freezeIfPresent("zod.regexes", z.regexes, frozen, failed);
    }
    for (const [key, value] of Object.entries(z.regexes)) {
      if (typeof value === "function") {
        freezeIfPresent(`zod.regexes.${key}`, value, frozen, failed);
      } else if (value instanceof RegExp) {
        // Zod 4 (node_modules/zod/v4/core/checks.js:344,363) unconditionally writes
        // `def.pattern.lastIndex = 0` in strict mode before `.test()`, so freezing
        // `z.regexes.*` RegExp instances crashes `z.email().safeParse(...)`.
        // `Object.preventExtensions(value)` plus deleting `RegExp.prototype.compile`
        // and freezing `RegExp.prototype` blocks post-hardening mutation without
        // breaking Zod's `lastIndex = 0` reset (note: a caller that pre-captured
        // `RegExp.prototype.compile` before `hardenRuntime()` can still mutate any
        // reachable RegExp instance in place; `ClassifiedEmail` avoids this by
        // keeping its `EMAIL_PATTERN` module-private and unreachable).
        try {
          Object.preventExtensions(value);
          sealedRegexes.push(`zod.regexes.${key}`);
        } catch (error) {
          failed.push({
            label: `zod.regexes.${key}`,
            error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
          });
        }
      } else if (value !== null && typeof value === "object") {
        freezeIfPresent(`zod.regexes.${key}`, value, frozen, failed);
      }
    }
  }
  if (z.core?.util !== null && z.core?.util !== undefined && typeof z.core.util === "object") {
    sealReadOnlySet(
      z.core.util.primitiveTypes,
      "zod.core.util.primitiveTypes",
      frozen,
      failed,
      ZOD_PRIMITIVE_TYPES_BASELINE,
    );
    sealReadOnlySet(
      z.core.util.propertyKeyTypes,
      "zod.core.util.propertyKeyTypes",
      frozen,
      failed,
      ZOD_PROPERTY_KEY_TYPES_BASELINE,
    );
  }
  if (z.core !== null && z.core !== undefined && typeof z.core === "object") {
    for (const [key, value] of Object.entries(z.core)) {
      if (value instanceof RegExp) {
        try {
          Object.preventExtensions(value);
          sealedRegexes.push(`zod.core.${key}`);
        } catch (error) {
          failed.push({
            label: `zod.core.${key}`,
            error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
          });
        }
      }
    }
  }
  lockGlobalThisBindings(frozen, failed, unlockedSet);
  return { frozen, sealedRegexes, failed };
};

const NATIVE_BUILTIN_STOP_PROTOTYPES = new Set([
  Object.prototype,
  Function.prototype,
  Error.prototype,
  TypeError.prototype,
  RangeError.prototype,
  SyntaxError.prototype,
  EvalError.prototype,
  ReferenceError.prototype,
  URIError.prototype,
  AggregateError.prototype,
  Array.prototype,
  String.prototype,
  Number.prototype,
  Boolean.prototype,
  Symbol.prototype,
  BigInt.prototype,
  Date.prototype,
  RegExp.prototype,
  Map.prototype,
  Set.prototype,
  WeakMap.prototype,
  WeakSet.prototype,
  Promise.prototype,
  ArrayBuffer.prototype,
  SharedArrayBuffer.prototype,
  DataView.prototype,
  Object.getPrototypeOf(Uint8Array.prototype),
  Uint8Array.prototype,
  Int8Array.prototype,
  Uint8ClampedArray.prototype,
  Int16Array.prototype,
  Uint16Array.prototype,
  Int32Array.prototype,
  Uint32Array.prototype,
  Float32Array.prototype,
  Float64Array.prototype,
  BigInt64Array.prototype,
  BigUint64Array.prototype,
  Object.getPrototypeOf([][Symbol.iterator]()),
  Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]())),
  Object.getPrototypeOf(""[Symbol.iterator]()),
  Object.getPrototypeOf(new Map()[Symbol.iterator]()),
  Object.getPrototypeOf(new Set()[Symbol.iterator]()),
  Object.getPrototypeOf("a".matchAll(/a/g)),
  Object.getPrototypeOf(function* () {}),
  Object.getPrototypeOf(function* () {}).prototype,
  Object.getPrototypeOf(async function () {}),
  Object.getPrototypeOf(async function* () {}),
  Object.getPrototypeOf(async function* () {}).prototype,
  Object.getPrototypeOf(Object.getPrototypeOf(async function* () {}).prototype),
  ...(typeof URL === "function" ? [URL.prototype] : []),
  ...(typeof URLSearchParams === "function" ? [URLSearchParams.prototype] : []),
  ...(typeof Intl === "object" && Intl !== null
    ? INTL_CONSTRUCTOR_NAMES.flatMap((name) => {
        const ctor = Intl[name];
        return typeof ctor === "function" && ctor.prototype !== undefined ? [ctor.prototype] : [];
      })
    : []),
]);

class __HardenTaggedErrorProbe extends Data.TaggedError("__HardenTaggedErrorProbe") {}
const taggedErrorAnonBase = Object.getPrototypeOf(__HardenTaggedErrorProbe);
const dataErrorCtor = Object.getPrototypeOf(taggedErrorAnonBase);
const yieldableErrorCtor = Object.getPrototypeOf(dataErrorCtor);

const snapshotProtoOwnValues = (proto) => {
  const entries = [];
  if (proto === null || proto === undefined || typeof proto !== "object") {
    return Object.freeze(entries);
  }
  for (const key of Reflect.ownKeys(proto)) {
    const desc = Object.getOwnPropertyDescriptor(proto, key);
    if (desc !== undefined && "value" in desc) {
      entries.push(Object.freeze([key, desc.value]));
    }
  }
  return Object.freeze(entries);
};

const BASELINE_EFFECT_ERROR_PROTO_VALUES = new Map([
  ["Data.Error.prototype", snapshotProtoOwnValues(dataErrorCtor?.prototype)],
  ["YieldableError.prototype", snapshotProtoOwnValues(yieldableErrorCtor?.prototype)],
]);

const findEffectErrorProtoBaselineMismatches = (label, target) => {
  const baseline = BASELINE_EFFECT_ERROR_PROTO_VALUES.get(label);
  if (
    baseline === undefined ||
    target === null ||
    target === undefined ||
    typeof target !== "object"
  ) {
    return [];
  }
  const mismatches = [];
  for (const [key, baselineVal] of baseline) {
    if (!Object.hasOwn(target, key)) {
      mismatches.push(key);
      continue;
    }
    let currentVal;
    try {
      currentVal = target[key];
    } catch {
      mismatches.push(key);
      continue;
    }
    if (!Object.is(currentVal, baselineVal)) {
      mismatches.push(key);
    }
  }
  return mismatches;
};
class __HardenServiceProbe extends Context.Service()("ironcage/__HardenServiceProbe") {}
const serviceProbeAnonBase = Object.getPrototypeOf(__HardenServiceProbe);
class __HardenTaggedClassProbe extends Data.TaggedClass("__HardenTaggedClassProbe") {}
const taggedClassAnonBase = Object.getPrototypeOf(__HardenTaggedClassProbe);

const __hardenHashMapColKey1 = {
  [Hash.symbol]() {
    return 777;
  },
  [Equal.symbol](that) {
    return this === that;
  },
};
const __hardenHashMapColKey2 = {
  [Hash.symbol]() {
    return 777;
  },
  [Equal.symbol](that) {
    return this === that;
  },
};

const EPHEMERAL_PROBE_OBJECTS = new Set([
  __HardenTaggedErrorProbe,
  __HardenTaggedErrorProbe.prototype,
  taggedErrorAnonBase,
  taggedErrorAnonBase?.prototype,
  __HardenServiceProbe,
  __HardenServiceProbe.prototype,
  serviceProbeAnonBase,
  serviceProbeAnonBase?.prototype,
  __HardenTaggedClassProbe,
  __HardenTaggedClassProbe.prototype,
  taggedClassAnonBase,
  taggedClassAnonBase?.prototype,
  __hardenHashMapColKey1,
  __hardenHashMapColKey2,
]);

const CONTEXT_REF_REQUIRED_KEYS = [
  "key",
  "~effect/Context/Reference",
  "defaultValue",
  "~effect/Context/defaultValue",
];

const collectEffectContextReferences = () => {
  const seen = new Set();
  const refs = [];
  for (const [key, value] of Object.entries(EffectPkg)) {
    if (value === null || value === undefined) {
      continue;
    }
    if (Context.isReference(value)) {
      if (!seen.has(value)) {
        seen.add(value);
        refs.push([key, value]);
      }
      continue;
    }
    if (typeof value === "object" && value[Symbol.toStringTag] === "Module") {
      for (const [memberKey, memberValue] of Object.entries(value)) {
        if (memberValue === null || memberValue === undefined) {
          continue;
        }
        if (Context.isReference(memberValue) && !seen.has(memberValue)) {
          seen.add(memberValue);
          refs.push([`${key}.${memberKey}`, memberValue]);
        }
      }
    }
  }
  return refs;
};

const collectEffectContextKeys = () => {
  const seen = new Set();
  const keys = [];
  for (const [key, value] of Object.entries(EffectPkg)) {
    if (value === null || value === undefined) {
      continue;
    }
    if (Context.isReference(value) || Context.isKey(value)) {
      if (!seen.has(value)) {
        seen.add(value);
        keys.push([key, value]);
      }
      continue;
    }
    if (typeof value === "object" && value[Symbol.toStringTag] === "Module") {
      for (const [memberKey, memberValue] of Object.entries(value)) {
        if (memberValue === null || memberValue === undefined) {
          continue;
        }
        if (
          (Context.isReference(memberValue) || Context.isKey(memberValue)) &&
          !seen.has(memberValue)
        ) {
          seen.add(memberValue);
          keys.push([`${key}.${memberKey}`, memberValue]);
        }
      }
    }
  }
  return keys;
};

const BASELINE_CONTEXT_REFERENCE_SNAPSHOTS = new Map();
for (const [refLabel, ref] of collectEffectContextReferences()) {
  const keyDesc = Object.getOwnPropertyDescriptor(ref, "key");
  const defaultValueDesc = Object.getOwnPropertyDescriptor(ref, "defaultValue");
  BASELINE_CONTEXT_REFERENCE_SNAPSHOTS.set(
    ref,
    Object.freeze({
      label: refLabel,
      key:
        keyDesc !== undefined && "value" in keyDesc && typeof keyDesc.value === "string"
          ? keyDesc.value
          : null,
      defaultValue:
        defaultValueDesc !== undefined &&
        "value" in defaultValueDesc &&
        typeof defaultValueDesc.value === "function"
          ? defaultValueDesc.value
          : null,
    }),
  );
}

const METRIC_REGISTRY_DEFAULT_MAP = Context.get(Context.empty(), Metric.MetricRegistry);

const findDuplicateContextKeys = () => {
  const byKey = new Map();
  for (const [label, entry] of collectEffectContextKeys()) {
    const keyDesc = Object.getOwnPropertyDescriptor(entry, "key");
    if (keyDesc === undefined || !("value" in keyDesc) || typeof keyDesc.value !== "string") {
      continue;
    }
    const existing = byKey.get(keyDesc.value);
    if (existing === undefined) {
      byKey.set(keyDesc.value, [label]);
    } else {
      existing.push(label);
    }
  }
  const duplicates = [];
  for (const [key, labels] of byKey.entries()) {
    if (labels.length > 1) {
      duplicates.push(Object.freeze({ key, labels: Object.freeze(labels) }));
    }
  }
  return duplicates;
};

const freezeReferenceDefaultGraph = (val, visited = new Set(), maxDepth = 4) => {
  if (
    val === null ||
    val === undefined ||
    (typeof val !== "object" && typeof val !== "function")
  ) {
    return;
  }
  if (
    val === globalThis ||
    val === globalThis.console ||
    val === globalThis.process ||
    val === METRIC_REGISTRY_DEFAULT_MAP ||
    NATIVE_BUILTIN_STOP_PROTOTYPES.has(val) ||
    EPHEMERAL_PROBE_OBJECTS.has(val) ||
    val[Symbol.toStringTag] === "Module" ||
    visited.has(val)
  ) {
    return;
  }
  visited.add(val);
  Object.freeze(val);
  if (maxDepth <= 0 || typeof val !== "object") {
    return;
  }
  for (const key of Reflect.ownKeys(val)) {
    const desc = Object.getOwnPropertyDescriptor(val, key);
    if (desc === undefined || !("value" in desc)) {
      continue;
    }
    const child = desc.value;
    if (child === null || child === undefined || typeof child !== "object") {
      continue;
    }
    const childProto = Object.getPrototypeOf(child);
    if (Array.isArray(child) || childProto === Object.prototype || childProto === null) {
      freezeReferenceDefaultGraph(child, visited, maxDepth - 1);
    }
  }
};

const hardenContextReference = (label, ref, frozen, failed) => {
  if (!Context.isReference(ref)) {
    failed.push({
      label,
      error: formatContextRefVerificationError("Target is not an Effect Context.Reference"),
    });
    return;
  }
  const initialFailedCount = failed.length;
  try {
    const snapshot = BASELINE_CONTEXT_REFERENCE_SNAPSHOTS.get(ref);
    if (snapshot === undefined) {
      failed.push({
        label,
        error: formatContextRefVerificationError(
          "Context.Reference was not present in import-time baseline snapshot",
        ),
      });
      return;
    }

    const validateDataProp = (k, validate, invalidMessage) => {
      const desc = Object.getOwnPropertyDescriptor(ref, k);
      if (desc === undefined) {
        failed.push({
          label: `${label}.${k}`,
          error: formatContextRefVerificationError(
            `Missing required Context.Reference property '${k}'`,
          ),
        });
        return null;
      }
      if (!("value" in desc) || !validate(desc.value)) {
        failed.push({
          label: `${label}.${k}`,
          error: formatContextRefVerificationError(invalidMessage),
        });
        return null;
      }
      return desc;
    };

    const keyDesc = validateDataProp(
      "key",
      (v) => typeof v === "string" && v.length > 0,
      "Context.Reference property 'key' must be a non-empty string data descriptor",
    );
    if (keyDesc !== null && (snapshot.key === null || keyDesc.value !== snapshot.key)) {
      failed.push({
        label: `${label}.key`,
        error: formatContextRefVerificationError(
          `Context.Reference property 'key' ('${keyDesc.value}') does not match import-time baseline snapshot ('${String(snapshot.key)}')`,
        ),
      });
    }

    const markerDesc = validateDataProp(
      "~effect/Context/Reference",
      (v) => v === "~effect/Context/Reference",
      "Context.Reference property '~effect/Context/Reference' must be a data descriptor equal to '~effect/Context/Reference'",
    );

    const defaultValueDesc = validateDataProp(
      "defaultValue",
      (v) => typeof v === "function",
      "Context.Reference property 'defaultValue' must be a function data descriptor",
    );

    if (failed.length > initialFailedCount) {
      return;
    }

    const cacheKey = "~effect/Context/defaultValue";
    let cacheDesc = Object.getOwnPropertyDescriptor(ref, cacheKey);
    const hasRegisteredCliHook =
      cacheDesc !== undefined &&
      typeof cacheDesc.get === "function" &&
      cacheDesc.set === undefined &&
      cacheDesc.configurable === false &&
      isRegisteredCliContainmentGetter(ref, cacheKey, cacheDesc.get);

    const isAuthenticSetFacadeFn =
      AUTHENTIC_SET_FACADE_DEFAULT_FNS.get(ref) === defaultValueDesc.value;
    const isAuthenticCliDefaultFn =
      hasRegisteredCliHook && isRegisteredCliContainmentDefaultValue(ref, defaultValueDesc.value);

    if (
      snapshot.defaultValue === null ||
      (defaultValueDesc.value !== snapshot.defaultValue &&
        !isAuthenticCliDefaultFn &&
        !isAuthenticSetFacadeFn)
    ) {
      failed.push({
        label: `${label}.defaultValue`,
        error: formatContextRefVerificationError(
          "Context.Reference property 'defaultValue' was swapped without authenticated CLI hook registration",
        ),
      });
      return;
    }

    if (cacheDesc === undefined) {
      Context.get(Context.empty(), ref);
      cacheDesc = Object.getOwnPropertyDescriptor(ref, cacheKey);
    }
    if (cacheDesc === undefined) {
      failed.push({
        label: `${label}.${cacheKey}`,
        error: formatContextRefVerificationError(
          `Missing required Context.Reference property '${cacheKey}'`,
        ),
      });
      return;
    }
    if (!("value" in cacheDesc) && !hasRegisteredCliHook) {
      failed.push({
        label: `${label}.${cacheKey}`,
        error: formatContextRefVerificationError(
          `Unauthenticated or writable accessor descriptor on Context.Reference property '${cacheKey}'`,
        ),
      });
      return;
    }

    const cliFallback = hasRegisteredCliHook ? getCliContainmentFallback(ref) : null;
    let defaultVal = hasRegisteredCliHook ? cliFallback?.cachedValue : cacheDesc.value;
    let nextDefaultValueFn = defaultValueDesc.value;

    if (
      defaultVal !== null &&
      defaultVal !== undefined &&
      (typeof defaultVal === "object" || typeof defaultVal === "function")
    ) {
      if (defaultVal === globalThis.console) {
        if (hasRegisteredCliHook && cliFallback !== null && !cliFallback.sealed) {
          upgradeCliContainmentDefault(ref, (curVal, curFn) => ({
            cachedValue: curVal,
            defaultValueFn: curFn,
          }));
        }
      } else if (ref === Metric.MetricRegistry) {
        if (defaultVal !== METRIC_REGISTRY_DEFAULT_MAP) {
          failed.push({
            label: `${label}.${cacheKey}`,
            error: formatContextRefVerificationError(
              "Metric.MetricRegistry default Map does not match import-time baseline",
            ),
          });
          return;
        }
        Object.preventExtensions(defaultVal);
      } else if (isRawSet(defaultVal)) {
        for (const item of defaultVal) {
          if (
            item !== null &&
            item !== undefined &&
            (typeof item === "object" || typeof item === "function") &&
            item !== globalThis.console &&
            !NATIVE_BUILTIN_STOP_PROTOTYPES.has(item) &&
            item[Symbol.toStringTag] !== "Module"
          ) {
            freezeReferenceDefaultGraph(item);
          }
        }
        const setFacade = makeReadOnlySetFacade(defaultVal, label);
        const facadeThunk = Object.freeze(() => setFacade);
        if (hasRegisteredCliHook) {
          upgradeCliContainmentDefault(ref, () => ({
            cachedValue: setFacade,
            defaultValueFn: facadeThunk,
          }));
        } else {
          AUTHENTIC_SET_FACADE_DEFAULT_FNS.set(ref, facadeThunk);
          nextDefaultValueFn = facadeThunk;
          defaultVal = setFacade;
        }
      } else if (isAuthenticCollectionFacade(defaultVal)) {
        if (hasRegisteredCliHook && cliFallback !== null && !cliFallback.sealed) {
          upgradeCliContainmentDefault(ref, (curVal, curFn) => ({
            cachedValue: curVal,
            defaultValueFn: curFn,
          }));
        }
      } else if (hasRawCollectionInternalSlot(defaultVal)) {
        failed.push({
          label: `${label}.${cacheKey}`,
          error: formatContextRefVerificationError(
            `Mutable raw collection default value on Context.Reference (${label})`,
          ),
        });
        return;
      } else {
        freezeReferenceDefaultGraph(defaultVal);
        if (hasRegisteredCliHook && cliFallback !== null && !cliFallback.sealed) {
          upgradeCliContainmentDefault(ref, (curVal, curFn) => ({
            cachedValue: curVal,
            defaultValueFn: curFn,
          }));
        }
      }
    }

    if (keyDesc.writable !== false || keyDesc.configurable !== false) {
      Object.defineProperty(ref, "key", {
        value: keyDesc.value,
        writable: false,
        enumerable: keyDesc.enumerable,
        configurable: false,
      });
    }
    if (markerDesc.writable !== false || markerDesc.configurable !== false) {
      Object.defineProperty(ref, "~effect/Context/Reference", {
        value: markerDesc.value,
        writable: false,
        enumerable: markerDesc.enumerable,
        configurable: false,
      });
    }
    Object.freeze(nextDefaultValueFn);
    if (
      nextDefaultValueFn !== defaultValueDesc.value ||
      defaultValueDesc.writable !== false ||
      defaultValueDesc.configurable !== false
    ) {
      Object.defineProperty(ref, "defaultValue", {
        value: nextDefaultValueFn,
        writable: false,
        enumerable: defaultValueDesc.enumerable,
        configurable: false,
      });
    }
    if (
      !hasRegisteredCliHook &&
      (defaultVal !== cacheDesc.value ||
        cacheDesc.writable !== false ||
        cacheDesc.configurable !== false)
    ) {
      Object.defineProperty(ref, cacheKey, {
        value: defaultVal,
        writable: false,
        enumerable: cacheDesc.enumerable,
        configurable: false,
      });
    }

    Object.freeze(ref);
    frozen.push(label);
  } catch (error) {
    failed.push({
      label,
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
};

const isContextReferenceDefaultHardened = (ref, defaultVal, defaultThunk) => {
  if (
    defaultVal === null ||
    defaultVal === undefined ||
    (typeof defaultVal !== "object" && typeof defaultVal !== "function")
  ) {
    return true;
  }
  if (defaultVal === globalThis.console) {
    return true;
  }
  if (ref === Metric.MetricRegistry) {
    return defaultVal === METRIC_REGISTRY_DEFAULT_MAP && !Object.isExtensible(defaultVal);
  }
  if (
    ref === Logger.CurrentLoggers ||
    ref === ErrorReporter.CurrentErrorReporters ||
    isAuthenticCollectionFacade(defaultVal)
  ) {
    if (!isAuthenticCollectionFacade(defaultVal) || hasRawCollectionInternalSlot(defaultVal)) {
      return false;
    }
    if (typeof defaultThunk !== "function") {
      return false;
    }
    let fromThunk;
    try {
      fromThunk = defaultThunk();
    } catch {
      return false;
    }
    return isAuthenticCollectionFacade(fromThunk) && !hasRawCollectionInternalSlot(fromThunk);
  }
  if (hasRawCollectionInternalSlot(defaultVal)) {
    return false;
  }
  if (!Object.isFrozen(defaultVal) || Object.isExtensible(defaultVal)) {
    return false;
  }
  let curProto = Object.getPrototypeOf(defaultVal);
  while (curProto !== null && !NATIVE_BUILTIN_STOP_PROTOTYPES.has(curProto)) {
    if (!Object.isFrozen(curProto) || Object.isExtensible(curProto)) {
      return false;
    }
    curProto = Object.getPrototypeOf(curProto);
  }
  return true;
};

const isContextReferenceHardened = (ref) => {
  if (
    !Context.isReference(ref) ||
    !Object.isFrozen(ref) ||
    Object.isExtensible(ref)
  ) {
    return false;
  }
  const snapshot = BASELINE_CONTEXT_REFERENCE_SNAPSHOTS.get(ref);
  if (snapshot === undefined || snapshot.key === null || snapshot.defaultValue === null) {
    return false;
  }
  if (findDuplicateContextKeys().length > 0) {
    return false;
  }
  const cacheDesc = Object.getOwnPropertyDescriptor(ref, "~effect/Context/defaultValue");
  const hasRegisteredCliHook =
    cacheDesc !== undefined &&
    typeof cacheDesc.get === "function" &&
    cacheDesc.set === undefined &&
    cacheDesc.configurable === false &&
    isRegisteredCliContainmentGetter(ref, "~effect/Context/defaultValue", cacheDesc.get);
  for (const k of CONTEXT_REF_REQUIRED_KEYS) {
    if (!Object.hasOwn(ref, k)) {
      return false;
    }
    const desc = Object.getOwnPropertyDescriptor(ref, k);
    if (desc === undefined || desc.configurable !== false) {
      return false;
    }
    if (k === "key") {
      if (
        !("value" in desc) ||
        desc.writable !== false ||
        typeof desc.value !== "string" ||
        desc.value.length === 0 ||
        desc.value !== snapshot.key
      ) {
        return false;
      }
    } else if (k === "~effect/Context/Reference") {
      if (!("value" in desc) || desc.writable !== false || desc.value !== "~effect/Context/Reference") {
        return false;
      }
    } else if (k === "defaultValue") {
      if (
        !("value" in desc) ||
        desc.writable !== false ||
        typeof desc.value !== "function" ||
        !Object.isFrozen(desc.value)
      ) {
        return false;
      }
      const isAuthenticCliDefaultFn =
        hasRegisteredCliHook && isRegisteredCliContainmentDefaultValue(ref, desc.value);
      const isAuthenticSetFacadeFn = AUTHENTIC_SET_FACADE_DEFAULT_FNS.get(ref) === desc.value;
      if (
        desc.value !== snapshot.defaultValue &&
        !isAuthenticCliDefaultFn &&
        !isAuthenticSetFacadeFn
      ) {
        return false;
      }
    } else {
      const lockedData = "value" in desc && desc.writable === false;
      if (!lockedData && !hasRegisteredCliHook) {
        return false;
      }
    }
  }
  const cliFallback = hasRegisteredCliHook ? getCliContainmentFallback(ref) : null;
  if (hasRegisteredCliHook && (cliFallback === null || !cliFallback.sealed)) {
    return false;
  }
  const defaultVal = hasRegisteredCliHook ? cliFallback.cachedValue : cacheDesc.value;
  const defaultThunk = hasRegisteredCliHook ? cliFallback.defaultValueFn : ref.defaultValue;
  return isContextReferenceDefaultHardened(ref, defaultVal, defaultThunk);
};

let cachedSampleFiberAndStackFrames = null;

const getSampleFiberAndStackFrames = () => {
  if (cachedSampleFiberAndStackFrames !== null) {
    return cachedSampleFiberAndStackFrames;
  }
  const sampleFiber = runContainedFork(
    Effect.gen(function* () {
      yield* Effect.callback((resume, signal) => {
        void resume;
        void signal;
      });
    }),
  );
  const sampleStackFrames = Array.isArray(sampleFiber._stack) ? [...sampleFiber._stack] : [];
  runContainedSync(Fiber.interrupt(sampleFiber));
  let uninterruptibleFrames = [];
  runContainedSync(
    Effect.uninterruptible(
      Effect.withFiber((f) => {
        uninterruptibleFrames = Array.isArray(f._stack) ? [...f._stack] : [];
        return Effect.void;
      }),
    ),
  );
  cachedSampleFiberAndStackFrames = Object.freeze({
    sampleFiber,
    allStackFrames: Object.freeze([...sampleStackFrames, ...uninterruptibleFrames]),
  });
  return cachedSampleFiberAndStackFrames;
};

const EFFECT_RUNNER_SKIP_RE = /^(?:run|fork)/i;

const silenceThenable = (val) => {
  if (
    val !== null &&
    val !== undefined &&
    (typeof val === "object" || typeof val === "function") &&
    typeof val.then === "function" &&
    typeof val.catch === "function"
  ) {
    try {
      val.catch(() => {});
    } catch {
      // ignore non-standard catch
    }
  }
};

export const enumerateEffectZeroAritySingletons = () => {
  const results = [];
  const seen = new Set();
  const probeZeroArity = (label, memberKey, fn) => {
    if (
      typeof fn !== "function" ||
      fn.length !== 0 ||
      EFFECT_RUNNER_SKIP_RE.test(memberKey) ||
      isEsClassConstructor(fn)
    ) {
      return;
    }
    let a;
    let b;
    try {
      a = fn();
      b = fn();
    } catch {
      return;
    }
    silenceThenable(a);
    silenceThenable(b);
    if (
      a !== null &&
      a !== undefined &&
      (typeof a === "object" || typeof a === "function") &&
      Object.is(a, b) &&
      typeof a.then !== "function" &&
      !seen.has(a)
    ) {
      seen.add(a);
      results.push(Object.freeze([`${label}()`, a]));
    }
  };

  for (const [topKey, topValue] of Object.entries(EffectPkg)) {
    if (topValue === null || topValue === undefined) {
      continue;
    }
    if (typeof topValue === "function") {
      probeZeroArity(topKey, topKey, topValue);
    } else if (typeof topValue === "object" && topValue[Symbol.toStringTag] === "Module") {
      for (const [memberKey, memberValue] of Object.entries(topValue)) {
        if (typeof memberValue === "function") {
          probeZeroArity(`${topKey}.${memberKey}`, memberKey, memberValue);
        }
      }
    }
  }

  const emptyHashMapRoot = HashMap.empty()._root;
  if (
    emptyHashMapRoot !== null &&
    emptyHashMapRoot !== undefined &&
    typeof emptyHashMapRoot === "object" &&
    !seen.has(emptyHashMapRoot)
  ) {
    seen.add(emptyHashMapRoot);
    results.push(Object.freeze(["HashMap.empty()._root", emptyHashMapRoot]));
  }

  return results;
};

let cachedEffectHardeningTargets = null;

export const collectEffectHardeningTargets = () => {
  if (cachedEffectHardeningTargets !== null) {
    return [...cachedEffectHardeningTargets];
  }
  const targets = [];
  const seenTargets = new Set();
  const seenLabels = new Set();

  const addTarget = (label, target, kind) => {
    if (
      target === null ||
      target === undefined ||
      (typeof target !== "object" && typeof target !== "function")
    ) {
      return;
    }
    if (
      target === Error ||
      NATIVE_BUILTIN_STOP_PROTOTYPES.has(target) ||
      EPHEMERAL_PROBE_OBJECTS.has(target)
    ) {
      return;
    }
    if (target[Symbol.toStringTag] === "Module") {
      return;
    }
    if (seenTargets.has(target)) {
      return;
    }
    seenTargets.add(target);
    const uniqueLabel = allocateUniqueInventoryLabel(seenLabels, label);
    targets.push(Object.freeze({ label: uniqueLabel, target, kind }));
  };

  const addParentProtoChain = (prefix, obj) => {
    if (
      obj === null ||
      obj === undefined ||
      (typeof obj !== "object" && typeof obj !== "function")
    ) {
      return;
    }
    let cur = Object.getPrototypeOf(obj);
    let depth = 0;
    while (cur !== null && !NATIVE_BUILTIN_STOP_PROTOTYPES.has(cur)) {
      const superLabel = depth === 0 ? `${prefix}.super` : `${prefix}.super#${String(depth)}`;
      if (typeof cur === "function") {
        if (!isNativeFunction(cur) && !Context.isReference(cur)) {
          addTarget(superLabel, cur, "value");
        }
      } else if (typeof cur === "object") {
        addTarget(superLabel, cur, "tamed-proto");
      }
      cur = Object.getPrototypeOf(cur);
      depth += 1;
    }
  };

  const addProtoChain = (prefix, obj) => {
    if (
      obj === null ||
      obj === undefined ||
      (typeof obj !== "object" && typeof obj !== "function")
    ) {
      return;
    }
    let cur = Object.getPrototypeOf(obj);
    let depth = 0;
    while (cur !== null && !NATIVE_BUILTIN_STOP_PROTOTYPES.has(cur)) {
      if (typeof cur === "function") {
        if (!isNativeFunction(cur) && !Context.isReference(cur)) {
          addTarget(
            depth === 0 ? `${prefix}.super` : `${prefix}.super#${String(depth)}`,
            cur,
            "value",
          );
        }
      } else if (typeof cur === "object") {
        addTarget(
          depth === 0 ? `${prefix}.prototype` : `${prefix}.proto#${String(depth)}`,
          cur,
          "tamed-proto",
        );
      }
      cur = Object.getPrototypeOf(cur);
      depth += 1;
    }
  };

  // Pre-warm lazy singleton caches before freezing Context.empty() and HashMap.empty()._root
  runContainedFork(Effect.void);
  const emptyContext = Context.empty();
  void emptyContext.mapUnsafe;
  Hash.hash(HashMap.empty());

  const visitedSingletonGraph = new Set();
  const addSingletonValueGraph = (label, obj) => {
    if (
      obj === null ||
      obj === undefined ||
      (typeof obj !== "object" && typeof obj !== "function")
    ) {
      return;
    }
    if (
      obj === globalThis ||
      obj === globalThis.console ||
      obj === globalThis.process ||
      obj === Error ||
      obj === METRIC_REGISTRY_DEFAULT_MAP ||
      NATIVE_BUILTIN_STOP_PROTOTYPES.has(obj) ||
      EPHEMERAL_PROBE_OBJECTS.has(obj) ||
      obj[Symbol.toStringTag] === "Module" ||
      Context.isReference(obj) ||
      hasRawCollectionInternalSlot(obj)
    ) {
      return;
    }
    addTarget(label, obj, "value");
    addProtoChain(label, obj);
    if (visitedSingletonGraph.has(obj) || isNativeFunction(obj)) {
      return;
    }
    visitedSingletonGraph.add(obj);
    for (const key of Reflect.ownKeys(obj)) {
      if (
        typeof obj === "function" &&
        (key === "length" || key === "name" || key === "arguments" || key === "caller")
      ) {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(obj, key);
      if (desc === undefined || !("value" in desc)) {
        continue;
      }
      const child = desc.value;
      if (
        child === null ||
        child === undefined ||
        (typeof child !== "object" && typeof child !== "function")
      ) {
        continue;
      }
      const childLabel = `${label}.${typeof key === "symbol" ? String(key) : key}`;
      addSingletonValueGraph(childLabel, child);
    }
  };

  // Canonical error/service base labels preserved for existing status consumers
  addTarget(
    "ServiceProto",
    Object.getPrototypeOf(Context.Service("ironcage/__BootstrapServiceProtoProbe")),
    "tamed-proto",
  );
  addTarget("Data.Error", dataErrorCtor, "value");
  addTarget("YieldableError", yieldableErrorCtor, "value");
  addTarget("Data.Error.prototype", dataErrorCtor?.prototype, "tamed-proto");
  addTarget("YieldableError.prototype", yieldableErrorCtor?.prototype, "tamed-proto");

  const baseEff = Effect.succeed(0);
  const failEff = Effect.fail("e");
  const syncEff = Effect.sync(() => 0);
  const nonExitFail = Effect.suspend(() => Effect.fail("e"));
  const { sampleFiber, allStackFrames } = getSampleFiberAndStackFrames();
  for (const frame of allStackFrames) {
    if (
      frame !== null &&
      typeof frame === "object" &&
      frame["~effect/Effect/identifier"] === "SetInterruptible"
    ) {
      addTarget("Effect.stackFrame.SetInterruptible", frame, "value");
    }
  }
  const sampleQueue = runContainedSync(Queue.bounded(1));
  const sampleCauseFail = Cause.fail("e");
  const sampleExternalSpan = Tracer.externalSpan({
    spanId: "0000000000000001",
    traceId: "00000000000000000000000000000001",
  });

  const seeds = [
    ["Effect.succeed", baseEff],
    ["Effect.fail", failEff],
    ["Effect.die", Effect.die("d")],
    ["Effect.sync", syncEff],
    ["Effect.suspend", nonExitFail],
    ["Effect.promise", Effect.promise(() => Promise.resolve(0))],
    ["Effect.try", Effect.try(() => 0)],
    ["Effect.callback", Effect.callback(() => {})],
    ...(typeof Effect.withFiber === "function"
      ? [["Effect.withFiber", Effect.withFiber(() => syncEff)]]
      : []),
    ...(typeof Effect.withFiberSucceed === "function"
      ? [["Effect.withFiberSucceed", Effect.withFiberSucceed(() => 0)]]
      : []),
    ["Effect.yieldNow", Effect.yieldNow],
    ["Effect.never", Effect.never],
    ["Effect.interrupt", Effect.interrupt],
    ["Effect.fiber", Effect.fiber],
    ["Effect.fiberId", Effect.fiberId],
    ["Effect.currentSpan", Effect.currentSpan],
    ["Effect.currentParentSpan", Effect.currentParentSpan],
    ["Effect.abortSignal", Effect.abortSignal],
    ["Effect.tracer", Effect.tracer],
    ["Effect.txRetry", Effect.txRetry],
    ["Effect.Do", Effect.Do],
    ["Effect.void", Effect.void],
    ["Effect.undefined", Effect.undefined],
    ["Effect.succeedNone", Effect.succeedNone],
    ["Effect.map", Effect.map(syncEff, (x) => x)],
    ["Effect.flatMap", Effect.flatMap(syncEff, () => syncEff)],
    ["Effect.mapError", Effect.mapError(nonExitFail, (e) => e)],
    ["Effect.catch", Effect.catch(nonExitFail, () => syncEff)],
    [
      "Effect.matchCauseEffect",
      Effect.matchCauseEffect(syncEff, {
        onFailure: () => syncEff,
        onSuccess: () => syncEff,
      }),
    ],
    ["Effect.match", Effect.match(syncEff, { onFailure: () => 0, onSuccess: () => 1 })],
    ["Effect.matchCause", Effect.matchCause(syncEff, { onFailure: () => 0, onSuccess: () => 1 })],
    ["Effect.exit", Effect.exit(syncEff)],
    ["Effect.onExit", Effect.onExit(syncEff, () => Effect.void)],
    ["Effect.ensuring", Effect.ensuring(syncEff, Effect.void)],
    [
      "Effect.acquireUseRelease",
      Effect.acquireUseRelease(syncEff, () => syncEff, () => Effect.void),
    ],
    ["Effect.interruptible", Effect.interruptible(syncEff)],
    ["Effect.uninterruptible", Effect.uninterruptible(syncEff)],
    [
      "Effect.whileLoop",
      Effect.whileLoop({ while: () => false, body: () => Effect.void, step: () => {} }),
    ],
    ["Effect.provide", Effect.provide(syncEff, Layer.empty)],
    ["Effect.provideService", Effect.provideService(syncEff, __HardenServiceProbe, {})],
    ["Effect.withSpan", Effect.withSpan(syncEff, "s", { captureStackTrace: false })],
    ["Effect.sleep", Effect.sleep(Duration.millis(1))],
    ["Effect.asVoid", Effect.asVoid(syncEff)],
    ["FiberImpl", sampleFiber],
    ...allStackFrames.map((frame, index) => [
      `Effect.stackFrame.${typeof frame?.["~effect/Effect/identifier"] === "string" ? frame["~effect/Effect/identifier"] : String(index)}`,
      frame,
    ]),
    ["Exit.succeed", Exit.succeed(0)],
    ["Exit.fail", Exit.fail("e")],
    ["Option.some", Option.some(0)],
    ["Option.none", Option.none()],
    ["Result.succeed", Result.succeed(0)],
    ["Result.fail", Result.fail("e")],
    ["Cause", sampleCauseFail],
    ["Cause.Fail", sampleCauseFail.reasons[0]],
    ["Cause.Die", Cause.die("e").reasons[0]],
    ["Cause.Interrupt", Cause.interrupt(1).reasons[0]],
    ["Layer", Layer.empty],
    ["Layer.succeed", Layer.succeed(__HardenServiceProbe, {})],
    ["Layer.effect", Layer.effect(__HardenServiceProbe, Effect.succeed({}))],
    ["Layer.mergeAll", Layer.mergeAll(Layer.empty, Layer.empty)],
    ["Layer.provide", Layer.provide(Layer.empty, Layer.empty)],
    ["Layer.makeMemoMapUnsafe", Layer.makeMemoMapUnsafe()],
    ["Context", Context.empty()],
    ["Context.make", Context.make(__HardenServiceProbe, {})],
    ["ServiceClass", __HardenServiceProbe],
    ["TaggedErrorInstance", new __HardenTaggedErrorProbe({})],
    ["TaggedClassInstance", new __HardenTaggedClassProbe({})],
    ["Config.Boolean", Config.Boolean("IRONCAGE_HARDEN_PROBE")],
    ["Config.succeed", Config.succeed(1)],
    ["ConfigProvider.fromEnvRecord", ConfigProvider.fromEnvRecord({})],
    ["Metric.counter", Metric.counter("ironcage_harden_c")],
    ["Metric.gauge", Metric.gauge("ironcage_harden_g")],
    ["Metric.frequency", Metric.frequency("ironcage_harden_f")],
    [
      "Metric.histogram",
      Metric.histogram("ironcage_harden_h", {
        boundaries: Metric.linearBoundaries({ start: 0, width: 1, count: 2 }),
      }),
    ],
    [
      "Metric.summary",
      Metric.summary("ironcage_harden_s", {
        maxAge: Duration.minutes(1),
        maxSize: 4,
        quantiles: [0.5],
      }),
    ],
    ["Metric.mapInput", Metric.mapInput(Metric.counter("ironcage_harden_c2"), (n) => n)],
    ["Duration.millis", Duration.millis(10)],
    ["Duration.infinity", Duration.infinity],
    ["Duration.zero", Duration.zero],
    ["Duration.nanos", Duration.nanos(1n)],
    ["Chunk.empty", Chunk.empty()],
    ["Chunk.of", Chunk.of(1)],
    ["Chunk.fromIterable", Chunk.fromIterable([1, 2])],
    ["HashMap.empty", HashMap.empty()],
    ["HashMap.make", HashMap.make(["a", 1])],
    ["HashMap.make2", HashMap.make(["a", 1], ["b", 2])],
    ["HashMap.collision", HashMap.make([__hardenHashMapColKey1, 1], [__hardenHashMapColKey2, 2])],
    [
      "HashMap.arrayNode",
      HashMap.fromIterable(
        Array.from({ length: 40 }, (_, i) => [`k_${String(i)}_${String(i * 37)}`, i]),
      ),
    ],
    ["HashMap.iterator", HashMap.make(["a", 1])[Symbol.iterator]()],
    ["HashSet.empty", HashSet.empty()],
    ["HashSet.make", HashSet.make(1, 2)],
    ["HashSet.iterator", HashSet.make(1)[Symbol.iterator]()],
    ["Trie.make", Trie.make(["", 0], ["b", 1], ["a", 2], ["c", 3], ["ba", 4])],
    [
      "Trie.iterator",
      Trie.make(["", 0], ["b", 1], ["a", 2], ["c", 3], ["ba", 4])[Symbol.iterator](),
    ],
    ["Ref.make", Ref.makeUnsafe(0)],
    ["SynchronizedRef.make", SynchronizedRef.makeUnsafe(0)],
    ["SubscriptionRef.make", runContainedSync(SubscriptionRef.make(0))],
    ["Deferred.make", Deferred.makeUnsafe()],
    ["Queue.bounded", sampleQueue],
    ["Queue.take", Queue.take(sampleQueue)],
    ["PubSub.bounded1", runContainedSync(PubSub.bounded(1))],
    ["PubSub.bounded2", runContainedSync(PubSub.bounded(2))],
    ["PubSub.bounded3", runContainedSync(PubSub.bounded(3))],
    ["PubSub.unbounded", runContainedSync(PubSub.unbounded())],
    ["PubSub.dropping", runContainedSync(PubSub.dropping(1))],
    ["PubSub.sliding", runContainedSync(PubSub.sliding(1))],
    ["Semaphore.makeUnsafe", Semaphore.makeUnsafe(1)],
    ["PartitionedSemaphore.makeUnsafe", PartitionedSemaphore.makeUnsafe({ permits: 1 })],
    ["Latch.makeUnsafe", Latch.makeUnsafe()],
    ["Scope.make", Scope.makeUnsafe()],
    ["MutableRef.make", MutableRef.make(0)],
    ["MutableHashMap.empty", MutableHashMap.empty()],
    ["MutableHashMap.make", MutableHashMap.make(["a", 1], ["b", 2])],
    ["MutableHashMap.iterator", MutableHashMap.make(["a", 1], ["b", 2])[Symbol.iterator]()],
    ["MutableHashSet.empty", MutableHashSet.empty()],
    ["MutableList.make", MutableList.make()],
    ["Redacted", Redacted.make("x")],
    ["DateTime.nowUnsafe", DateTime.nowUnsafe()],
    ["DateTime.makeZonedUnsafe", DateTime.makeZonedUnsafe(0)],
    ["DateTime.zoneMakeNamedUnsafe", DateTime.zoneMakeNamedUnsafe("UTC")],
    ["DateTime.zoneMakeOffset", DateTime.zoneMakeOffset(0)],
    ["BigDecimal", BigDecimal.fromNumberUnsafe(1)],
    ["Rational.make", Rational.make(1n, 2n)],
    ["Cron.parseUnsafe", Cron.parseUnsafe("0 * * * *")],
    ["Graph.directed", Graph.directed()],
    ["HashRing.make", HashRing.make()],
    ["Optic.id", Optic.id()],
    ["Optic.key", Optic.id().key("a")],
    ["Optic.some", Optic.some()],
    ["Optic.fromChecks", Optic.fromChecks()],
    ["Newtype.makeIso", Newtype.makeIso()],
    ["Logger.make", Logger.make(() => {})],
    ["Tracer.make", Tracer.make({ span: () => sampleExternalSpan })],
    ["Tracer.externalSpan", sampleExternalSpan],
    ["SemVer.parseUnsafe", SemVer.parseUnsafe("1.0.0")],
    ["SemVerRange.any", SemVerRange.any],
    ["RequestResolver.make", RequestResolver.make(() => Effect.void)],
    ["Resource.manual", runContainedSync(Effect.scoped(Resource.manual(syncEff)))],
    ["Sink.drain", Sink.drain],
    ["Schema", Schema.String],
    ["Schema.Number", Schema.Number],
    ["Schema.Boolean", Schema.Boolean],
    ["Schema.BigInt", Schema.BigInt],
    ["Schema.Symbol", Schema.Symbol],
    ["Schema.Struct", Schema.Struct({ a: Schema.String })],
    ["Schema.Tuple", Schema.Tuple([Schema.String])],
    ["Schema.Array", Schema.Array(Schema.String)],
    ["Schema.Record", Schema.Record(Schema.String, Schema.String)],
    ["Schema.Union", Schema.Union([Schema.String, Schema.Number])],
    ["Schema.Literal", Schema.Literal("x")],
    ["Schema.Option", Schema.Option(Schema.String)],
    ["Schema.MutableJson", Schema.MutableJson],
    ["SchemaGetter", SchemaGetter.passthrough()],
    ["SchemaGetter.parseJson", SchemaGetter.parseJson()],
    ["Schedule.once", Schedule.once],
    ["Stream.empty", Stream.empty],
    ["Match.value", Match.value(1)],
    ["Match.type", Match.type()],
    ["Arbitrary.Constant", Arbitrary.Constant(1)],
    ["ExecutionPlan.make", ExecutionPlan.make({ provide: Effect.void })],
    ["Glob.make", Glob.make("*.ts")],
    ["String.linesWithSeparators", EffString.linesWithSeparators("a\nb")],
    ["Cron.sequence", Cron.sequence(Cron.parseUnsafe("0 * * * *"), new Date(0))],
    ["Graph.bfs", Graph.bfs(Graph.directed())],
    ["Channel.empty", Channel.empty],
    ["TxChunk.makeUnsafe", TxChunk.makeUnsafe([1])],
    ["TxRef.makeUnsafe", TxRef.makeUnsafe(0)],
    ["TxDeferred.make", runContainedSync(TxDeferred.make())],
    ["TxHashMap.empty", runContainedSync(TxHashMap.empty())],
    ["TxHashSet.empty", runContainedSync(TxHashSet.empty())],
    ["TxPriorityQueue.empty", runContainedSync(TxPriorityQueue.empty())],
    ["TxPubSub.unbounded", runContainedSync(TxPubSub.unbounded())],
    ["TxQueue.unbounded", runContainedSync(TxQueue.unbounded())],
    ["TxReentrantLock.make", runContainedSync(TxReentrantLock.make())],
    ["TxSemaphore.make", runContainedSync(TxSemaphore.make(1))],
    ["TxSubscriptionRef.make", runContainedSync(TxSubscriptionRef.make(0))],
    [
      "Cache.make",
      runContainedSync(Cache.make({ capacity: 1, lookup: () => Effect.succeed(1) })),
    ],
    [
      "ScopedCache.make",
      runContainedSync(
        Effect.scoped(ScopedCache.make({ capacity: 1, lookup: () => Effect.succeed(1) })),
      ),
    ],
    ["ScopedRef.make", runContainedSync(Effect.scoped(ScopedRef.make(() => 1)))],
    ["FiberHandle.make", runContainedSync(Effect.scoped(FiberHandle.make()))],
    ["FiberMap.make", runContainedSync(Effect.scoped(FiberMap.make()))],
    ["FiberSet.make", runContainedSync(Effect.scoped(FiberSet.make()))],
    ["CONTAINED_CONFIG_PROVIDER", CONTAINED_CONFIG_PROVIDER],
    ["CONTAINED_LOGGER_LAYER", CONTAINED_LOGGER_LAYER],
    ["CLI_CONTAINMENT_LAYER", CLI_CONTAINMENT_LAYER],
    ["silentConsole", silentConsole],
  ];

  for (const [label, seed] of seeds) {
    addProtoChain(label, seed);
    if (
      seed !== null &&
      typeof seed === "object" &&
      "ast" in seed &&
      seed.ast !== null &&
      typeof seed.ast === "object"
    ) {
      addProtoChain(`${label}.AST`, seed.ast);
    }
    if (
      seed !== null &&
      typeof seed === "object" &&
      "node" in seed &&
      seed.node !== null &&
      typeof seed.node === "object"
    ) {
      if (Array.isArray(seed.node)) {
        for (let i = 0; i < seed.node.length; i += 1) {
          addProtoChain(`${label}.node.${String(i)}`, seed.node[i]);
        }
      } else {
        addProtoChain(`${label}.node`, seed.node);
      }
    }
    if (
      seed !== null &&
      typeof seed === "object" &&
      "pubsub" in seed &&
      seed.pubsub !== null &&
      typeof seed.pubsub === "object"
    ) {
      addProtoChain(`${label}.pubsub`, seed.pubsub);
    }
    if (
      seed !== null &&
      typeof seed === "object" &&
      "strategy" in seed &&
      seed.strategy !== null &&
      typeof seed.strategy === "object"
    ) {
      addProtoChain(`${label}.strategy`, seed.strategy);
    }
    if (
      seed !== null &&
      typeof seed === "object" &&
      "_root" in seed &&
      seed._root !== null &&
      typeof seed._root === "object"
    ) {
      addProtoChain(`${label}._root`, seed._root);
    }
  }

  const walkCtorProto = (label, fn) => {
    if (
      typeof fn !== "function" ||
      !("prototype" in fn) ||
      fn.prototype === null ||
      typeof fn.prototype !== "object"
    ) {
      return;
    }
    const proto = fn.prototype;
    if (NATIVE_BUILTIN_STOP_PROTOTYPES.has(proto)) {
      return;
    }
    const parent = Object.getPrototypeOf(proto);
    const ownNames = Object.getOwnPropertyNames(proto).filter((k) => k !== "constructor");
    const ownSyms = Object.getOwnPropertySymbols(proto);
    const isClassCtor = isEsClassConstructor(fn);
    if (
      isClassCtor ||
      ownNames.length > 0 ||
      ownSyms.length > 0 ||
      (parent !== null && parent !== Object.prototype)
    ) {
      addTarget(`${label}.prototype`, proto, "tamed-proto");
      addParentProtoChain(`${label}.prototype`, proto);
      if (!Context.isReference(fn)) {
        addTarget(label, fn, "value");
        const superCtor = Object.getPrototypeOf(fn);
        if (
          typeof superCtor === "function" &&
          !NATIVE_BUILTIN_STOP_PROTOTYPES.has(superCtor) &&
          superCtor !== Function.prototype &&
          !isNativeFunction(superCtor) &&
          !Context.isReference(superCtor)
        ) {
          addTarget(`${label}.ctorSuper`, superCtor, "value");
        }
      }
    }
  };

  // Pass 1: Register all constructor/class prototypes and explicit *Prototype objects as "tamed-proto"
  // BEFORE addSingletonValueGraph runs so prototype taming always runs first.
  for (const [key, value] of Object.entries(EffectPkg)) {
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "object" && typeof value !== "function")
    ) {
      continue;
    }
    if (typeof value === "function") {
      walkCtorProto(key, value);
    } else if (value[Symbol.toStringTag] === "Module") {
      for (const [memberKey, memberValue] of Object.entries(value)) {
        if (
          memberValue === null ||
          memberValue === undefined ||
          (typeof memberValue !== "object" && typeof memberValue !== "function")
        ) {
          continue;
        }
        if (typeof memberValue === "function") {
          walkCtorProto(`${key}.${memberKey}`, memberValue);
        } else if (
          memberValue[Symbol.toStringTag] !== "Module" &&
          (memberKey === "Prototype" ||
            memberKey.endsWith("Proto") ||
            memberKey.endsWith("Prototype"))
        ) {
          addTarget(`${key}.${memberKey}`, memberValue, "tamed-proto");
        }
      }
    }
  }

  for (const [label, singleton] of [
    ["Data.TaggedClass", Data.TaggedClass],
    ["Data.TaggedError", Data.TaggedError],
    ["Effectable.Prototype", Effectable.Prototype],
    ["Effectable.Mixin", Effectable.Mixin],
    ["Layer.empty", Layer.empty],
    ["Effect.void", Effect.void],
    ["Effect.undefined", Effect.undefined],
    ["Effect.succeedNone", Effect.succeedNone],
    ["Effect.yieldNow", Effect.yieldNow],
    ["Effect.never", Effect.never],
    ["Effect.interrupt", Effect.interrupt],
    ["Effect.Do", Effect.Do],
    ["Effect.abortSignal", Effect.abortSignal],
    ["Effect.currentParentSpan", Effect.currentParentSpan],
    ["Effect.currentSpan", Effect.currentSpan],
    ["Effect.fiber", Effect.fiber],
    ["Effect.fiberId", Effect.fiberId],
    ["Effect.tracer", Effect.tracer],
    ["Effect.txRetry", Effect.txRetry],
    ["CONTAINED_CONFIG_PROVIDER", CONTAINED_CONFIG_PROVIDER],
    ["CONTAINED_LOGGER_LAYER", CONTAINED_LOGGER_LAYER],
    ["CLI_CONTAINMENT_LAYER", CLI_CONTAINMENT_LAYER],
    ["silentConsole", silentConsole],
  ]) {
    addSingletonValueGraph(label, singleton);
  }

  for (const [label, singleton] of enumerateEffectZeroAritySingletons()) {
    addSingletonValueGraph(label, singleton);
  }

  for (const [refLabel, ref] of collectEffectContextReferences()) {
    addTarget(refLabel, ref, "context-ref");
    const keyDesc = Object.getOwnPropertyDescriptor(ref, "key");
    const defFnDesc = Object.getOwnPropertyDescriptor(ref, "defaultValue");
    const cacheDesc = Object.getOwnPropertyDescriptor(ref, "~effect/Context/defaultValue");
    const safeToReadDefault =
      keyDesc !== undefined &&
      "value" in keyDesc &&
      typeof keyDesc.value === "string" &&
      defFnDesc !== undefined &&
      "value" in defFnDesc &&
      typeof defFnDesc.value === "function" &&
      (cacheDesc === undefined ||
        "value" in cacheDesc ||
        (typeof cacheDesc.get === "function" &&
          cacheDesc.set === undefined &&
          isRegisteredCliContainmentGetter(ref, "~effect/Context/defaultValue", cacheDesc.get)));
    if (!safeToReadDefault) {
      continue;
    }
    let defaultVal;
    try {
      defaultVal = Context.get(emptyContext, ref);
    } catch {
      continue;
    }
    if (
      defaultVal === null ||
      defaultVal === undefined ||
      (typeof defaultVal !== "object" && typeof defaultVal !== "function") ||
      defaultVal === globalThis.console ||
      defaultVal === METRIC_REGISTRY_DEFAULT_MAP ||
      isRawSet(defaultVal) ||
      isAuthenticCollectionFacade(defaultVal) ||
      hasRawCollectionInternalSlot(defaultVal)
    ) {
      continue;
    }
    addSingletonValueGraph(`${refLabel}.defaultValue`, defaultVal);
  }

  // Pass 2: Freeze EVERY exported function and non-Module object + its nested graph across all EffectPkg namespaces.
  for (const [key, value] of Object.entries(EffectPkg)) {
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "object" && typeof value !== "function")
    ) {
      continue;
    }
    if (typeof value === "function") {
      if (!Context.isReference(value)) {
        addSingletonValueGraph(key, value);
      }
    } else if (value[Symbol.toStringTag] === "Module") {
      for (const [memberKey, memberValue] of Object.entries(value)) {
        if (
          memberValue === null ||
          memberValue === undefined ||
          (typeof memberValue !== "object" && typeof memberValue !== "function")
        ) {
          continue;
        }
        if (Context.isReference(memberValue)) {
          continue;
        }
        if (typeof memberValue === "function") {
          addSingletonValueGraph(`${key}.${memberKey}`, memberValue);
        } else if (memberValue[Symbol.toStringTag] !== "Module") {
          addSingletonValueGraph(`${key}.${memberKey}`, memberValue);
        }
      }
    } else if (!Context.isReference(value)) {
      addSingletonValueGraph(key, value);
    }
  }

  cachedEffectHardeningTargets = Object.freeze(targets);
  return [...cachedEffectHardeningTargets];
};

export const hardenEffectPrimitives = () => {
  notifyHardeningStarted();
  const frozen = [];
  const failed = [];
  const targets = collectEffectHardeningTargets();
  runContainedFork(Effect.void);
  const emptyContext = Context.empty();
  void emptyContext.mapUnsafe;
  try {
    const baseDesc = Object.getOwnPropertyDescriptor(emptyContext, "base");
    const flatDesc = Object.getOwnPropertyDescriptor(emptyContext, "_flat");
    const currentBase = baseDesc !== undefined && "value" in baseDesc ? baseDesc.value : undefined;
    const currentFlat = flatDesc !== undefined && "value" in flatDesc ? flatDesc.value : undefined;
    if (
      !isAuthenticCollectionFacade(currentBase) ||
      !isAuthenticCollectionFacade(currentFlat)
    ) {
      if (!isRawMap(currentBase)) {
        failed.push({
          label: "Context.empty().mapUnsafe",
          error:
            "Post-hardening Effect verification failed: Context.empty().base is not a Map or authentic facade",
        });
      } else if (
        currentBase.size !== 0 ||
        (currentFlat !== undefined && currentFlat.size !== 0)
      ) {
        failed.push({
          label: "Context.empty().mapUnsafe",
          error:
            "Post-hardening Effect verification failed: Context.empty() is non-empty prior to hardening",
        });
      } else {
        const emptyContextMapFacade = makeReadOnlyMapFacade(
          currentBase,
          "Context.empty().mapUnsafe",
        );
        Object.defineProperty(emptyContext, "base", {
          value: emptyContextMapFacade,
          writable: false,
          enumerable: baseDesc?.enumerable ?? true,
          configurable: false,
        });
        Object.defineProperty(emptyContext, "_flat", {
          value: emptyContextMapFacade,
          writable: false,
          enumerable: flatDesc?.enumerable ?? true,
          configurable: false,
        });
        frozen.push("Context.empty().mapUnsafe");
      }
    } else {
      frozen.push("Context.empty().mapUnsafe");
    }
  } catch (error) {
    failed.push({
      label: "Context.empty().mapUnsafe",
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  for (const dup of findDuplicateContextKeys()) {
    failed.push({
      label: `Context.key[${dup.key}]`,
      error: formatContextRefVerificationError(
        `Duplicate Context key '${dup.key}' shared across ${dup.labels.join(", ")}`,
      ),
    });
  }
  for (const { label, target, kind } of targets) {
    if (kind !== "tamed-proto") {
      continue;
    }
    if (BASELINE_EFFECT_ERROR_PROTO_VALUES.has(label)) {
      for (const key of findEffectErrorProtoBaselineMismatches(label, target)) {
        failed.push({
          label: `${label}.${String(key)}`,
          error: "Pre-hardening prototype mutation detected",
        });
      }
    }
    try {
      const ownKeys = Object.getOwnPropertyNames(target).filter((key) => {
        const desc = Object.getOwnPropertyDescriptor(target, key);
        if (desc === undefined || !("value" in desc)) {
          return false;
        }
        return desc.writable === true || desc.configurable === false;
      });
      tameErrorPrototype(target, label, ownKeys, failed);
    } catch (error) {
      failed.push({
        label,
        error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      });
    }
  }
  for (const { label, target, kind } of targets) {
    if (kind === "context-ref") {
      hardenContextReference(label, target, frozen, failed);
    } else {
      freezeIfPresent(label, target, frozen, failed);
    }
  }
  const currentFiberLabel = `globalThis["${EFFECT_CURRENT_FIBER_GLOBAL_KEY}"]`;
  try {
    const fiberSlotDesc = Object.getOwnPropertyDescriptor(
      globalThis,
      EFFECT_CURRENT_FIBER_GLOBAL_KEY,
    );
    if (
      fiberSlotDesc === undefined ||
      !("value" in fiberSlotDesc) ||
      fiberSlotDesc.writable !== true ||
      fiberSlotDesc.enumerable !== false ||
      fiberSlotDesc.configurable !== false
    ) {
      Object.defineProperty(globalThis, EFFECT_CURRENT_FIBER_GLOBAL_KEY, {
        value: globalThis[EFFECT_CURRENT_FIBER_GLOBAL_KEY],
        writable: true,
        enumerable: false,
        configurable: false,
      });
    }
    frozen.push(currentFiberLabel);
  } catch (error) {
    failed.push({
      label: currentFiberLabel,
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
    });
  }
  notifyHardeningCompleted();
  return { frozen, failed };
};

const EFFECT_ERROR_BASE_PROTOTYPE_LABELS = new Set([
  "Data.Error.prototype",
  "YieldableError.prototype",
]);

const isEffectPrototypeTamedAndFrozen = (label, target) => {
  if (
    target === null ||
    target === undefined ||
    (typeof target !== "object" && typeof target !== "function") ||
    !Object.isFrozen(target)
  ) {
    return false;
  }
  const requireSetterOnAll = EFFECT_ERROR_BASE_PROTOTYPE_LABELS.has(label);
  if (requireSetterOnAll && findEffectErrorProtoBaselineMismatches(label, target).length > 0) {
    return false;
  }
  for (const key of Object.getOwnPropertyNames(target)) {
    const desc = Object.getOwnPropertyDescriptor(target, key);
    if (desc === undefined || "value" in desc) {
      return false;
    }
    if (requireSetterOnAll) {
      if (!("get" in desc && typeof desc.set === "function")) {
        return false;
      }
    } else if (typeof desc.get !== "function") {
      return false;
    }
  }
  return true;
};

const isEmptyContextMapHardened = () => {
  const emptyCtx = Context.empty();
  if (!Object.isFrozen(emptyCtx) || Object.isExtensible(emptyCtx)) {
    return false;
  }
  if (
    emptyCtx._fiberCache === null ||
    emptyCtx._fiberCache === undefined ||
    typeof emptyCtx._fiberCache !== "object" ||
    !Object.isFrozen(emptyCtx._fiberCache) ||
    Object.isExtensible(emptyCtx._fiberCache)
  ) {
    return false;
  }
  const baseDesc = Object.getOwnPropertyDescriptor(emptyCtx, "base");
  const flatDesc = Object.getOwnPropertyDescriptor(emptyCtx, "_flat");
  if (
    baseDesc === undefined ||
    flatDesc === undefined ||
    !("value" in baseDesc) ||
    !("value" in flatDesc) ||
    baseDesc.writable !== false ||
    baseDesc.configurable !== false ||
    flatDesc.writable !== false ||
    flatDesc.configurable !== false
  ) {
    return false;
  }
  const baseVal = baseDesc.value;
  const flatVal = flatDesc.value;
  const mapUnsafeVal = emptyCtx.mapUnsafe;
  if (
    !isAuthenticCollectionFacade(baseVal) ||
    !isAuthenticCollectionFacade(flatVal) ||
    !isAuthenticCollectionFacade(mapUnsafeVal)
  ) {
    return false;
  }
  if (
    hasRawCollectionInternalSlot(baseVal) ||
    hasRawCollectionInternalSlot(flatVal) ||
    hasRawCollectionInternalSlot(mapUnsafeVal)
  ) {
    return false;
  }
  return baseVal.size === 0 && flatVal.size === 0 && mapUnsafeVal.size === 0;
};

export const findUnhardenedReachableEffectPrototypes = () => {
  const failures = [];
  const checkedProtos = new Set();
  const checkedSingletons = new Set();
  const checkedRawCollections = new Set();
  const emptyCtx = Context.empty();
  const isProtoHardened = (proto) => {
    if (!Object.isFrozen(proto) || Object.isExtensible(proto)) {
      return false;
    }
    for (const key of Reflect.ownKeys(proto)) {
      const desc = Object.getOwnPropertyDescriptor(proto, key);
      if (desc === undefined) {
        continue;
      }
      if (desc.configurable === true || ("value" in desc && desc.writable === true)) {
        return false;
      }
    }
    return true;
  };
  const checkNoMutableRawCollections = (label, val) => {
    if (
      val === null ||
      val === undefined ||
      (typeof val !== "object" && typeof val !== "function")
    ) {
      return;
    }
    if (
      val === globalThis ||
      val === globalThis.console ||
      val === globalThis.process ||
      val === Error ||
      val === METRIC_REGISTRY_DEFAULT_MAP ||
      NATIVE_BUILTIN_STOP_PROTOTYPES.has(val) ||
      EPHEMERAL_PROBE_OBJECTS.has(val) ||
      val[Symbol.toStringTag] === "Module"
    ) {
      return;
    }
    if (checkedRawCollections.has(val)) {
      return;
    }
    checkedRawCollections.add(val);
    if (hasRawCollectionInternalSlot(val)) {
      failures.push({
        label,
        error: `Post-hardening Effect discovery completeness check found mutable raw collection (${label})`,
      });
      return;
    }
    if (isNativeFunction(val)) {
      return;
    }
    for (const key of Reflect.ownKeys(val)) {
      if (
        typeof val === "function" &&
        (key === "length" ||
          key === "name" ||
          key === "arguments" ||
          key === "caller" ||
          key === "prototype")
      ) {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(val, key);
      if (desc === undefined || !("value" in desc)) {
        continue;
      }
      const child = desc.value;
      if (
        child === null ||
        child === undefined ||
        (typeof child !== "object" && typeof child !== "function")
      ) {
        continue;
      }
      const childLabel = `${label}.${typeof key === "symbol" ? String(key) : key}`;
      checkNoMutableRawCollections(childLabel, child);
    }
  };
  const checkSingletonValueGraph = (label, val) => {
    if (
      val === null ||
      val === undefined ||
      (typeof val !== "object" && typeof val !== "function")
    ) {
      return;
    }
    if (
      val === globalThis ||
      val === globalThis.console ||
      val === globalThis.process ||
      val === Error ||
      val === METRIC_REGISTRY_DEFAULT_MAP ||
      NATIVE_BUILTIN_STOP_PROTOTYPES.has(val) ||
      EPHEMERAL_PROBE_OBJECTS.has(val) ||
      val[Symbol.toStringTag] === "Module" ||
      Context.isReference(val)
    ) {
      return;
    }
    if (checkedSingletons.has(val)) {
      return;
    }
    checkedSingletons.add(val);
    checkNoMutableRawCollections(label, val);
    if (hasRawCollectionInternalSlot(val)) {
      return;
    }
    if (!isProtoHardened(val)) {
      failures.push({
        label,
        error: `Post-hardening Effect discovery completeness check found unhardened singleton value (${label}) [singleton.valueGraphExtensible]`,
      });
    }
    if (isNativeFunction(val)) {
      return;
    }
    for (const key of Reflect.ownKeys(val)) {
      if (
        typeof val === "function" &&
        (key === "length" || key === "name" || key === "arguments" || key === "caller")
      ) {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(val, key);
      if (desc === undefined || !("value" in desc)) {
        continue;
      }
      const child = desc.value;
      if (
        child === null ||
        child === undefined ||
        (typeof child !== "object" && typeof child !== "function")
      ) {
        continue;
      }
      const childLabel = `${label}.${typeof key === "symbol" ? String(key) : key}`;
      checkSingletonValueGraph(childLabel, child);
    }
  };
  const checkProtoObject = (label, proto) => {
    if (
      proto === null ||
      proto === undefined ||
      (typeof proto !== "object" && typeof proto !== "function")
    ) {
      return;
    }
    if (NATIVE_BUILTIN_STOP_PROTOTYPES.has(proto) || EPHEMERAL_PROBE_OBJECTS.has(proto)) {
      return;
    }
    if (proto[Symbol.toStringTag] === "Module") {
      return;
    }
    if (checkedProtos.has(proto)) {
      return;
    }
    checkedProtos.add(proto);
    if (!isProtoHardened(proto)) {
      failures.push({
        label,
        error: `Post-hardening Effect discovery completeness check found unhardened reachable prototype (${label})`,
      });
    }
  };
  const walkProtoChain = (label, value) => {
    if (
      value === null ||
      value === undefined ||
      (typeof value !== "object" && typeof value !== "function")
    ) {
      return;
    }
    if (value[Symbol.toStringTag] === "Module") {
      return;
    }
    let cur = Object.getPrototypeOf(value);
    let depth = 0;
    while (cur !== null && !NATIVE_BUILTIN_STOP_PROTOTYPES.has(cur)) {
      if (typeof cur === "object") {
        checkProtoObject(
          depth === 0 ? `${label}.prototype` : `${label}.proto#${String(depth)}`,
          cur,
        );
      }
      cur = Object.getPrototypeOf(cur);
      depth += 1;
    }
  };
  // (1) Independent walk of every own function/object on Effect with non-Exit probes
  const probeSync = Effect.sync(() => 1);
  const probeFail = Effect.map(Effect.fail("e"), (x) => x);
  const probeArgsMatrix = [
    [],
    [probeSync],
    [probeFail],
    [() => probeSync],
    [() => 1],
    [probeSync, (x) => x],
    [probeSync, () => probeSync],
    [probeFail, (e) => e],
    [probeFail, () => probeSync],
    [probeSync, { onFailure: () => probeSync, onSuccess: () => probeSync }],
    [probeSync, { onFailure: () => 0, onSuccess: () => 1 }],
    [probeSync, Effect.void],
    [probeSync, () => Effect.void],
    [probeSync, () => probeSync, () => Effect.void],
    [probeSync, Layer.empty],
    [Context.empty()],
    [probeSync, __HardenServiceProbe, {}],
    [probeSync, "s", { captureStackTrace: false }],
    [Duration.millis(1)],
    [__HardenServiceProbe],
    [0],
    [() => Promise.resolve(1)],
    [{ while: () => false, body: () => Effect.void, step: () => {} }],
  ];

  for (const [key, value] of Object.entries(Effect)) {
    if (EFFECT_RUNNER_SKIP_RE.test(key)) {
      continue;
    }
    if (value === null || value === undefined) {
      continue;
    }
    if (typeof value === "object") {
      walkProtoChain(`Effect.${key}`, value);
      continue;
    }
    if (typeof value !== "function") {
      continue;
    }
    for (const args of probeArgsMatrix) {
      let result;
      try {
        result = value(...args);
      } catch {
        continue;
      }
      silenceThenable(result);
      if (result !== null && result !== undefined && typeof result === "object") {
        walkProtoChain(`Effect.${key}`, result);
      } else if (typeof result === "function") {
        for (const curriedArg of [probeSync, probeFail]) {
          let curriedResult;
          try {
            curriedResult = result(curriedArg);
          } catch {
            continue;
          }
          silenceThenable(curriedResult);
          if (
            curriedResult !== null &&
            curriedResult !== undefined &&
            typeof curriedResult === "object"
          ) {
            walkProtoChain(`Effect.${key}(curried)`, curriedResult);
          }
        }
      }
    }
  }

  // (2) Independent walk of ALL EffectPkg module namespaces (superset of allowlisted src/ namespaces)
  const collectedTargetSet = new Set(collectEffectHardeningTargets().map((t) => t.target));
  const checkZeroArgSingletonFactory = (label, memberKey, fn) => {
    if (
      typeof fn !== "function" ||
      fn.length !== 0 ||
      EFFECT_RUNNER_SKIP_RE.test(memberKey) ||
      isEsClassConstructor(fn)
    ) {
      return;
    }
    let a;
    let b;
    try {
      a = fn();
      b = fn();
    } catch {
      return;
    }
    silenceThenable(a);
    silenceThenable(b);
    if (
      a !== null &&
      a !== undefined &&
      (typeof a === "object" || typeof a === "function") &&
      Object.is(a, b) &&
      typeof a.then !== "function"
    ) {
      checkSingletonValueGraph(`${label}()`, a);
      if (
        a !== globalThis &&
        a !== globalThis.console &&
        a !== globalThis.process &&
        a !== Error &&
        a !== METRIC_REGISTRY_DEFAULT_MAP &&
        !NATIVE_BUILTIN_STOP_PROTOTYPES.has(a) &&
        !EPHEMERAL_PROBE_OBJECTS.has(a) &&
        a[Symbol.toStringTag] !== "Module" &&
        !Context.isReference(a) &&
        !hasRawCollectionInternalSlot(a) &&
        !collectedTargetSet.has(a)
      ) {
        failures.push({
          label: `${label}()`,
          error: `Post-hardening Effect discovery completeness check found zero-arity singleton missing from collectEffectHardeningTargets (${label}())`,
        });
      }
    }
  };

  for (const [topKey, topValue] of Object.entries(EffectPkg)) {
    if (topValue === null || topValue === undefined) {
      continue;
    }
    if (typeof topValue === "function") {
      checkZeroArgSingletonFactory(topKey, topKey, topValue);
      if (!Context.isReference(topValue)) {
        checkSingletonValueGraph(topKey, topValue);
      }
    } else if (typeof topValue === "object" && topValue[Symbol.toStringTag] !== "Module") {
      checkSingletonValueGraph(topKey, topValue);
    }
  }

  const discoveryNamespaces = DISCOVERY_EFFECT_NAMESPACE_NAMES.map((name) => [
    name,
    EffectPkg[name],
  ]);

  for (const [nsName, ns] of discoveryNamespaces) {
    if (ns === null || ns === undefined || typeof ns !== "object") {
      continue;
    }
    for (const [memberKey, memberValue] of Object.entries(ns)) {
      if (memberValue === null || memberValue === undefined) {
        continue;
      }
      if (typeof memberValue === "function") {
        checkZeroArgSingletonFactory(`${nsName}.${memberKey}`, memberKey, memberValue);
        if (
          "prototype" in memberValue &&
          memberValue.prototype !== null &&
          typeof memberValue.prototype === "object"
        ) {
          const proto = memberValue.prototype;
          const parent = Object.getPrototypeOf(proto);
          const ownNames = Object.getOwnPropertyNames(proto).filter((k) => k !== "constructor");
          const ownSyms = Object.getOwnPropertySymbols(proto);
          const isClassCtor = isEsClassConstructor(memberValue);
          if (
            isClassCtor ||
            ownNames.length > 0 ||
            ownSyms.length > 0 ||
            (parent !== null && parent !== Object.prototype)
          ) {
            checkProtoObject(`${nsName}.${memberKey}.prototype`, proto);
            walkProtoChain(`${nsName}.${memberKey}.prototype`, proto);
            if (!Context.isReference(memberValue)) {
              checkProtoObject(`${nsName}.${memberKey}`, memberValue);
              let superCtor = Object.getPrototypeOf(memberValue);
              let superDepth = 0;
              while (
                typeof superCtor === "function" &&
                !NATIVE_BUILTIN_STOP_PROTOTYPES.has(superCtor) &&
                superCtor !== Function.prototype &&
                !isNativeFunction(superCtor) &&
                !Context.isReference(superCtor)
              ) {
                checkProtoObject(
                  superDepth === 0
                    ? `${nsName}.${memberKey}.ctorSuper`
                    : `${nsName}.${memberKey}.ctorSuper#${String(superDepth)}`,
                  superCtor,
                );
                superCtor = Object.getPrototypeOf(superCtor);
                superDepth += 1;
              }
            }
          }
        }
        if (!Context.isReference(memberValue)) {
          checkSingletonValueGraph(`${nsName}.${memberKey}`, memberValue);
        }
      } else if (typeof memberValue === "object" && memberValue[Symbol.toStringTag] !== "Module") {
        if (
          memberKey === "Prototype" ||
          memberKey.endsWith("Proto") ||
          memberKey.endsWith("Prototype")
        ) {
          checkProtoObject(`${nsName}.${memberKey}`, memberValue);
        }
        walkProtoChain(`${nsName}.${memberKey}`, memberValue);
        checkSingletonValueGraph(`${nsName}.${memberKey}`, memberValue);
      }
    }
  }

  // Representative pure synchronous factory outputs across probed namespaces (zero Effect runs)
  const sampleDiscoveryExternalSpan = Tracer.externalSpan({
    spanId: "0000000000000002",
    traceId: "00000000000000000000000000000002",
  });
  const factorySamples = [
    ["Config.Boolean", () => Config.Boolean("K")],
    ["Config.succeed", () => Config.succeed(1)],
    ["ConfigProvider.fromEnvRecord", () => ConfigProvider.fromEnvRecord({})],
    ["Metric.counter", () => Metric.counter("m")],
    ["Metric.frequency", () => Metric.frequency("m")],
    ["Metric.gauge", () => Metric.gauge("m")],
    [
      "Metric.histogram",
      () =>
        Metric.histogram("m", {
          boundaries: Metric.linearBoundaries({ start: 0, width: 1, count: 2 }),
        }),
    ],
    [
      "Metric.summary",
      () => Metric.summary("m", { maxAge: Duration.minutes(1), maxSize: 4, quantiles: [0.5] }),
    ],
    ["Metric.mapInput", () => Metric.mapInput(Metric.counter("m2"), (n) => n)],
    ["DateTime.nowUnsafe", () => DateTime.nowUnsafe()],
    ["DateTime.makeZonedUnsafe", () => DateTime.makeZonedUnsafe(0)],
    ["DateTime.zoneMakeNamedUnsafe", () => DateTime.zoneMakeNamedUnsafe("UTC")],
    ["DateTime.zoneMakeOffset", () => DateTime.zoneMakeOffset(0)],
    ["Semaphore.makeUnsafe", () => Semaphore.makeUnsafe(1)],
    ["PartitionedSemaphore.makeUnsafe", () => PartitionedSemaphore.makeUnsafe({ permits: 1 })],
    ["Latch.makeUnsafe", () => Latch.makeUnsafe()],
    ["PubSub.makeAtomicBounded(1)", () => PubSub.makeAtomicBounded(1)],
    ["PubSub.makeAtomicBounded(2)", () => PubSub.makeAtomicBounded(2)],
    ["PubSub.makeAtomicBounded(3)", () => PubSub.makeAtomicBounded(3)],
    ["PubSub.makeAtomicUnbounded", () => PubSub.makeAtomicUnbounded()],
    ["Optic.id", () => Optic.id()],
    ["Optic.key", () => Optic.id().key("a")],
    ["Optic.some", () => Optic.some()],
    ["Optic.fromChecks", () => Optic.fromChecks()],
    ["Newtype.makeIso", () => Newtype.makeIso()],
    ["Match.value", () => Match.value(1)],
    ["Match.type", () => Match.type()],
    ["Layer.makeMemoMapUnsafe", () => Layer.makeMemoMapUnsafe()],
    ["Logger.make", () => Logger.make(() => {})],
    ["Tracer.make", () => Tracer.make({ span: () => sampleDiscoveryExternalSpan })],
    ["Tracer.externalSpan", () => sampleDiscoveryExternalSpan],
    ["Sink.drain", () => Sink.drain],
    ["Arbitrary.Constant", () => Arbitrary.Constant(1)],
    ["ExecutionPlan.make", () => ExecutionPlan.make({ provide: Effect.void })],
    ["Glob.make", () => Glob.make("*.ts")],
    ["String.linesWithSeparators", () => EffString.linesWithSeparators("a\nb")],
    ["Cron.sequence", () => Cron.sequence(Cron.parseUnsafe("0 * * * *"), new Date(0))],
    ["Graph.bfs", () => Graph.bfs(Graph.directed())],
    ["Channel.empty", () => Channel.empty],
    ["TxChunk.makeUnsafe", () => TxChunk.makeUnsafe([1])],
    ["TxRef.makeUnsafe", () => TxRef.makeUnsafe(0)],
    ["HashMap.empty", () => HashMap.empty()],
    ["HashMap.make", () => HashMap.make(["a", 1])],
    ["HashMap.make2", () => HashMap.make(["a", 1], ["b", 2])],
    [
      "HashMap.collision",
      () => HashMap.make([__hardenHashMapColKey1, 1], [__hardenHashMapColKey2, 2]),
    ],
    [
      "HashMap.arrayNode",
      () =>
        HashMap.fromIterable(
          Array.from({ length: 40 }, (_, i) => [`k_${String(i)}_${String(i * 37)}`, i]),
        ),
    ],
    ["HashMap.iterator", () => HashMap.make(["a", 1])[Symbol.iterator]()],
    ["HashSet.make", () => HashSet.make(1, 2)],
    ["HashSet.iterator", () => HashSet.make(1)[Symbol.iterator]()],
    ["Trie.make", () => Trie.make(["", 0], ["b", 1], ["a", 2], ["c", 3], ["ba", 4])],
    [
      "Trie.iterator",
      () => Trie.make(["", 0], ["b", 1], ["a", 2], ["c", 3], ["ba", 4])[Symbol.iterator](),
    ],
    ["MutableHashMap.make", () => MutableHashMap.make(["a", 1], ["b", 2])],
    ["MutableHashMap.iterator", () => MutableHashMap.make(["a", 1], ["b", 2])[Symbol.iterator]()],
  ];

  for (const [label, factory] of factorySamples) {
    let instance;
    try {
      instance = factory();
    } catch {
      continue;
    }
    walkProtoChain(label, instance);
    if (
      instance !== null &&
      typeof instance === "object" &&
      "node" in instance &&
      instance.node !== null &&
      typeof instance.node === "object"
    ) {
      if (Array.isArray(instance.node)) {
        for (let i = 0; i < instance.node.length; i += 1) {
          walkProtoChain(`${label}.node.${String(i)}`, instance.node[i]);
        }
      } else {
        walkProtoChain(`${label}.node`, instance.node);
      }
    }
    if (
      instance !== null &&
      typeof instance === "object" &&
      "pubsub" in instance &&
      instance.pubsub !== null &&
      typeof instance.pubsub === "object"
    ) {
      walkProtoChain(`${label}.pubsub`, instance.pubsub);
    }
    if (
      instance !== null &&
      typeof instance === "object" &&
      "strategy" in instance &&
      instance.strategy !== null &&
      typeof instance.strategy === "object"
    ) {
      walkProtoChain(`${label}.strategy`, instance.strategy);
    }
    if (
      instance !== null &&
      typeof instance === "object" &&
      "_root" in instance &&
      instance._root !== null &&
      typeof instance._root === "object"
    ) {
      walkProtoChain(`${label}._root`, instance._root);
    }
  }

  checkSingletonValueGraph("HashMap.empty()._root", HashMap.empty()._root);
  checkNoMutableRawCollections("Context.empty()", emptyCtx);
  if (
    !isEmptyContextMapHardened() ||
    emptyCtx.mapUnsafe.size !== 0 ||
    hasRawCollectionInternalSlot(emptyCtx.base) ||
    hasRawCollectionInternalSlot(emptyCtx._flat)
  ) {
    failures.push({
      label: "Context.empty().mapUnsafe",
      error:
        "Post-hardening Effect discovery completeness check found unhardened singleton value (Context.empty().mapUnsafe is not an empty read-only facade)",
    });
  }

  checkProtoObject("Effectable.Class.prototype", Effectable.Class.prototype);
  checkProtoObject(
    "Effectable.Class.prototype.super",
    Object.getPrototypeOf(Effectable.Class.prototype),
  );
  if (!Object.isFrozen(Effectable.Prototype)) {
    failures.push({
      label: "Effectable.Prototype",
      error:
        "Post-hardening Effect discovery completeness check found unhardened reachable prototype (Effectable.Prototype)",
    });
  }

  for (const dup of findDuplicateContextKeys()) {
    failures.push({
      label: `Context.key[${dup.key}]`,
      error: formatContextRefVerificationError(
        `Duplicate Context key '${dup.key}' shared across ${dup.labels.join(", ")}`,
      ),
    });
  }

  for (const [refLabel, ref] of collectEffectContextReferences()) {
    if (!isContextReferenceHardened(ref)) {
      failures.push({
        label: refLabel,
        error: `Post-hardening Effect discovery completeness check found unhardened Context.Reference (${refLabel}) ${CONTEXT_REF_UPGRADE_GUIDANCE}`,
      });
    }
    const cacheDesc = Object.getOwnPropertyDescriptor(ref, "~effect/Context/defaultValue");
    const hasRegisteredCliHook =
      cacheDesc !== undefined &&
      typeof cacheDesc.get === "function" &&
      cacheDesc.set === undefined &&
      isRegisteredCliContainmentGetter(ref, "~effect/Context/defaultValue", cacheDesc.get);
    const defaultVal = hasRegisteredCliHook
      ? getCliContainmentFallback(ref)?.cachedValue
      : cacheDesc !== undefined && "value" in cacheDesc
        ? cacheDesc.value
        : undefined;
    if (defaultVal !== undefined && defaultVal !== null) {
      checkNoMutableRawCollections(`${refLabel}.defaultValue`, defaultVal);
      if (
        defaultVal !== globalThis.console &&
        defaultVal !== METRIC_REGISTRY_DEFAULT_MAP &&
        !isAuthenticCollectionFacade(defaultVal) &&
        (typeof defaultVal === "object" || typeof defaultVal === "function")
      ) {
        walkProtoChain(`${refLabel}.defaultValue`, defaultVal);
        checkSingletonValueGraph(`${refLabel}.defaultValue`, defaultVal);
      }
    }
  }

  for (const [label, containmentTarget] of [
    ["CONTAINED_CONFIG_PROVIDER", CONTAINED_CONFIG_PROVIDER],
    ["CONTAINED_LOGGER_LAYER", CONTAINED_LOGGER_LAYER],
    ["CLI_CONTAINMENT_LAYER", CLI_CONTAINMENT_LAYER],
    ["silentConsole", silentConsole],
  ]) {
    walkProtoChain(label, containmentTarget);
    checkSingletonValueGraph(label, containmentTarget);
  }

  return failures;
};

export const inspectEffectFreezeStatus = (extraTargets = []) => {
  const frozenStatus = {};
  const emptyCtx = Context.empty();
  for (const { label, target, kind } of collectEffectHardeningTargets()) {
    frozenStatus[label] =
      target === emptyCtx
        ? isEmptyContextMapHardened()
        : kind === "tamed-proto"
          ? isEffectPrototypeTamedAndFrozen(label, target)
          : kind === "context-ref"
            ? isContextReferenceHardened(target)
            : Object.isFrozen(target);
  }
  const fiberSlotDesc = Object.getOwnPropertyDescriptor(
    globalThis,
    EFFECT_CURRENT_FIBER_GLOBAL_KEY,
  );
  frozenStatus[`globalThis["${EFFECT_CURRENT_FIBER_GLOBAL_KEY}"]`] =
    fiberSlotDesc !== undefined &&
    "value" in fiberSlotDesc &&
    fiberSlotDesc.writable === true &&
    fiberSlotDesc.enumerable === false &&
    fiberSlotDesc.configurable === false;
  if (Array.isArray(extraTargets)) {
    for (const entry of extraTargets) {
      if (Array.isArray(entry) && entry.length >= 2) {
        const label = String(entry[0]);
        const target = entry[1];
        frozenStatus[label] = isEffectPrototypeTamedAndFrozen(label, target);
      }
    }
  }
  return frozenStatus;
};

const findUnhardenedReachableZodTargets = () => {
  const failures = [];
  const checked = new Set();
  const isObjectHardened = (obj) => {
    if (!Object.isFrozen(obj) || Object.isExtensible(obj)) {
      return false;
    }
    for (const key of Reflect.ownKeys(obj)) {
      const desc = Object.getOwnPropertyDescriptor(obj, key);
      if (desc === undefined) {
        continue;
      }
      if (desc.configurable === true || ("value" in desc && desc.writable === true)) {
        return false;
      }
    }
    return true;
  };
  const walk = (label, val) => {
    if (
      val === null ||
      val === undefined ||
      (typeof val !== "object" && typeof val !== "function")
    ) {
      return;
    }
    if (
      val === globalThis ||
      val === globalThis.console ||
      val === globalThis.process ||
      val === Error ||
      NATIVE_BUILTIN_STOP_PROTOTYPES.has(val) ||
      EPHEMERAL_PROBE_OBJECTS.has(val)
    ) {
      return;
    }
    if (checked.has(val)) {
      return;
    }
    checked.add(val);
    if (val instanceof RegExp) {
      if (Object.isExtensible(val)) {
        failures.push({
          label,
          error: `Post-hardening Zod discovery completeness check found extensible RegExp (${label})`,
        });
      }
      return;
    }
    if (val[Symbol.toStringTag] === "Module") {
      if (Object.isExtensible(val)) {
        failures.push({
          label,
          error: `Post-hardening Zod discovery completeness check found extensible module namespace (${label})`,
        });
      }
      for (const [k, v] of Object.entries(val)) {
        walk(`${label}.${k}`, v);
      }
      return;
    }
    if (hasRawCollectionInternalSlot(val)) {
      if (!isSealedRawSet(val)) {
        failures.push({
          label,
          error: `Post-hardening Zod discovery completeness check found unsealed mutable raw collection (${label})`,
        });
      }
      return;
    }
    if (!isObjectHardened(val)) {
      failures.push({
        label,
        error: `Post-hardening Zod discovery completeness check found unhardened Zod value (${label})`,
      });
    }
    const proto = Object.getPrototypeOf(val);
    if (
      proto !== null &&
      !NATIVE_BUILTIN_STOP_PROTOTYPES.has(proto) &&
      !EPHEMERAL_PROBE_OBJECTS.has(proto)
    ) {
      walk(`${label}.prototype`, proto);
    }
    if (isNativeFunction(val)) {
      return;
    }
    for (const key of Reflect.ownKeys(val)) {
      if (
        typeof val === "function" &&
        (key === "length" || key === "name" || key === "arguments" || key === "caller")
      ) {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(val, key);
      if (desc === undefined || !("value" in desc)) {
        continue;
      }
      const child = desc.value;
      if (
        child === null ||
        child === undefined ||
        (typeof child !== "object" && typeof child !== "function")
      ) {
        continue;
      }
      const childLabel = `${label}.${typeof key === "symbol" ? String(key) : key}`;
      walk(childLabel, child);
    }
  };
  try {
    walk("zod.config", z.config());
  } catch (error) {
    failures.push({
      label: "zod.config",
      error: `Post-hardening Zod discovery completeness check failed reading z.config(): ${error instanceof Error ? error.message : String(error)}`,
    });
  }
  walk("zod", z);
  if (z.core !== null && z.core !== undefined && typeof z.core === "object") {
    walk("zod.core", z.core);
  }
  return failures;
};

export const inspectZodFreezeStatus = (extraTargets = []) => {
  const frozenStatus = {};
  try {
    const cfg = z.config();
    frozenStatus["zod.config"] = Object.isFrozen(cfg);
    const memoizer = cfg?.memoizer;
    frozenStatus["zod.config.memoizer"] =
      memoizer !== null &&
      memoizer !== undefined &&
      typeof memoizer === "object" &&
      Object.isFrozen(memoizer);
    for (const fnKey of ["alloc", "guard", "attach"]) {
      const fn = memoizer?.[fnKey];
      frozenStatus[`zod.config.memoizer.${fnKey}`] =
        typeof fn === "function" && Object.isFrozen(fn);
    }
  } catch {
    frozenStatus["zod.config"] = false;
    frozenStatus["zod.config.memoizer"] = false;
    frozenStatus["zod.config.memoizer.alloc"] = false;
    frozenStatus["zod.config.memoizer.guard"] = false;
    frozenStatus["zod.config.memoizer.attach"] = false;
  }
  frozenStatus["Set.prototype.guardedMutators"] =
    Set.prototype.add === guardedSetAdd &&
    Set.prototype.delete === guardedSetDelete &&
    Set.prototype.clear === guardedSetClear &&
    Object.isFrozen(Set.prototype);
  frozenStatus["zod.core.util.primitiveTypes"] =
    isSealedRawSet(z.core?.util?.primitiveTypes) &&
    hasExactRawSetContents(z.core?.util?.primitiveTypes, ZOD_PRIMITIVE_TYPES_BASELINE);
  frozenStatus["zod.core.util.propertyKeyTypes"] =
    isSealedRawSet(z.core?.util?.propertyKeyTypes) &&
    hasExactRawSetContents(z.core?.util?.propertyKeyTypes, ZOD_PROPERTY_KEY_TYPES_BASELINE);
  frozenStatus["zod.core.util.allowsEval"] =
    z.core?.util?.allowsEval !== null &&
    z.core?.util?.allowsEval !== undefined &&
    typeof z.core.util.allowsEval === "object" &&
    Object.isFrozen(z.core.util.allowsEval);
  const cfgDesc = Object.getOwnPropertyDescriptor(globalThis, "__zod_globalConfig");
  frozenStatus["globalThis.__zod_globalConfig"] =
    cfgDesc !== undefined && cfgDesc.writable === false && cfgDesc.configurable === false;
  const regProto =
    z.globalRegistry !== null && z.globalRegistry !== undefined
      ? Object.getPrototypeOf(z.globalRegistry)
      : null;
  frozenStatus["zod.globalRegistry.shallowFrozen"] =
    Object.isFrozen(z.globalRegistry) &&
    (regProto === null || regProto === Object.prototype || Object.isFrozen(regProto));
  frozenStatus["zod.globalRegistry.mutatorsNeutered"] = ["add", "remove", "clear"].every(
    (method) => {
      const desc = Object.getOwnPropertyDescriptor(z.globalRegistry, method);
      return (
        desc !== undefined &&
        desc.value === NEUTERED_REGISTRY_MUTATORS[method] &&
        desc.writable === false &&
        desc.configurable === false
      );
    },
  );
  const regMapDesc = Object.getOwnPropertyDescriptor(z.globalRegistry, "_map");
  frozenStatus["zod.globalRegistry._map"] =
    regMapDesc !== undefined &&
    "value" in regMapDesc &&
    regMapDesc.writable === false &&
    regMapDesc.configurable === false &&
    isAuthenticCollectionFacade(regMapDesc.value) &&
    !hasRawCollectionInternalSlot(regMapDesc.value) &&
    Object.isFrozen(regMapDesc.value);
  const regIdMapDesc = Object.getOwnPropertyDescriptor(z.globalRegistry, "_idmap");
  frozenStatus["zod.globalRegistry._idmap"] =
    regIdMapDesc !== undefined &&
    "value" in regIdMapDesc &&
    regIdMapDesc.writable === false &&
    regIdMapDesc.configurable === false &&
    isAuthenticCollectionFacade(regIdMapDesc.value) &&
    !hasRawCollectionInternalSlot(regIdMapDesc.value) &&
    Object.isFrozen(regIdMapDesc.value);
  if (z.regexes !== null && z.regexes !== undefined && typeof z.regexes === "object") {
    frozenStatus["zod.regexes"] =
      z.regexes[Symbol.toStringTag] === "Module"
        ? !Object.isExtensible(z.regexes)
        : Object.isFrozen(z.regexes);
    const compileRemoved = !("compile" in RegExp.prototype);
    for (const [key, value] of Object.entries(z.regexes)) {
      if (typeof value === "function") {
        frozenStatus[`zod.regexes.${key}`] = Object.isFrozen(value);
      } else if (value instanceof RegExp) {
        frozenStatus[`zod.regexes.${key}.nonExtensible`] =
          !Object.isExtensible(value) && compileRemoved;
      } else if (value !== null && typeof value === "object") {
        frozenStatus[`zod.regexes.${key}`] = Object.isFrozen(value);
      }
    }
  }
  for (const { label, target } of collectZodHardeningTargets()) {
    frozenStatus[label] = Object.isFrozen(target);
  }
  if (Array.isArray(extraTargets)) {
    for (const entry of extraTargets) {
      if (Array.isArray(entry) && entry.length >= 2) {
        frozenStatus[String(entry[0])] = Object.isFrozen(entry[1]);
      }
    }
  }
  return frozenStatus;
};

export const hardenRuntime = (options = {}) => {
  const unlockedGlobals = validateUnlockedGlobals(options?.unlockedGlobals);
  const throwOnFailure = options?.throwOnFailure ?? true;
  const requireCodegenFlag = options?.requireCodegenFlag ?? true;
  if (throwOnFailure && requireCodegenFlag && !isEvalBlockedByBehavior()) {
    throw formatHardenFailureError({
      label: "process.codegenFlag",
      error: "--disallow-code-generation-from-strings is not active (EvalError guard inactive)",
    });
  }
  notifyHardeningStarted();
  const effectVersionFailure = checkEffectVersionSupport();
  const intrinsicReport = hardenIntrinsics({
    ...options,
    unlockedGlobals,
    throwOnFailure: false,
    requireCodegenFlag,
  });
  let effectReport = { frozen: [], failed: [] };
  if (effectVersionFailure !== null) {
    try {
      effectReport = hardenEffectPrimitives();
    } catch {
      // Defense-in-depth prototype freezing when installed Effect is outside SUPPORTED_EFFECT_RANGE
    }
  } else {
    effectReport = hardenEffectPrimitives();
  }
  const zodReport = hardenZodGlobals({ unlockedGlobals });
  const duplicateFailures = checkEffectDuplicateInstances();
  const frozen = [...intrinsicReport.frozen, ...effectReport.frozen, ...zodReport.frozen];
  const failed = [
    ...(effectVersionFailure !== null ? [effectVersionFailure] : []),
    ...duplicateFailures,
    ...intrinsicReport.failed,
    ...(effectVersionFailure === null ? effectReport.failed : []),
    ...zodReport.failed,
  ];
  const hasReportedFailure = (label) =>
    failed.some((entry) => entry.label === label || entry.label.startsWith(`${label}.`));
  if (effectVersionFailure === null) {
    const effectStatus = inspectEffectFreezeStatus(options?.extraEffectTargets);
    for (const [label, ok] of Object.entries(effectStatus)) {
      if (ok !== true && !hasReportedFailure(label)) {
        failed.push({
          label,
          error: "Post-hardening Effect freeze inventory check returned false",
        });
      }
    }
  }
  const zodStatus = inspectZodFreezeStatus(options?.extraZodTargets);
  for (const [label, ok] of Object.entries(zodStatus)) {
    if (ok !== true && !hasReportedFailure(label)) {
      failed.push({
        label,
        error: "Post-hardening Zod freeze inventory check returned false",
      });
    }
  }
  for (const zodDiscoveryFailure of findUnhardenedReachableZodTargets()) {
    if (!hasReportedFailure(zodDiscoveryFailure.label)) {
      failed.push(zodDiscoveryFailure);
    }
  }
  if (effectVersionFailure === null) {
    for (const discoveryFailure of findUnhardenedReachableEffectPrototypes()) {
      if (!hasReportedFailure(discoveryFailure.label)) {
        failed.push(discoveryFailure);
      }
    }
  }
  hardeningCompleted = true;
  loadedModuleFileUrls.clear();
  loadedModuleFileUrlsOverflowed = false;
  dirToEffectPkgMetaCache.clear();
  notifyHardeningCompleted();
  if (throwOnFailure && failed.length > 0) {
    throw formatHardenFailureError(failed[0]);
  }
  return {
    frozen,
    skipped: [...intrinsicReport.skipped],
    sealedRegexes: [...zodReport.sealedRegexes],
    unlockedGlobals,
    failed,
  };
};
