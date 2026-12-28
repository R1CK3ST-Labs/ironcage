import path from "node:path";
import ts from "typescript";
import {
  ALLOWED_SRC_EFFECT_IMPORTS,
  EXPLICIT_INTRINSIC_NAMES,
  LOCKED_HOST_GLOBAL_NAMES,
  REGEXP_LEGACY_STATICS,
  UNLOCKED_GLOBAL_BINDING_ALLOWLIST,
} from "./fence-constants.mjs";

/**
 * Shared fence policy. eslint.config.mjs applies it, and the verifier
 * requires the loaded config to still contain it.
 */

const deepFreeze = (value, seen = new Set()) => {
  if (value === null || typeof value !== "object" || seen.has(value)) {
    return value;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item, seen);
    }
  } else {
    for (const key of Reflect.ownKeys(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc !== undefined && "value" in desc) {
        deepFreeze(desc.value, seen);
      }
    }
  }
  return Object.freeze(value);
};

const frozenSetMutator = () => {
  throw new TypeError("Cannot mutate frozen policy Set");
};

const freezeReadonlySet = (set) => {
  for (const method of ["add", "delete", "clear"]) {
    Object.defineProperty(set, method, {
      value: frozenSetMutator,
      writable: false,
      enumerable: false,
      configurable: false,
    });
  }
  return Object.freeze(set);
};

export const BUILTIN_HOST_GLOBAL_NAMES = deepFreeze(
  [...new Set([...LOCKED_HOST_GLOBAL_NAMES, ...UNLOCKED_GLOBAL_BINDING_ALLOWLIST])].sort(
    (left, right) => (left < right ? -1 : left > right ? 1 : 0),
  ),
);

export const BUILTIN_GLOBAL_NAMES = freezeReadonlySet(
  new Set([
    ...EXPLICIT_INTRINSIC_NAMES,
    ...BUILTIN_HOST_GLOBAL_NAMES,
  ]),
);

export const TS_TYPE_FLAGS = deepFreeze({
  Undefined: 4,
  Null: 8,
  String: 32,
  Number: 64,
  ESSymbol: 512,
  StringLiteral: 1024,
  NumberLiteral: 2048,
  UniqueESSymbol: 16384,
  Never: 262144,
});

export const TS_INDEX_KIND_NUMBER = 1;

export const TS_SYMBOL_FLAGS = deepFreeze({
  EnumMember: 8,
  RegularEnum: 256,
  ConstEnum: 128,
  Alias: 2097152,
});

export const REQUIRED_HOST_ROOTS = deepFreeze([
  "async_hooks",
  "child_process",
  "cluster",
  "console",
  "dgram",
  "diagnostics_channel",
  "dns",
  "fs",
  "http",
  "http2",
  "https",
  "inspector",
  "module",
  "net",
  "os",
  "process",
  "readline",
  "repl",
  "sqlite",
  "tls",
  "trace_events",
  "tty",
  "v8",
  "vm",
  "wasi",
  "worker_threads",
]);

export const hostImportGroups = deepFreeze(
  REQUIRED_HOST_ROOTS.flatMap((name) => [
    name,
    `${name}/*`,
    `node:${name}`,
    `node:${name}/*`,
  ]),
);

export const extraHostSpecifiers = deepFreeze([
  "fs/promises",
  "node:fs/promises",
  "dns/promises",
  "node:dns/promises",
  "readline/promises",
  "node:readline/promises",
]);

export const requiredHostImportSpecs = deepFreeze([
  ...REQUIRED_HOST_ROOTS.flatMap((name) => [name, `node:${name}`]),
  ...extraHostSpecifiers,
]);

export const NODE_BUILTIN_DEFAULT_DENY = deepFreeze(["node:*", "node:*/*"]);

export const ALLOWED_CAPABILITY_HOST_MODULES = deepFreeze([
  "node:dns",
  "node:http",
  "node:https",
  "node:net",
]);

export const SECRET_EXEC_ONLY_HOST_MODULES = deepFreeze(["node:child_process"]);

export const ALLOWED_SRC_PACKAGES = deepFreeze(["effect", "zod"]);

export const ALLOWED_SRC_PACKAGE_IMPORTS = deepFreeze({
  effect: [...ALLOWED_SRC_EFFECT_IMPORTS],
  zod: ["z"],
});

export const FORBIDDEN_EFFECT_IMPORTS = deepFreeze([
  "cast",
  "Function",
  "Predicate",
  "Config",
  "ConfigProvider",
  "Console",
  "Logger",
  "FileSystem",
  "Path",
  "Terminal",
  "Stdio",
  "Glob",
]);

export const BANNED_ZOD_NAMED_IMPORTS = deepFreeze([
  "custom",
  "instanceof",
  "function",
  "config",
  "globalRegistry",
  "core",
  "regexes",
  "locales",
]);

export const isAllowedSrcPackageSpecifier = (
  spec,
  allowedPackages = ALLOWED_SRC_PACKAGES,
) => {
  if (
    typeof spec !== "string" ||
    spec.length === 0 ||
    spec.includes("..") ||
    spec.includes("//") ||
    spec.includes("/./") ||
    spec.includes("\\")
  ) {
    return false;
  }
  return allowedPackages.includes(spec);
};

export const CAPABILITY_RUNNER_RESTRICTIONS = deepFreeze([
  {
    modulePath: "src/capabilities/secret-exec",
    regex: "(^|/)capabilities/secret-exec(\\.[cm]?[jt]sx?)?$",
    importNames: ["executeSecretCommand", "runSecretProcess", "makeSecretExecLive", "childEnvironment"],
    auditedFacadeExports: [],
    message:
      "Raw SecretExec runners are wired only by scripts/ironcage.mjs. Depend on the SecretExec service instead.",
  },
  {
    modulePath: "src/capabilities/llm-http",
    regex: "(^|/)capabilities/llm-http(\\.[cm]?[jt]sx?)?$",
    importNames: ["executeHttps", "HttpTransportLive", "resolvePinnedAddress", "makePinnedLookup"],
    auditedFacadeExports: ["executeAuthorizedHttp"],
    message: "Use executeAuthorizedHttp or the HttpTransport service.",
  },
  {
    modulePath: "src/capabilities/reachability",
    regex: "(^|/)capabilities/reachability(\\.[cm]?[jt]sx?)?$",
    importNames: ["probeHttps", "ReachabilityLive"],
    auditedFacadeExports: [],
    message:
      "Depend on the Reachability service; scripts/ironcage.mjs wires the live layer.",
  },
  {
    modulePath: "src/review/llm-provider",
    regex: "(^|/)llm-provider(\\.[cm]?[jt]sx?)?$",
    importNames: ["makeReviewLayer"],
    auditedFacadeExports: ["completeReview"],
    message:
      "makeReviewLayer wires live HttpTransportLive; depend on ReviewProvider instead.",
  },
  {
    modulePath: "src/decision/provider",
    regex: "(^|/)provider(\\.[cm]?[jt]sx?)?$",
    importNames: ["makeDecisionLayer"],
    auditedFacadeExports: ["executeDecision"],
    message:
      "makeDecisionLayer wires live HttpTransportLive; depend on DecisionProvider instead.",
  },
]);

export const HTTP_TRANSPORT_WIRING_FILES = deepFreeze([
  "src/decision/provider.ts",
  "src/review/llm-provider.ts",
]);

export const AUDITED_TYPE_GUARD_FILES = deepFreeze(["src/shared/type-guards.ts"]);

export const AUDITED_TEST_HARNESS_FILES = deepFreeze(["tests/review/cli-harness.mjs"]);

export const AGENT_GLOBAL_NAMES = deepFreeze([
  "console",
  "eval",
  "EventSource",
  "fetch",
  "Function",
  "global",
  "globalThis",
  "process",
  "Reflect",
  "self",
  "WebSocket",
  "window",
  "XMLHttpRequest",
]);

export const SYNTAX_DYNAMIC_IMPORT = "ImportExpression";
export const SYNTAX_TRY = "TryStatement";
export const SYNTAX_REQUIRE = "CallExpression[callee.name='require']";
export const SYNTAX_GLOBAL_MEMBER =
  "MemberExpression[object.name=/^(globalThis|global|window|self)$/]";
export const SYNTAX_GLOBAL_COMPUTED =
  "MemberExpression[computed=true][object.name=/^(window|global|globalThis|self|process)$/]";

export const SYNTAX_CONSTRUCTOR_MEMBER =
  "MemberExpression[computed=false][property.name='constructor']";
export const SYNTAX_CONSTRUCTOR_COMPUTED =
  "MemberExpression[computed=true][property.value='constructor']";
export const SYNTAX_CONSTRUCTOR_TEMPLATE =
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked='constructor']";
export const SYNTAX_CONSTRUCTOR_DESTRUCTURE =
  "ObjectPattern > Property[key.name='constructor'], ObjectPattern > Property[key.value='constructor']";
export const SYNTAX_PROTOTYPE_CHAIN_MEMBER =
  "MemberExpression[object.type='CallExpression'][object.callee.type='MemberExpression'][object.callee.object.name=/^(Object|Reflect)$/][object.callee.property.name='getPrototypeOf']";

export const SYNTAX_CONSTRUCTOR_SELECTORS = deepFreeze([
  SYNTAX_CONSTRUCTOR_MEMBER,
  SYNTAX_CONSTRUCTOR_COMPUTED,
  SYNTAX_CONSTRUCTOR_TEMPLATE,
  SYNTAX_CONSTRUCTOR_DESTRUCTURE,
  SYNTAX_PROTOTYPE_CHAIN_MEMBER,
  "MemberExpression[computed=false][property.name='__proto__']",
  "MemberExpression[computed=true][property.value='__proto__']",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked='__proto__']",
  "ObjectPattern > Property[key.name='__proto__'], ObjectPattern > Property[key.value='__proto__']",
  "ObjectExpression > Property[key.name='__proto__'], ObjectExpression > Property[key.value='__proto__']",
  "TSPropertySignature[key.name='__proto__'], TSPropertySignature[key.value='__proto__'], TSMethodSignature[key.name='__proto__'], PropertyDefinition[key.name='__proto__'], MethodDefinition[key.name='__proto__']",
  "MemberExpression[computed=false][property.name=/^__(define|lookup)(Getter|Setter)__$/]",
  "MemberExpression[computed=true][property.value=/^__(define|lookup)(Getter|Setter)__$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^__(define|lookup)(Getter|Setter)__$/]",
  "ObjectPattern > Property[key.name=/^__(define|lookup)(Getter|Setter)__$/], ObjectPattern > Property[key.value=/^__(define|lookup)(Getter|Setter)__$/]",
  "ObjectExpression > Property[key.name=/^__(define|lookup)(Getter|Setter)__$/], ObjectExpression > Property[key.value=/^__(define|lookup)(Getter|Setter)__$/]",
  "TSPropertySignature[key.name=/^__(define|lookup)(Getter|Setter)__$/], TSPropertySignature[key.value=/^__(define|lookup)(Getter|Setter)__$/], TSMethodSignature[key.name=/^__(define|lookup)(Getter|Setter)__$/], PropertyDefinition[key.name=/^__(define|lookup)(Getter|Setter)__$/], MethodDefinition[key.name=/^__(define|lookup)(Getter|Setter)__$/]",
  "Literal[value=/^__(define|lookup)(Getter|Setter)__$/]",
  "TemplateLiteral[expressions.length=0][quasis.0.value.cooked=/^__(define|lookup)(Getter|Setter)__$/]",
]);

export const SYNTAX_CONSTRUCTOR_LITERAL = "Literal[value='constructor']";
export const SYNTAX_CONSTRUCTOR_TEMPLATE_LITERAL =
  "TemplateLiteral[expressions.length=0][quasis.0.value.cooked='constructor']";

export const SYNTAX_REFLECTION_TYPE_GUARD_SELECTORS = deepFreeze([
  "MemberExpression[computed=false][property.name=/^(getPrototypeOf|getOwnPropertyDescriptors)$/]",
  "MemberExpression[computed=true][property.value=/^(getPrototypeOf|getOwnPropertyDescriptors)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(getPrototypeOf|getOwnPropertyDescriptors)$/]",
  "ObjectPattern > Property[key.name=/^(getPrototypeOf|getOwnPropertyDescriptors)$/], ObjectPattern > Property[key.value=/^(getPrototypeOf|getOwnPropertyDescriptors)$/]",
]);

export const SYNTAX_REFLECTION_STRICT_SELECTORS = deepFreeze([
  "MemberExpression[computed=false][property.name=/^(getOwnPropertyDescriptor|getOwnPropertyNames|getOwnPropertySymbols)$/]",
  "MemberExpression[computed=true][property.value=/^(getOwnPropertyDescriptor|getOwnPropertyNames|getOwnPropertySymbols)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(getOwnPropertyDescriptor|getOwnPropertyNames|getOwnPropertySymbols)$/]",
  "ObjectPattern > Property[key.name=/^(getOwnPropertyDescriptor|getOwnPropertyNames|getOwnPropertySymbols)$/], ObjectPattern > Property[key.value=/^(getOwnPropertyDescriptor|getOwnPropertyNames|getOwnPropertySymbols)$/]",
  "MemberExpression[object.name='Reflect'][computed=false][property.name='get']",
  "MemberExpression[object.name='Reflect'][computed=true][property.value='get']",
  "MemberExpression[object.name='Reflect'][computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked='get']",
  "VariableDeclarator[init.name='Reflect'] > ObjectPattern > Property[key.name='get'], VariableDeclarator[init.name='Reflect'] > ObjectPattern > Property[key.value='get']",
]);

export const SYNTAX_REFLECTION_SELECTORS = deepFreeze([
  ...SYNTAX_REFLECTION_TYPE_GUARD_SELECTORS,
  ...SYNTAX_REFLECTION_STRICT_SELECTORS,
]);

export const SYNTAX_SCHEMA_LAUNDERING_SELECTORS = deepFreeze([
  "MemberExpression[computed=false][property.name=/^(custom|instanceof|instanceOf|function|_function|config|globalRegistry|core|regexes|locales)$/]",
  "MemberExpression[computed=true][property.value=/^(custom|instanceof|instanceOf|function|_function|config|globalRegistry|core|regexes|locales)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(custom|instanceof|instanceOf|function|_function|config|globalRegistry|core|regexes|locales)$/]",
  "ObjectPattern > Property[key.name=/^(custom|instanceof|instanceOf|function|_function|config|globalRegistry|core|regexes|locales)$/], ObjectPattern > Property[key.value=/^(custom|instanceof|instanceOf|function|_function|config|globalRegistry|core|regexes|locales)$/]",
  "MemberExpression[computed=false][property.name=/^(declare|declareConstructor|declareRefinement)$/]",
  "MemberExpression[computed=true][property.value=/^(declare|declareConstructor|declareRefinement)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(declare|declareConstructor|declareRefinement)$/]",
  "ObjectPattern > Property[key.name=/^(declare|declareConstructor|declareRefinement)$/], ObjectPattern > Property[key.value=/^(declare|declareConstructor|declareRefinement)$/]",
]);

export const SYNTAX_UNSAFE_MEMBER_SELECTORS = deepFreeze([
  "MemberExpression[computed=false][property.name=/^(cast|unsafe.*|.*Unsafe|allocUnsafeSlow|runSync|runPromise|runFork|runCallback|runSyncExit|runPromiseExit|runSyncWith|runPromiseWith|runForkWith|runCallbackWith)$/]",
  "MemberExpression[computed=true][property.value=/^(cast|unsafe.*|.*Unsafe|allocUnsafeSlow|runSync|runPromise|runFork|runCallback|runSyncExit|runPromiseExit|runSyncWith|runPromiseWith|runForkWith|runCallbackWith)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(cast|unsafe.*|.*Unsafe|allocUnsafeSlow|runSync|runPromise|runFork|runCallback|runSyncExit|runPromiseExit|runSyncWith|runPromiseWith|runForkWith|runCallbackWith)$/]",
  "ObjectPattern > Property[key.name=/^(cast|unsafe.*|.*Unsafe|allocUnsafeSlow|runSync|runPromise|runFork|runCallback|runSyncExit|runPromiseExit|runSyncWith|runPromiseWith|runForkWith|runCallbackWith)$/], ObjectPattern > Property[key.value=/^(cast|unsafe.*|.*Unsafe|allocUnsafeSlow|runSync|runPromise|runFork|runCallback|runSyncExit|runPromiseExit|runSyncWith|runPromiseWith|runForkWith|runCallbackWith)$/]",
]);

const EFFECT_LOG_METHODS_RE =
  "(logInfo|logDebug|logWarning|logError|logFatal|logTrace|logWithLevel|withLogSpan|annotateLogs|annotateLogsScoped|withLogger)";

export const SYNTAX_EFFECT_LOG_SELECTORS = deepFreeze([
  `MemberExpression[computed=false][property.name=/^${EFFECT_LOG_METHODS_RE}$/]`,
  `MemberExpression[computed=true][property.value=/^${EFFECT_LOG_METHODS_RE}$/]`,
  `MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^${EFFECT_LOG_METHODS_RE}$/]`,
  `ObjectPattern > Property[key.name=/^${EFFECT_LOG_METHODS_RE}$/], ObjectPattern > Property[key.value=/^${EFFECT_LOG_METHODS_RE}$/]`,
  "MemberExpression[object.name='Effect'][computed=false][property.name='log']",
  "MemberExpression[object.name='Effect'][computed=true][property.value='log']",
  "MemberExpression[object.name='Effect'][computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked='log']",
  "VariableDeclarator[init.name='Effect'] > ObjectPattern > Property[key.name='log'], VariableDeclarator[init.name='Effect'] > ObjectPattern > Property[key.value='log']",
]);

export const SYNTAX_TYPE_PREDICATE = "TSTypePredicate";

export const SYNTAX_TYPE_GUARD_EXEMPT_SELECTORS = deepFreeze([
  SYNTAX_TYPE_PREDICATE,
  SYNTAX_CONSTRUCTOR_LITERAL,
  ...SYNTAX_REFLECTION_TYPE_GUARD_SELECTORS,
]);

export const SYNTAX_AMBIENT_DECLARATIONS = deepFreeze([
  "VariableDeclaration[declare=true]",
  "FunctionDeclaration[declare=true]",
  "TSDeclareFunction[declare=true]",
  "ClassDeclaration[declare=true]",
  "TSModuleDeclaration[declare=true]",
  "TSEnumDeclaration[declare=true]",
]);

export const SYNTAX_OVERLOAD_AND_IMPORT_EQUALS_SELECTORS = deepFreeze([
  "TSDeclareFunction:not([declare=true])",
  "TSEmptyBodyFunctionExpression",
  "TSDeclareMethod",
  "TSImportEqualsDeclaration",
]);

export const SYNTAX_SRC_JAVASCRIPT = "Program";

export const REQUIRED_SYNTAX_SELECTORS = deepFreeze([
  SYNTAX_DYNAMIC_IMPORT,
  SYNTAX_TRY,
  SYNTAX_REQUIRE,
  SYNTAX_GLOBAL_MEMBER,
  SYNTAX_GLOBAL_COMPUTED,
  ...SYNTAX_CONSTRUCTOR_SELECTORS,
]);

export const REQUIRED_SRC_SYNTAX_SELECTORS = deepFreeze([
  ...REQUIRED_SYNTAX_SELECTORS,
  SYNTAX_TYPE_PREDICATE,
  SYNTAX_CONSTRUCTOR_LITERAL,
  SYNTAX_CONSTRUCTOR_TEMPLATE_LITERAL,
  ...SYNTAX_REFLECTION_SELECTORS,
  ...SYNTAX_SCHEMA_LAUNDERING_SELECTORS,
  ...SYNTAX_UNSAFE_MEMBER_SELECTORS,
  ...SYNTAX_EFFECT_LOG_SELECTORS,
  ...SYNTAX_AMBIENT_DECLARATIONS,
  ...SYNTAX_OVERLOAD_AND_IMPORT_EQUALS_SELECTORS,
]);

export const CLASSIFIED_PROPERTY = "__classifiedValue";
export const CONSTRUCTOR_PROPERTY = "constructor";
export const PROTO_PROPERTY = "__proto__";
export const LEGACY_OBJECT_ACCESSOR_PROPERTIES = deepFreeze([
  "__defineGetter__",
  "__defineSetter__",
  "__lookupGetter__",
  "__lookupSetter__",
]);

const EXT_SUFFIX_RE = /\.(?:[cm]?[jt]sx?)$/i;
const FUNCTION_NODE_TYPES = new Set([
  "ArrowFunctionExpression",
  "FunctionDeclaration",
  "FunctionExpression",
]);

const staticStringOf = (node) => {
  if (node === null || node === undefined) {
    return null;
  }
  if (node.type === "Literal" && typeof node.value === "string") {
    return node.value;
  }
  if (
    node.type === "TemplateLiteral" &&
    node.expressions.length === 0 &&
    node.quasis.length === 1
  ) {
    return node.quasis[0]?.value?.cooked ?? null;
  }
  return null;
};

const exportedNameOf = (node) => {
  if (node === null || node === undefined) {
    return null;
  }
  if (node.type === "Identifier") {
    return node.name;
  }
  if (node.type === "Literal") {
    return String(node.value);
  }
  return null;
};

const walksOutsideSrc = (importerDir, posixSpec) => {
  const parts = posixSpec.split("/");
  let current = importerDir;
  for (const part of parts) {
    if (part.length === 0 || part === ".") {
      continue;
    }
    current = path.posix.normalize(path.posix.join(current, part));
    if (current !== "src" && !current.startsWith("src/")) {
      return true;
    }
  }
  return false;
};

const canonicalRelative = (importerDir, resolved) => {
  const rel = path.posix.relative(importerDir, resolved);
  if (rel.length === 0) {
    return ".";
  }
  return rel.startsWith(".") ? rel : `./${rel}`;
};

const isNonCanonicalRelative = (spec, canonical) =>
  spec.includes("\\") ||
  spec.includes("//") ||
  spec.includes("/./") ||
  spec.startsWith("./.") ||
  spec.endsWith("/.") ||
  spec !== canonical;

const referencesAnyBinding = (node, names) => {
  if (node === null || node === undefined || typeof node !== "object") {
    return false;
  }
  if (FUNCTION_NODE_TYPES.has(node.type)) {
    return false;
  }
  if (node.type === "Identifier" && names.has(node.name)) {
    return true;
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === "parent") {
      continue;
    }
    if (Array.isArray(value)) {
      if (value.some((child) => referencesAnyBinding(child, names))) {
        return true;
      }
    } else if (value !== null && typeof value === "object") {
      if (referencesAnyBinding(value, names)) {
        return true;
      }
    }
  }
  return false;
};

const checkCapabilityRestriction = ({
  context,
  node,
  resolved,
  relFile,
  allowHttpTransportLiveImport,
  forbidHttpTransportLiveReexport,
  boundHttpTransportLocals,
  kind,
  specifiers,
}) => {
  const resolvedBase = resolved.replace(EXT_SUFFIX_RE, "");
  const restriction =
    CAPABILITY_RUNNER_RESTRICTIONS.find((entry) => entry.modulePath === resolvedBase) ??
    (resolvedBase === "src/decision/index" || resolvedBase === "src/decision"
      ? {
          modulePath: "src/decision/index",
          importNames: ["makeDecisionLayer"],
          message:
            "makeDecisionLayer wires live HttpTransportLive; depend on DecisionProvider instead.",
        }
      : undefined);
  if (restriction === undefined) {
    return;
  }
  const isLlmHttp = restriction.modulePath === "src/capabilities/llm-http";
  if (kind === "import-decl") {
    for (const item of specifiers) {
      if (item.type === "ImportNamespaceSpecifier") {
        context.report({ node: item, message: restriction.message });
        continue;
      }
      if (item.type !== "ImportSpecifier") {
        continue;
      }
      const imported = exportedNameOf(item.imported);
      if (imported === null || !restriction.importNames.includes(imported)) {
        continue;
      }
      if (allowHttpTransportLiveImport && isLlmHttp && imported === "HttpTransportLive") {
        if (forbidHttpTransportLiveReexport && item.local?.name) {
          boundHttpTransportLocals.add(item.local.name);
        }
        continue;
      }
      context.report({ node: item, message: restriction.message });
    }
    return;
  }
  if (kind === "export-named") {
    for (const item of specifiers) {
      const exported = exportedNameOf(item.local);
      if (exported === null || !restriction.importNames.includes(exported)) {
        continue;
      }
      if (
        relFile === "src/decision/index.ts" &&
        restriction.modulePath === "src/decision/provider" &&
        exported === "makeDecisionLayer"
      ) {
        continue;
      }
      const msg =
        forbidHttpTransportLiveReexport && isLlmHttp && exported === "HttpTransportLive"
          ? "Wiring files may not re-export HttpTransportLive."
          : restriction.message;
      context.report({ node: item, message: msg });
    }
    return;
  }
  context.report({ node, message: restriction.message });
};

const checkTypeGuardsBrandRegistrationRestriction = ({
  context,
  node,
  resolved,
  relFile,
  kind,
  specifiers,
}) => {
  const resolvedBase = resolved.replace(EXT_SUFFIX_RE, "");
  if (resolvedBase !== "src/shared/type-guards" || relFile === "src/security/pii.ts") {
    return;
  }
  const msg =
    "registerClassifiedBrandCheck from src/shared/type-guards.ts may only be imported by src/security/pii.ts.";
  if (kind === "import-decl") {
    for (const item of specifiers) {
      if (item.type === "ImportNamespaceSpecifier") {
        context.report({ node: item, message: msg });
        continue;
      }
      if (item.type === "ImportSpecifier" && exportedNameOf(item.imported) === "registerClassifiedBrandCheck") {
        context.report({ node: item, message: msg });
      }
    }
    return;
  }
  if (kind === "export-named") {
    for (const item of specifiers) {
      if (exportedNameOf(item.local) === "registerClassifiedBrandCheck") {
        context.report({ node: item, message: msg });
      }
    }
    return;
  }
  if (kind === "export-all") {
    context.report({ node, message: msg });
  }
};

const checkRelativeSpecifier = ({
  context,
  node,
  spec,
  relFile,
  importerDir,
  allowHttpTransportLiveImport,
  forbidHttpTransportLiveReexport,
  boundHttpTransportLocals,
  kind,
  specifiers,
  skipCapabilityRestrictions = false,
}) => {
  const posixSpec = spec.replaceAll("\\", "/");
  const resolved = path.posix.normalize(path.posix.join(importerDir, posixSpec));
  const canonical = canonicalRelative(importerDir, resolved);
  if (isNonCanonicalRelative(spec, canonical)) {
    context.report({
      node,
      message: `Non-canonical relative module specifier '${spec}' is banned; use '${canonical}'.`,
    });
  }
  if (
    (!resolved.startsWith("src/") && resolved !== "src") ||
    /(^|\/)node_modules(\/|$)/.test(resolved) ||
    walksOutsideSrc(importerDir, posixSpec)
  ) {
    context.report({
      node,
      message: `Module specifier '${spec}' resolves outside src/ ('${resolved}'). Only relative imports inside src/ are allowed.`,
    });
    return;
  }
  checkTypeGuardsBrandRegistrationRestriction({
    context,
    node,
    resolved,
    relFile,
    kind,
    specifiers,
  });
  if (!skipCapabilityRestrictions) {
    checkCapabilityRestriction({
      context,
      node,
      resolved,
      relFile,
      allowHttpTransportLiveImport,
      forbidHttpTransportLiveReexport,
      boundHttpTransportLocals,
      kind,
      specifiers,
    });
  }
};

const checkCapabilityHostImport = ({ context, node, spec, relFile, kind, specifiers }) => {
  if (
    !spec.startsWith("node:") ||
    spec.includes("/") ||
    spec.includes("\\") ||
    spec.includes("..")
  ) {
    context.report({
      node,
      message: `Disallowed capability host import '${spec}'. Capability modules must use exact 'node:' host modules on the allowlist (${ALLOWED_CAPABILITY_HOST_MODULES.join(", ")}, or node:child_process in src/capabilities/secret-exec.ts only).`,
    });
    return;
  }
  const isSecretExecOnly = SECRET_EXEC_ONLY_HOST_MODULES.includes(spec);
  const allowedHost =
    ALLOWED_CAPABILITY_HOST_MODULES.includes(spec) ||
    (isSecretExecOnly && relFile === "src/capabilities/secret-exec.ts");
  if (!allowedHost) {
    context.report({
      node,
      message: isSecretExecOnly
        ? `Host module '${spec}' is restricted to src/capabilities/secret-exec.ts.`
        : `Disallowed Node host module '${spec}' in src/capabilities/. Allowed host modules: ${ALLOWED_CAPABILITY_HOST_MODULES.join(", ")} (plus node:child_process in src/capabilities/secret-exec.ts).`,
    });
    return;
  }
  if (kind !== "import-decl") {
    context.report({
      node,
      message: `Host module '${spec}' may only be imported with a static named import declaration in src/capabilities/.`,
    });
    return;
  }
  if (specifiers.length === 0) {
    context.report({
      node,
      message: `Side-effect import of '${spec}' is banned in src/capabilities/.`,
    });
    return;
  }
  for (const item of specifiers) {
    if (item.type !== "ImportSpecifier") {
      context.report({
        node: item,
        message: `Namespace and default imports of '${spec}' are banned in src/capabilities/. Use explicit named imports.`,
      });
    }
  }
  if (spec === "node:http") {
    const isTypeOnly =
      node.importKind === "type" ||
      specifiers.every((item) => item.type === "ImportSpecifier" && item.importKind === "type");
    if (!isTypeOnly) {
      context.report({
        node,
        message: "Imports from 'node:http' in src/capabilities/ must be type-only.",
      });
    }
  }
};

const checkPackageSpecifier = ({
  context,
  node,
  spec,
  relFile,
  allowedPackages,
  allowedPackageImports,
  boundEffectLocals,
  mode,
  kind,
  specifiers,
}) => {
  if (mode === "capabilities-allowlist" && !isAllowedSrcPackageSpecifier(spec, allowedPackages)) {
    checkCapabilityHostImport({ context, node, spec, relFile, kind, specifiers });
    return;
  }
  if (!isAllowedSrcPackageSpecifier(spec, allowedPackages)) {
    context.report({
      node,
      message: `Disallowed module import '${spec}' in src/. Only exact runtime packages (${allowedPackages.join(", ")}) and relative imports within src/ are allowed outside src/capabilities/.`,
    });
    return;
  }
  const allowedNamed = Object.hasOwn(allowedPackageImports, spec)
    ? allowedPackageImports[spec]
    : null;
  if (allowedNamed === null) {
    return;
  }
  if (kind !== "import-decl") {
    context.report({
      node,
      message: `Package '${spec}' may only be imported with an explicit named import list in src/.`,
    });
    return;
  }
  if (specifiers.length === 0) {
    context.report({
      node,
      message: `Side-effect import of '${spec}' is banned in src/.`,
    });
    return;
  }
  for (const item of specifiers) {
    if (item.type === "ImportNamespaceSpecifier" || item.type === "ImportDefaultSpecifier") {
      context.report({
        node: item,
        message: `Namespace and default imports of '${spec}' are banned in src/. Use an allowlisted named import.`,
      });
      continue;
    }
    if (item.type !== "ImportSpecifier") {
      continue;
    }
    const name = exportedNameOf(item.imported);
    if (name === null) {
      continue;
    }
    if (!allowedNamed.includes(name)) {
      context.report({
        node: item,
        message: `Import '${name}' from '${spec}' is not on the src/ named-import allowlist.`,
      });
      continue;
    }
    if (spec === "effect" && name === "Effect" && item.local?.name) {
      boundEffectLocals.add(item.local.name);
    }
    if (spec === "zod" && BANNED_ZOD_NAMED_IMPORTS.includes(name)) {
      context.report({
        node: item,
        message:
          "Type-laundering schema hooks and Zod global state accessors (z.custom, z.instanceof, z.function, z.config, z.globalRegistry, z.core, z.regexes, z.locales, Schema.declare*) are banned in src/.",
      });
    }
  }
};

const MUTATOR_OBJECT_METHODS = new Set(["assign", "defineProperty", "defineProperties", "setPrototypeOf"]);
const MUTATOR_REFLECT_METHODS = new Set(["defineProperty", "deleteProperty", "set", "setPrototypeOf"]);
const staticPropOf = (m) => (!m.computed && m.property.type === "Identifier" ? m.property.name : staticStringOf(m.property));
const unwrapSpread = (arg) => (arg === undefined || arg === null ? null : arg.type === "SpreadElement" ? arg.argument : arg);

const classifyMutatorExpr = (expr, state, unwrap) => {
  const u = unwrap(expr);
  if (!u) return null;
  if (u.type === "Identifier") {
    return state.aliasedObjectMutators.has(u.name) ? "object" : state.aliasedReflectMutators.has(u.name) ? "reflect" : null;
  }
  if (u.type === "MemberExpression") {
    const prop = staticPropOf(u);
    const obj = unwrap(u.object);
    if (obj?.type === "Identifier" && prop !== null) {
      if (state.aliasedObjectLocals.has(obj.name) && MUTATOR_OBJECT_METHODS.has(prop)) return "object";
      if (state.aliasedReflectLocals.has(obj.name) && MUTATOR_REFLECT_METHODS.has(prop)) return "reflect";
    }
    return null;
  }
  if (u.type === "CallExpression") {
    const callee = unwrap(u.callee);
    if (callee?.type === "MemberExpression" && staticPropOf(callee) === "bind") {
      return classifyMutatorExpr(callee.object, state, unwrap);
    }
  }
  return null;
};

const recordMutatorAlias = (lhs, rhs, state, unwrap) => {
  if (lhs?.type !== "Identifier" || !rhs) return;
  const u = unwrap(rhs);
  if (u?.type === "Identifier") {
    if (state.aliasedObjectLocals.has(u.name)) state.aliasedObjectLocals.add(lhs.name);
    if (state.aliasedReflectLocals.has(u.name)) state.aliasedReflectLocals.add(lhs.name);
  }
  const kind = classifyMutatorExpr(u, state, unwrap);
  if (kind === "object") state.aliasedObjectMutators.add(lhs.name);
  else if (kind === "reflect") state.aliasedReflectMutators.add(lhs.name);
};

const extractMutatorCallTarget = (callNode, state, unwrap) => {
  const callee = unwrap(callNode.callee);
  if (!callee) return null;
  if (classifyMutatorExpr(callee, state, unwrap) !== null) return unwrapSpread(callNode.arguments[0]);
  if (callee.type === "MemberExpression") {
    const borrow = staticPropOf(callee);
    if ((borrow === "call" || borrow === "apply" || borrow === "bind") && classifyMutatorExpr(callee.object, state, unwrap) !== null) {
      const arg1 = callNode.arguments[1];
      if (!arg1) return null;
      if (borrow === "apply") {
        const arr = unwrap(arg1);
        return arr?.type === "ArrayExpression" ? unwrapSpread(arr.elements[0]) : unwrapSpread(arg1);
      }
      return unwrapSpread(arg1);
    }
  }
  return null;
};

const FORBIDDEN_COMPUTED_KEYS = new Set([
  "constructor",
  "__proto__",
  "prototype",
  ...LEGACY_OBJECT_ACCESSOR_PROPERTIES,
]);

const normalizeFsPath = (target) => {
  const resolved = path.resolve(target);
  return path.sep === "\\" ? resolved.toLowerCase() : resolved;
};

const isSrcDeclaredEnumMemberAccess = (keyNode, services, checker, srcDirNormalized) => {
  if (
    checker === null ||
    keyNode === null ||
    keyNode === undefined ||
    keyNode.type !== "MemberExpression" ||
    keyNode.computed
  ) {
    return false;
  }
  const tsKey = services.esTreeNodeToTSNodeMap.get(keyNode);
  if (tsKey === undefined) {
    return false;
  }
  let sym = checker.getSymbolAtLocation(tsKey);
  if (sym !== undefined && (sym.flags & TS_SYMBOL_FLAGS.Alias) !== 0) {
    sym = checker.getAliasedSymbol(sym);
  }
  if (sym === undefined || (sym.flags & TS_SYMBOL_FLAGS.EnumMember) === 0) {
    return false;
  }
  const decl = sym.valueDeclaration ?? sym.declarations?.[0];
  if (decl === undefined) {
    return false;
  }
  const sourceFile = decl.getSourceFile?.();
  if (sourceFile === undefined || sourceFile.isDeclarationFile) {
    return false;
  }
  const declPath = normalizeFsPath(sourceFile.fileName);
  const rel = path.relative(srcDirNormalized, declPath);
  if (rel.startsWith("..") || path.isAbsolute(rel) || rel.length === 0) {
    return false;
  }
  const memberName = exportedNameOf(keyNode.property);
  if (memberName !== null && FORBIDDEN_COMPUTED_KEYS.has(memberName)) {
    return false;
  }
  const constVal = checker.getConstantValue?.(decl);
  if (typeof constVal === "string" && FORBIDDEN_COMPUTED_KEYS.has(constVal)) {
    return false;
  }
  return true;
};

const isAllowedAstComputedKey = (keyNode, services, checker, srcDirNormalized) => {
  if (keyNode === null || keyNode === undefined) {
    return { allowed: false, reason: "missing computed key" };
  }
  if (keyNode.type === "Literal") {
    if (typeof keyNode.value === "string") {
      if (FORBIDDEN_COMPUTED_KEYS.has(keyNode.value)) {
        return { allowed: false, reason: `forbidden computed key literal '${keyNode.value}'` };
      }
      return { allowed: true, reason: "" };
    }
    if (typeof keyNode.value === "number") {
      return { allowed: true, reason: "" };
    }
    return { allowed: false, reason: "non-string/number literal computed key" };
  }
  const staticStr = staticStringOf(keyNode);
  if (staticStr !== null) {
    if (FORBIDDEN_COMPUTED_KEYS.has(staticStr)) {
      return { allowed: false, reason: `forbidden computed key literal '${staticStr}'` };
    }
    return { allowed: true, reason: "" };
  }
  if (isSrcDeclaredEnumMemberAccess(keyNode, services, checker, srcDirNormalized)) {
    return { allowed: true, reason: "" };
  }
  return {
    allowed: false,
    reason:
      "computed keys in src/ must be a string literal, numeric literal, or enum member declared in src/",
  };
};

const checkDeferredLocalReexports = (context, pendingExports, boundHttpTransportLocals) => {
  if (boundHttpTransportLocals.size === 0) {
    return;
  }
  const msg = "Wiring files may not re-export HttpTransportLive.";
  for (const node of pendingExports) {
    if (node.type === "ExportDefaultDeclaration") {
      if (referencesAnyBinding(node.declaration, boundHttpTransportLocals)) {
        context.report({ node, message: msg });
      }
      continue;
    }
    for (const item of node.specifiers ?? []) {
      const localName = exportedNameOf(item.local);
      if (localName !== null && boundHttpTransportLocals.has(localName)) {
        context.report({ node: item, message: msg });
      }
    }
    if (node.declaration?.type === "VariableDeclaration") {
      for (const decl of node.declaration.declarations) {
        if (referencesAnyBinding(decl.init, boundHttpTransportLocals)) {
          context.report({ node: decl, message: msg });
        }
      }
    }
  }
};

export const fencePlugin = deepFreeze({
  rules: {
    "module-boundary": {
      meta: {
        type: "problem",
        schema: [
          {
            type: "object",
            properties: {
              mode: { type: "string" },
              allowedPackages: { type: "array", items: { type: "string" } },
              allowedPackageImports: {
                type: "object",
                additionalProperties: { type: "array", items: { type: "string" } },
              },
              allowHttpTransportLiveImport: { type: "boolean" },
              forbidHttpTransportLiveReexport: { type: "boolean" },
            },
            additionalProperties: false,
          },
        ],
      },
      create(context) {
        const option = context.options[0] ?? {};
        const mode = typeof option.mode === "string" ? option.mode : "src-allowlist";
        const allowedPackages = Array.isArray(option.allowedPackages)
          ? option.allowedPackages
          : ALLOWED_SRC_PACKAGES;
        const allowedPackageImports =
          option.allowedPackageImports !== null &&
          typeof option.allowedPackageImports === "object" &&
          !Array.isArray(option.allowedPackageImports)
            ? option.allowedPackageImports
            : ALLOWED_SRC_PACKAGE_IMPORTS;
        const allowHttpTransportLiveImport = option.allowHttpTransportLiveImport === true;
        const forbidHttpTransportLiveReexport = option.forbidHttpTransportLiveReexport === true;
        const relFile = path.relative(context.cwd, context.filename).replaceAll("\\", "/");
        const importerDir = path.posix.dirname(relFile);
        const isCapabilitiesFile = relFile.startsWith("src/capabilities/");
        const allowEnvProfile =
          relFile === "src/capabilities/secret-exec.ts" || relFile === "src/review/credentials.ts";
        const reportRestrictedEnvProfile = (node) => {
          context.report({
            node,
            message:
              "envProfile is restricted to src/capabilities/secret-exec.ts and src/review/credentials.ts.",
          });
        };
        const boundHttpTransportLocals = new Set();
        const boundEffectLocals = new Set(["Effect"]);
        const pendingLocalExports = [];

        const inspectSpecifier = (node, spec, kind, specifiers = []) => {
          if (typeof spec !== "string" || spec.length === 0) {
            return;
          }
          if (spec.startsWith(".") || spec.includes("\\")) {
            checkRelativeSpecifier({
              context,
              node,
              spec,
              relFile,
              importerDir,
              allowHttpTransportLiveImport,
              forbidHttpTransportLiveReexport,
              boundHttpTransportLocals,
              kind,
              specifiers,
              skipCapabilityRestrictions: isCapabilitiesFile && mode === "capabilities-allowlist",
            });
            return;
          }
          checkPackageSpecifier({
            context,
            node,
            spec,
            relFile,
            allowedPackages,
            allowedPackageImports,
            boundEffectLocals,
            mode,
            kind,
            specifiers,
          });
        };

        return {
          ImportDeclaration(node) {
            inspectSpecifier(node, node.source?.value, "import-decl", node.specifiers ?? []);
          },
          ExportNamedDeclaration(node) {
            if (node.source !== null && node.source !== undefined) {
              inspectSpecifier(node, node.source.value, "export-named", node.specifiers ?? []);
              return;
            }
            if (forbidHttpTransportLiveReexport) {
              pendingLocalExports.push(node);
            }
          },
          ExportDefaultDeclaration(node) {
            if (forbidHttpTransportLiveReexport) {
              pendingLocalExports.push(node);
            }
          },
          ExportAllDeclaration(node) {
            inspectSpecifier(node, node.source?.value, "export-all");
          },
          ImportExpression(node) {
            const spec = staticStringOf(node.source);
            if (spec !== null) {
              inspectSpecifier(node, spec, "dynamic-import");
            }
          },
          TSImportType(node) {
            const target = node.source ?? node.argument;
            const spec =
              target?.type === "TSLiteralType"
                ? staticStringOf(target.literal)
                : staticStringOf(target);
            if (spec !== null) {
              inspectSpecifier(node, spec, "type-import");
            }
          },
          VariableDeclarator(node) {
            if (
              node.init?.type === "Identifier" &&
              boundEffectLocals.has(node.init.name)
            ) {
              if (node.id.type === "Identifier") {
                boundEffectLocals.add(node.id.name);
              } else if (node.id.type === "ObjectPattern") {
                for (const prop of node.id.properties) {
                  if (prop.type === "Property") {
                    const keyName =
                      prop.key.type === "Identifier" ? prop.key.name : staticStringOf(prop.key);
                    if (keyName === "log") {
                      context.report({
                        node: prop,
                        message: "Effect.log* is banned in src/. Route logging through the Logger capability.",
                      });
                    }
                  }
                }
              }
            }
          },
          MemberExpression(node) {
            if (node.object.type === "Identifier" && boundEffectLocals.has(node.object.name)) {
              const propName =
                !node.computed && node.property.type === "Identifier"
                  ? node.property.name
                  : staticStringOf(node.property);
              if (propName === "log") {
                context.report({
                  node,
                  message: "Effect.log* is banned in src/. Route logging through the Logger capability.",
                });
              }
            }
          },
          Identifier(node) {
            if (!allowEnvProfile && node.name === "envProfile") {
              reportRestrictedEnvProfile(node);
            }
          },
          Literal(node) {
            if (!allowEnvProfile && node.value === "envProfile") {
              reportRestrictedEnvProfile(node);
            }
          },
          TemplateLiteral(node) {
            if (
              !allowEnvProfile &&
              node.expressions.length === 0 &&
              node.quasis[0]?.value?.cooked === "envProfile"
            ) {
              reportRestrictedEnvProfile(node);
            }
          },
          "Program:exit"() {
            if (forbidHttpTransportLiveReexport) {
              checkDeferredLocalReexports(context, pendingLocalExports, boundHttpTransportLocals);
            }
          },
        };
      },
    },
    "no-dynamic-computed-key": {
      meta: {
        type: "problem",
        schema: [],
      },
      create(context) {
        const services = context.sourceCode?.parserServices;
        const checker =
          services?.program !== undefined && services?.esTreeNodeToTSNodeMap !== undefined
            ? services.program.getTypeChecker()
            : null;
        const srcDirNormalized = normalizeFsPath(path.resolve(context.cwd ?? ".", "src"));
        const checkComputed = (reportNode, keyNode) => {
          const check = isAllowedAstComputedKey(keyNode, services, checker, srcDirNormalized);
          if (!check.allowed) {
            context.report({
              node: reportNode,
              message: `Dynamic or forbidden computed key is banned in src/: ${check.reason}.`,
            });
          }
        };
        const checkComputedKeyProp = (node) => {
          checkComputed(node, node.key);
        };
        return {
          "MemberExpression[computed=true]"(node) {
            checkComputed(node, node.property);
          },
          "Property[computed=true]": checkComputedKeyProp,
          "MethodDefinition[computed=true]": checkComputedKeyProp,
          "PropertyDefinition[computed=true]": checkComputedKeyProp,
          "AccessorProperty[computed=true]": checkComputedKeyProp,
          "TSAbstractMethodDefinition[computed=true]": checkComputedKeyProp,
          "TSAbstractPropertyDefinition[computed=true]": checkComputedKeyProp,
          "TSPropertySignature[computed=true]": checkComputedKeyProp,
          "TSMethodSignature[computed=true]": checkComputedKeyProp,
          "BinaryExpression[operator='in']"(node) {
            if (node.left.type === "PrivateIdentifier") {
              return;
            }
            if (node.left.type === "Literal" && typeof node.left.value === "number") {
              return;
            }
            const leftStr = staticStringOf(node.left);
            if (leftStr !== null) {
              if (FORBIDDEN_COMPUTED_KEYS.has(leftStr)) {
                context.report({
                  node,
                  message: `Forbidden key '${leftStr}' in 'in' operator is banned in src/.`,
                });
              }
              return;
            }
            context.report({
              node,
              message:
                "The 'in' operator in src/ requires a literal key or private field (#field) on the left side.",
            });
          },
        };
      },
    },
    "no-builtin-mutation": {
      meta: {
        type: "problem",
        schema: [],
      },
      create(context) {
        const services = context.sourceCode?.parserServices;
        const program = services?.program ?? null;
        const checker =
          program !== null && services?.esTreeNodeToTSNodeMap !== undefined
            ? program.getTypeChecker()
            : null;
        const OBJECT_MUTATORS = new Set(["defineProperty", "defineProperties", "setPrototypeOf", "assign"]);
        const REFLECT_MUTATORS = new Set(["defineProperty", "deleteProperty", "set", "setPrototypeOf"]);
        const aliasedBuiltinTargets = new Set();
        const aliasedObjectLocals = new Set(["Object"]);
        const aliasedReflectLocals = new Set(["Reflect"]);
        const aliasedObjectMutators = new Set();
        const aliasedReflectMutators = new Set();

        const isDefaultLibDecl = (decl) => {
          const sf = decl?.getSourceFile?.();
          if (sf === undefined) {
            return false;
          }
          if (program !== null && program.isSourceFileDefaultLibrary(sf)) {
            return true;
          }
          return (
            /[\\/](?:lib\.[^\\/]+\.d\.ts|globals\.global\.d\.ts)$/i.test(sf.fileName) ||
            /[\\/]node_modules[\\/]@types[\\/]node[\\/]/i.test(sf.fileName)
          );
        };

        const resolvesToDefaultLib = (expr) => {
          if (checker === null || expr === null || expr === undefined) {
            return false;
          }
          const tsNode = services.esTreeNodeToTSNodeMap.get(expr);
          if (tsNode === undefined) {
            return false;
          }
          let sym = checker.getSymbolAtLocation(tsNode);
          if (sym !== undefined && (sym.flags & TS_SYMBOL_FLAGS.Alias) !== 0) {
            sym = checker.getAliasedSymbol(sym);
          }
          if (sym === undefined) {
            return false;
          }
          const decls = sym.declarations ?? (sym.valueDeclaration ? [sym.valueDeclaration] : []);
          return decls.length > 0 && decls.some((decl) => isDefaultLibDecl(decl));
        };

        const isDefaultLibSymbol = (sym) => {
          if (sym === undefined || sym === null) {
            return false;
          }
          const symName = sym.getName?.() ?? "";
          if (symName.length === 0 || symName.startsWith("__")) {
            return false;
          }
          const decls = sym.declarations ?? (sym.valueDeclaration ? [sym.valueDeclaration] : []);
          return decls.length > 0 && decls.some((decl) => isDefaultLibDecl(decl));
        };

        const isDefaultLibType = (type, seen = new Set()) => {
          if (type === undefined || type === null || seen.has(type)) {
            return false;
          }
          seen.add(type);
          if (typeof type.isUnionOrIntersection === "function" && type.isUnionOrIntersection()) {
            return Array.isArray(type.types) && type.types.some((t) => isDefaultLibType(t, seen));
          }
          const sym = type.getSymbol?.();
          return isDefaultLibSymbol(sym);
        };

        const hasDefaultLibReceiverType = (expr) => {
          if (checker === null || expr === null || expr === undefined) {
            return false;
          }
          const tsNode = services.esTreeNodeToTSNodeMap.get(expr);
          if (tsNode === undefined) {
            return false;
          }
          return isDefaultLibType(checker.getTypeAtLocation(tsNode));
        };

        const unwrapChain = (node) => {
          if (node === null || node === undefined) {
            return null;
          }
          return node.type === "ChainExpression" ? unwrapChain(node.expression) : node;
        };

        const hasPrototypeSegment = (node) => {
          let cur = unwrapChain(node);
          while (cur !== null && cur !== undefined && cur.type === "MemberExpression") {
            const propName =
              !cur.computed && cur.property.type === "Identifier"
                ? cur.property.name
                : staticStringOf(cur.property);
            if (propName === "prototype") {
              return true;
            }
            cur = unwrapChain(cur.object);
          }
          return false;
        };

        const rootIdentifierOf = (node) => {
          let cur = unwrapChain(node);
          while (cur !== null && cur !== undefined && cur.type === "MemberExpression") {
            cur = unwrapChain(cur.object);
          }
          return cur !== null && cur !== undefined && cur.type === "Identifier" ? cur : null;
        };

        const isBuiltinOrPrototypeValue = (node) => {
          const target = unwrapChain(node);
          if (target === null || target === undefined) {
            return false;
          }
          if (hasPrototypeSegment(target)) {
            return true;
          }
          if (target.type === "Identifier") {
            return (
              BUILTIN_GLOBAL_NAMES.has(target.name) ||
              aliasedBuiltinTargets.has(target.name) ||
              resolvesToDefaultLib(target) ||
              hasDefaultLibReceiverType(target)
            );
          }
          if (target.type === "MemberExpression") {
            const rootId = rootIdentifierOf(target);
            if (
              rootId !== null &&
              (BUILTIN_GLOBAL_NAMES.has(rootId.name) ||
                aliasedBuiltinTargets.has(rootId.name) ||
                resolvesToDefaultLib(rootId))
            ) {
              return true;
            }
            return hasDefaultLibReceiverType(target);
          }
          return hasDefaultLibReceiverType(target);
        };

        const isBuiltinOrPrototypeWriteTarget = (node) => {
          const target = unwrapChain(node);
          if (target === null || target === undefined) {
            return false;
          }
          if (hasPrototypeSegment(target)) {
            return true;
          }
          if (target.type === "Identifier") {
            return (
              BUILTIN_GLOBAL_NAMES.has(target.name) ||
              aliasedBuiltinTargets.has(target.name) ||
              resolvesToDefaultLib(target)
            );
          }
          if (target.type === "MemberExpression") {
            return isBuiltinOrPrototypeValue(target.object);
          }
          return false;
        };

        const collectLvalues = (pattern, out) => {
          if (pattern === null || pattern === undefined) {
            return;
          }
          if (pattern.type === "Identifier" || pattern.type === "MemberExpression") {
            out.push(pattern);
            return;
          }
          if (pattern.type === "AssignmentPattern") {
            collectLvalues(pattern.left, out);
            return;
          }
          if (pattern.type === "RestElement") {
            collectLvalues(pattern.argument, out);
            return;
          }
          if (pattern.type === "ArrayPattern") {
            for (const elem of pattern.elements) {
              collectLvalues(elem, out);
            }
            return;
          }
          if (pattern.type === "ObjectPattern") {
            for (const prop of pattern.properties) {
              collectLvalues(prop.type === "Property" ? prop.value : prop.argument, out);
            }
          }
        };

        const mutatorState = { aliasedObjectLocals, aliasedReflectLocals, aliasedObjectMutators, aliasedReflectMutators };
        const localFns = new Map();
        const fnNameByNode = new WeakMap();
        const fnAliases = new Map();
        const fnStack = [];
        const localCalls = [];
        const resolveFnTargets = (name) => {
          let cur = name;
          for (const seen = new Set(); fnAliases.has(cur) && !seen.has(cur); cur = fnAliases.get(cur)) seen.add(cur);
          return localFns.get(cur);
        };
        const resolveEnclosingParam = (expr) => {
          const u = unwrapChain(expr);
          if (u?.type !== "Identifier") return null;
          for (let i = fnStack.length - 1; i >= 0; i -= 1) {
            const idx = fnStack[i].paramMap.get(u.name);
            if (idx !== undefined) return { frame: fnStack[i], paramIdx: idx };
          }
          return null;
        };
        const enterFn = (fnNode) => {
          const name = fnNode.id?.type === "Identifier" ? fnNode.id.name : fnNameByNode.get(fnNode);
          const paramMap = new Map();
          fnNode.params.forEach((p, i) => {
            const id = p.type === "Identifier" ? p : p.type === "AssignmentPattern" && p.left.type === "Identifier" ? p.left : null;
            if (id) paramMap.set(id.name, i);
          });
          const info = { paramMap, mutatedIndices: new Set(), forwarded: [] };
          if (name !== undefined) (localFns.get(name) ?? localFns.set(name, []).get(name)).push(info);
          fnStack.push(info);
        };
        const exitFn = () => { fnStack.pop(); };
        const checkWriteTarget = (reportNode, target) => {
          const u = unwrapChain(target);
          if (u?.type === "MemberExpression") {
            const rootId = rootIdentifierOf(u.object);
            const hit = rootId !== null ? resolveEnclosingParam(rootId) : null;
            if (hit !== null) hit.frame.mutatedIndices.add(hit.paramIdx);
          }
          if (isBuiltinOrPrototypeWriteTarget(target)) {
            context.report({ node: reportNode, message: "Mutating built-in globals or prototypes is banned in src/." });
          }
        };

        return {
          FunctionDeclaration: enterFn,
          "FunctionDeclaration:exit": exitFn,
          FunctionExpression: enterFn,
          "FunctionExpression:exit": exitFn,
          ArrowFunctionExpression: enterFn,
          "ArrowFunctionExpression:exit": exitFn,
          VariableDeclarator(node) {
            if (node.init === null || node.init === undefined) {
              return;
            }
            recordMutatorAlias(node.id, node.init, mutatorState, unwrapChain);
            const unwrappedInit = unwrapChain(node.init);
            if (
              node.id.type === "Identifier" &&
              (unwrappedInit?.type === "ArrowFunctionExpression" ||
                unwrappedInit?.type === "FunctionExpression")
            ) {
              fnNameByNode.set(unwrappedInit, node.id.name);
            } else if (node.id.type === "Identifier" && unwrappedInit?.type === "Identifier") {
              fnAliases.set(node.id.name, unwrappedInit.name);
            }
            if (
              unwrappedInit !== null &&
              (unwrappedInit.type === "Identifier" || unwrappedInit.type === "MemberExpression") &&
              isBuiltinOrPrototypeValue(unwrappedInit) &&
              node.id.type === "Identifier"
            ) {
              aliasedBuiltinTargets.add(node.id.name);
            }
            if (node.id.type === "ObjectPattern" && node.init.type === "Identifier") {
              const fromObj = aliasedObjectLocals.has(node.init.name);
              const fromReflect = aliasedReflectLocals.has(node.init.name);
              for (const prop of node.id.properties) {
                if (prop.type !== "Property") {
                  continue;
                }
                const keyName =
                  prop.key.type === "Identifier" ? prop.key.name : staticStringOf(prop.key);
                if (keyName === "prototype" && prop.value.type === "Identifier") {
                  aliasedBuiltinTargets.add(prop.value.name);
                }
                if (fromObj && keyName !== null && OBJECT_MUTATORS.has(keyName) && prop.value.type === "Identifier") {
                  aliasedObjectMutators.add(prop.value.name);
                }
                if (fromReflect && keyName !== null && REFLECT_MUTATORS.has(keyName) && prop.value.type === "Identifier") {
                  aliasedReflectMutators.add(prop.value.name);
                }
              }
            }
          },
          AssignmentExpression(node) {
            recordMutatorAlias(node.left, node.right, mutatorState, unwrapChain);
            const lvalues = [];
            collectLvalues(node.left, lvalues);
            for (const target of lvalues) {
              checkWriteTarget(node, target);
            }
          },
          ForOfStatement(node) {
            if (node.left.type !== "VariableDeclaration") {
              const lvalues = [];
              collectLvalues(node.left, lvalues);
              for (const target of lvalues) {
                checkWriteTarget(node, target);
              }
            }
          },
          ForInStatement(node) {
            if (node.left.type !== "VariableDeclaration") {
              const lvalues = [];
              collectLvalues(node.left, lvalues);
              for (const target of lvalues) {
                checkWriteTarget(node, target);
              }
            }
          },
          UpdateExpression(node) {
            checkWriteTarget(node, node.argument);
          },
          "UnaryExpression[operator='delete']"(node) {
            checkWriteTarget(node, node.argument);
          },
          CallExpression(node) {
            const mutatorTarget = extractMutatorCallTarget(node, mutatorState, unwrapChain);
            if (mutatorTarget !== null) {
              const hit = resolveEnclosingParam(mutatorTarget);
              if (hit !== null) hit.frame.mutatedIndices.add(hit.paramIdx);
              if (isBuiltinOrPrototypeValue(mutatorTarget)) {
                context.report({ node, message: "Mutating built-in globals or prototypes via Object/Reflect helpers is banned in src/." });
              }
            }
            const callee = unwrapChain(node.callee);
            if (callee?.type === "Identifier") {
              localCalls.push({ node, calleeName: callee.name, args: node.arguments });
              if (fnStack.length > 0) {
                node.arguments.forEach((arg, argIdx) => {
                  if (arg.type === "SpreadElement") return;
                  const hit = resolveEnclosingParam(arg);
                  if (hit !== null) hit.frame.forwarded.push({ calleeName: callee.name, argIdx, paramIdx: hit.paramIdx });
                });
              }
            }
          },
          "Program:exit"() {
            for (let changed = true; changed; ) {
              changed = false;
              for (const list of localFns.values()) {
                for (const fnInfo of list) {
                  for (const { calleeName, argIdx, paramIdx } of fnInfo.forwarded) {
                    if (resolveFnTargets(calleeName)?.some((t) => t.mutatedIndices.has(argIdx)) && !fnInfo.mutatedIndices.has(paramIdx)) {
                      fnInfo.mutatedIndices.add(paramIdx);
                      changed = true;
                    }
                  }
                }
              }
            }
            for (const call of localCalls) {
              const targets = resolveFnTargets(call.calleeName);
              if (!targets) continue;
              if (call.args.some((arg, i) => targets.some((t) => t.mutatedIndices.has(i)) && isBuiltinOrPrototypeValue(unwrapSpread(arg)))) {
                context.report({ node: call.node, message: "Passing built-in globals or prototypes to a mutating helper is banned in src/." });
              }
            }
          },
        };
      },
    },
    "no-effect-escape": {
      meta: {
        type: "problem",
        schema: [],
      },
      create(context) {
        const services = context.sourceCode?.parserServices;
        const checker =
          services?.program !== undefined && services?.esTreeNodeToTSNodeMap !== undefined
            ? services.program.getTypeChecker()
            : null;
        if (checker === null) {
          return {};
        }

        const EFFECT_MODULE_DECL_RE =
          /[\\/]node_modules[\\/]effect[\\/]dist[\\/](?:Effect|internal[\\/]effect)\.d\.ts$/i;
        const EFFECT_OR_ZOD_DECL_RE = /[\\/]node_modules[\\/](?:effect|zod)[\\/]/i;

        const isBannedEffectMember = (name) =>
          name === "log" ||
          name.startsWith("log") ||
          name === "withLogger" ||
          name.startsWith("annotateLogs") ||
          name === "withLogSpan" ||
          name.startsWith("run");

        const isBannedUnsafeMember = (name) =>
          name.startsWith("unsafe") || name.endsWith("Unsafe");

        const unwrapAlias = (sym) => {
          if (sym !== undefined && (sym.flags & TS_SYMBOL_FLAGS.Alias) !== 0) {
            return checker.getAliasedSymbol(sym);
          }
          return sym;
        };

        const checkResolvedSymbol = (reportNode, sym, explicitName) => {
          const resolved = unwrapAlias(sym);
          if (resolved === undefined) {
            return;
          }
          const name = explicitName ?? resolved.getName?.() ?? "";
          if (name.length === 0) {
            return;
          }
          const decls =
            resolved.declarations ??
            (resolved.valueDeclaration !== undefined ? [resolved.valueDeclaration] : []);
          for (const decl of decls) {
            const fileName = decl?.getSourceFile?.()?.fileName ?? "";
            if (EFFECT_MODULE_DECL_RE.test(fileName) && isBannedEffectMember(name)) {
              context.report({
                node: reportNode,
                message: `Effect escape member '${name}' is banned in src/ regardless of receiver alias.`,
              });
              return;
            }
            if (EFFECT_OR_ZOD_DECL_RE.test(fileName) && isBannedUnsafeMember(name)) {
              context.report({
                node: reportNode,
                message: `Unsafe Effect/Zod member '${name}' is banned in src/.`,
              });
              return;
            }
          }
        };

        const isEffectModuleType = (type, seen = new Set()) => {
          if (!type || seen.has(type)) return false;
          seen.add(type);
          if (type.isUnionOrIntersection?.()) return Boolean(type.types?.some((t) => isEffectModuleType(t, seen)));
          return ["gen", "succeed"].some((probe) => {
            const prop = unwrapAlias(checker.getPropertyOfType(type, probe));
            const decls = prop?.declarations ?? (prop?.valueDeclaration ? [prop.valueDeclaration] : []);
            return decls.some((d) => EFFECT_MODULE_DECL_RE.test(d?.getSourceFile?.()?.fileName ?? ""));
          });
        };
        const findStructuralBannedMember = (targetType, seen = new Set()) => {
          if (!targetType || seen.has(targetType)) return null;
          seen.add(targetType);
          if ((targetType.flags & TS_TYPE_FLAGS.TypeParameter) !== 0) {
            const base = checker.getBaseConstraintOfType?.(targetType);
            if (base) return findStructuralBannedMember(base, seen);
          }
          if (targetType.isUnionOrIntersection?.()) {
            for (const part of targetType.types ?? []) {
              const hit = findStructuralBannedMember(part, seen);
              if (hit !== null) return hit;
            }
            return null;
          }
          for (const prop of checker.getPropertiesOfType(targetType)) {
            const name = prop.getName?.() ?? "";
            if (!isBannedEffectMember(name) && !isBannedUnsafeMember(name)) continue;
            const resolved = unwrapAlias(prop);
            const decls = resolved?.declarations ?? (resolved?.valueDeclaration ? [resolved.valueDeclaration] : []);
            if (decls.length > 0 && decls.every((d) => !EFFECT_MODULE_DECL_RE.test(d?.getSourceFile?.()?.fileName ?? ""))) {
              return name;
            }
          }
          return null;
        };
        const checkStructuralEffectEscape = (reportNode, exprNode, explicitTargetType) => {
          if (!exprNode) return;
          const tsExpr = services.esTreeNodeToTSNodeMap.get(exprNode);
          if (!tsExpr || !isEffectModuleType(checker.getTypeAtLocation(tsExpr))) return;
          const escaped = findStructuralBannedMember(explicitTargetType ?? checker.getContextualType(tsExpr));
          if (escaped !== null) {
            context.report({ node: reportNode, message: `Structural Effect escape via member '${escaped}' is banned in src/.` });
          }
        };
        const checkCallArgsForStructuralEscape = (node) => {
          for (const arg of node.arguments ?? []) {
            if (arg.type !== "SpreadElement") checkStructuralEffectEscape(arg, arg, undefined);
          }
        };
        return {
          VariableDeclarator(node) {
            if (node.init && node.id.typeAnnotation) {
              const tsId = services.esTreeNodeToTSNodeMap.get(node.id);
              checkStructuralEffectEscape(node, node.init, tsId ? checker.getTypeAtLocation(tsId) : undefined);
            }
          },
          AssignmentExpression(node) {
            const tsLeft = services.esTreeNodeToTSNodeMap.get(node.left);
            checkStructuralEffectEscape(node, node.right, tsLeft ? checker.getTypeAtLocation(tsLeft) : undefined);
          },
          CallExpression: checkCallArgsForStructuralEscape,
          NewExpression: checkCallArgsForStructuralEscape,
          ReturnStatement(node) { checkStructuralEffectEscape(node, node.argument, undefined); },
          ArrowFunctionExpression(node) { if (node.body.type !== "BlockStatement") checkStructuralEffectEscape(node.body, node.body, undefined); },
          "ObjectExpression > Property"(node) { checkStructuralEffectEscape(node.value, node.value, undefined); },
          MemberExpression(node) {
            const propName =
              !node.computed && node.property.type === "Identifier"
                ? node.property.name
                : staticStringOf(node.property);
            const tsProp = services.esTreeNodeToTSNodeMap.get(node.property);
            let sym = tsProp !== undefined ? checker.getSymbolAtLocation(tsProp) : undefined;
            if (sym === undefined && propName !== null) {
              const tsObj = services.esTreeNodeToTSNodeMap.get(node.object);
              if (tsObj !== undefined) {
                const objType = checker.getTypeAtLocation(tsObj);
                sym = checker.getPropertyOfType(objType, propName);
              }
            }
            checkResolvedSymbol(node, sym, propName ?? undefined);
          },
          "ObjectPattern > Property"(node) {
            const propName =
              !node.computed && node.key.type === "Identifier"
                ? node.key.name
                : staticStringOf(node.key);
            if (propName === null) {
              return;
            }
            const tsPattern = services.esTreeNodeToTSNodeMap.get(node.parent);
            let sym =
              tsPattern !== undefined
                ? checker.getPropertyOfType(checker.getTypeAtLocation(tsPattern), propName)
                : undefined;
            if (sym === undefined) {
              const tsKey = services.esTreeNodeToTSNodeMap.get(node.key);
              sym = tsKey !== undefined ? checker.getSymbolAtLocation(tsKey) : undefined;
            }
            checkResolvedSymbol(node, sym, propName);
          },
          TSImportEqualsDeclaration(node) {
            const ref = node.moduleReference;
            if (ref?.type === "TSQualifiedName") {
              const tsRef = services.esTreeNodeToTSNodeMap.get(ref);
              const sym = tsRef !== undefined ? checker.getSymbolAtLocation(tsRef) : undefined;
              const name = ref.right?.type === "Identifier" ? ref.right.name : undefined;
            checkResolvedSymbol(node, sym, name);
            }
          },
        };
      },
    },
    "no-imported-member-mutation": {
      meta: {
        type: "problem",
        schema: [],
      },
      create(context) {
        const services = context.sourceCode?.parserServices;
        const program = services?.program ?? null;
        const checker =
          program !== null && services?.esTreeNodeToTSNodeMap !== undefined
            ? program.getTypeChecker()
            : null;
        const currentFileNorm = normalizeFsPath(context.filename).replaceAll("\\", "/");
        const OBJECT_MUTATORS = new Set([
          "assign",
          "defineProperty",
          "defineProperties",
          "setPrototypeOf",
        ]);
        const OBJECT_VALUE_INTROSPECTORS = new Set(["values", "entries"]);
        const REFLECT_MUTATORS = new Set([
          "defineProperty",
          "deleteProperty",
          "set",
          "setPrototypeOf",
        ]);
        const EFFECT_VALUE_COMBINATORS = new Set([
          "map",
          "flatMap",
          "tap",
          "andThen",
        ]);
        const EFFECT_AMBIENT_SERVICE_COMBINATORS = new Set([
          "clockWith",
          "randomWith",
          "tracerWith",
          "contextWith",
          "contextWithEffect",
          "withFiber",
          "withFiberSucceed",
        ]);
        const COLLECTION_TYPE_NAMES = new Set(["Map", "Set", "WeakMap", "WeakSet"]);
        const COLLECTION_MUTATOR_METHODS = new Set(["set", "add", "delete", "clear"]);
        const ARRAY_MUTATOR_METHODS = new Set([
          "copyWithin",
          "fill",
          "pop",
          "push",
          "reverse",
          "shift",
          "sort",
          "splice",
          "unshift",
        ]);
        const FUNCTION_BORROW_METHODS = new Set(["call", "apply", "bind"]);

        const importedNames = new Set();
        const packageImportedNames = new Set();
        const packageImportSymbols = new Set();
        const effectNamespaceNames = new Set();
        const effectNamespaceSymbols = new Set();
        const effectCombinatorBySym = new Map();
        const effectPipeStepCbBySym = new Map();
        const aliasedObjectLocals = new Set(["Object"]);
        const aliasedReflectLocals = new Set(["Reflect"]);
        const aliasedObjectMutators = new Set();
        const aliasedObjectIntrospectors = new Set();
        const aliasedReflectMutators = new Set();
        const borrowedCollectionMutatorSyms = new Set();
        const borrowedArrayMutatorSyms = new Set();
        const borrowedFunctionBorrowSyms = new Set();
        const protectedSymbols = new Set();
        const packageDerivedSymbols = new Set();
        const varLinks = [];
        const callLinks = [];
        const externalCallSites = [];
        const callbackLinks = [];
        const localFunctionMap = new Map();
        const localFunctionReturns = new Map();
        const fnAliasExprMap = new Map();
        const fnExprLinksBySym = new Map();
        const inlineFnInfoCache = new WeakMap();
        const externalMutationCache = new Map();
        const withResolversHolders = new Set();
        const withResolversResolveMap = new Map();
        const mutationSites = [];
        const borrowedMutatorSites = [];
        const borrowedArrayMutatorCalls = [];
        const boundArrayMutatorCallerCalls = [];
        const objectIntrospectionSites = [];

        const unwrapExpr = (node) => {
          let cur = node;
          while (cur !== null && cur !== undefined) {
            if (
              cur.type === "ChainExpression" ||
              cur.type === "ParenthesizedExpression" ||
              cur.type === "TSAsExpression" ||
              cur.type === "TSTypeAssertion" ||
              cur.type === "TSNonNullExpression" ||
              cur.type === "TSSatisfiesExpression"
            ) {
              cur = cur.expression;
              continue;
            }
            break;
          }
          return cur;
        };

        const getTsSymbol = (node) => {
          if (checker === null || node === null || node === undefined) {
            return undefined;
          }
          const tsNode = services.esTreeNodeToTSNodeMap.get(node);
          return tsNode !== undefined ? checker.getSymbolAtLocation(tsNode) : undefined;
        };

        const getTsType = (node) => {
          if (checker === null || node === null || node === undefined) {
            return undefined;
          }
          const tsNode = services.esTreeNodeToTSNodeMap.get(node);
          return tsNode !== undefined ? checker.getTypeAtLocation(tsNode) : undefined;
        };

        const unwrapAliasSymbol = (sym) => {
          let cur = sym;
          const seen = new Set();
          while (
            cur !== undefined &&
            checker !== null &&
            (cur.flags & TS_SYMBOL_FLAGS.Alias) !== 0 &&
            !seen.has(cur)
          ) {
            seen.add(cur);
            cur = checker.getAliasedSymbol(cur);
          }
          return cur;
        };

        const getCalleeTsSymbol = (expr) => {
          if (expr === null || expr === undefined) {
            return undefined;
          }
          const direct = getTsSymbol(expr);
          if (direct !== undefined) {
            return direct;
          }
          if (expr.type === "MemberExpression") {
            return getTsSymbol(expr.property);
          }
          return undefined;
        };

        const extractCallTargetAndArgs = (callNode) => {
          const callee = unwrapExpr(callNode.callee);
          if (callee === null || callee === undefined) {
            return null;
          }
          if (callee.type === "MemberExpression") {
            const methodName =
              !callee.computed && callee.property.type === "Identifier"
                ? callee.property.name
                : staticStringOf(callee.property);
            if (methodName === "call") {
              const target = unwrapExpr(callee.object);
              if (target !== null && target !== undefined) {
                return { target, args: (callNode.arguments ?? []).slice(1) };
              }
            }
            if (methodName === "apply") {
              const target = unwrapExpr(callee.object);
              const argList = callNode.arguments?.[1];
              if (target !== null && target !== undefined) {
                if (argList === undefined) {
                  return { target, args: [] };
                }
                const unwrappedList = unwrapExpr(argList);
                if (unwrappedList?.type === "ArrayExpression") {
                  return {
                    target,
                    args: unwrappedList.elements.filter(
                      (elem) => elem !== null && elem !== undefined,
                    ),
                  };
                }
                return {
                  target,
                  args: [{ type: "SpreadElement", argument: argList }],
                };
              }
            }
          }
          return { target: callee, args: callNode.arguments ?? [] };
        };

        const unwrapTsExpr = (node) => {
          let cur = node;
          while (cur !== undefined && cur !== null) {
            if (
              ts.isParenthesizedExpression(cur) ||
              ts.isAsExpression(cur) ||
              ts.isTypeAssertionExpression(cur) ||
              ts.isNonNullExpression(cur) ||
              ts.isSatisfiesExpression(cur)
            ) {
              cur = cur.expression;
              continue;
            }
            break;
          }
          return cur;
        };

        const tsStaticStringOf = (node) => {
          const unwrapped = unwrapTsExpr(node);
          if (unwrapped === undefined || unwrapped === null) {
            return null;
          }
          if (ts.isStringLiteral(unwrapped) || ts.isNoSubstitutionTemplateLiteral(unwrapped)) {
            return unwrapped.text;
          }
          return null;
        };

        const tsPropNameOf = (node) => {
          if (ts.isPropertyAccessExpression(node)) {
            return node.name.text;
          }
          if (ts.isElementAccessExpression(node)) {
            return tsStaticStringOf(node.argumentExpression);
          }
          return null;
        };

        const getTsNodeSymbol = (node) => {
          if (checker === null || node === undefined || node === null) {
            return undefined;
          }
          const direct = checker.getSymbolAtLocation(node);
          if (direct !== undefined) {
            return direct;
          }
          if (ts.isPropertyAccessExpression(node)) {
            return checker.getSymbolAtLocation(node.name);
          }
          if (ts.isElementAccessExpression(node)) {
            return checker.getSymbolAtLocation(node.argumentExpression);
          }
          return undefined;
        };

        const isAllowedTsFnDecl = (node, allowSameFile) => {
          const sf = node?.getSourceFile?.();
          if (sf === undefined || sf.isDeclarationFile) {
            return false;
          }
          const fileNorm = normalizeFsPath(sf.fileName).replaceAll("\\", "/");
          if (/(?:^|\/)node_modules\//i.test(fileNorm)) {
            return false;
          }
          if (!allowSameFile && fileNorm === currentFileNorm) {
            return false;
          }
          return true;
        };

        const extractTsFunctionsFromTsExpr = (
          rawExpr,
          allowSameFile,
          visitedSyms = new Set(),
          visitedTsNodes = new Set(),
        ) => {
          const out = [];
          const expr = unwrapTsExpr(rawExpr);
          if (expr === undefined || expr === null || checker === null || visitedTsNodes.has(expr)) {
            return out;
          }
          visitedTsNodes.add(expr);
          if (
            (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) &&
            expr.body !== undefined
          ) {
            if (isAllowedTsFnDecl(expr, allowSameFile)) {
              out.push(expr);
            }
            return out;
          }
          if (ts.isCallExpression(expr)) {
            const callee = unwrapTsExpr(expr.expression);
            if (callee !== undefined) {
              let targetCallee = callee;
              if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
                const methodName = tsPropNameOf(callee);
                if (methodName === "bind") {
                  return extractTsFunctionsFromTsExpr(
                    callee.expression,
                    allowSameFile,
                    visitedSyms,
                    visitedTsNodes,
                  );
                }
                if (methodName === "call" || methodName === "apply") {
                  targetCallee = unwrapTsExpr(callee.expression) ?? callee;
                }
              }
              const factoryFns = extractTsFunctionsFromTsExpr(
                targetCallee,
                allowSameFile,
                visitedSyms,
                visitedTsNodes,
              );
              for (const factoryFn of factoryFns) {
                for (const ret of collectTsFunctionReturns(factoryFn)) {
                  out.push(
                    ...extractTsFunctionsFromTsExpr(
                      ret,
                      allowSameFile,
                      visitedSyms,
                      visitedTsNodes,
                    ),
                  );
                }
              }
            }
            return out;
          }
          if (ts.isConditionalExpression(expr)) {
            out.push(
              ...extractTsFunctionsFromTsExpr(
                expr.whenTrue,
                allowSameFile,
                visitedSyms,
                visitedTsNodes,
              ),
              ...extractTsFunctionsFromTsExpr(
                expr.whenFalse,
                allowSameFile,
                visitedSyms,
                visitedTsNodes,
              ),
            );
            return out;
          }
          if (ts.isBinaryExpression(expr)) {
            const op = expr.operatorToken.kind;
            if (
              op === ts.SyntaxKind.BarBarToken ||
              op === ts.SyntaxKind.AmpersandAmpersandToken ||
              op === ts.SyntaxKind.QuestionQuestionToken
            ) {
              out.push(
                ...extractTsFunctionsFromTsExpr(
                  expr.left,
                  allowSameFile,
                  visitedSyms,
                  visitedTsNodes,
                ),
                ...extractTsFunctionsFromTsExpr(
                  expr.right,
                  allowSameFile,
                  visitedSyms,
                  visitedTsNodes,
                ),
              );
              return out;
            }
            if (op === ts.SyntaxKind.CommaToken) {
              out.push(
                ...extractTsFunctionsFromTsExpr(
                  expr.right,
                  allowSameFile,
                  visitedSyms,
                  visitedTsNodes,
                ),
              );
              return out;
            }
          }
          if (ts.isAwaitExpression(expr) || ts.isYieldExpression(expr)) {
            if (expr.expression !== undefined) {
              out.push(
                ...extractTsFunctionsFromTsExpr(
                  expr.expression,
                  allowSameFile,
                  visitedSyms,
                  visitedTsNodes,
                ),
              );
            }
            return out;
          }
          const exprSym = getTsNodeSymbol(expr);
          if (exprSym !== undefined) {
            out.push(
              ...extractTsFunctionsFromSymbol(
                exprSym,
                allowSameFile,
                visitedSyms,
                visitedTsNodes,
              ),
            );
          }
          return out;
        };

        const extractTsFunctionsFromSymbol = (
          sym,
          allowSameFile,
          visitedSyms = new Set(),
          visitedTsNodes = new Set(),
        ) => {
          const out = [];
          if (sym === undefined || checker === null || visitedSyms.has(sym)) {
            return out;
          }
          visitedSyms.add(sym);
          const aliasExpr = fnAliasExprMap.get(sym);
          if (aliasExpr !== undefined) {
            const aliasSym = getCalleeTsSymbol(unwrapExpr(aliasExpr));
            if (aliasSym !== undefined) {
              out.push(
                ...extractTsFunctionsFromSymbol(
                  aliasSym,
                  allowSameFile,
                  visitedSyms,
                  visitedTsNodes,
                ),
              );
            }
          }
          const resolved = unwrapAliasSymbol(sym);
          if (resolved === undefined) {
            return out;
          }
          if (resolved !== sym) {
            visitedSyms.add(resolved);
          }
          const decls =
            resolved.declarations ??
            (resolved.valueDeclaration !== undefined ? [resolved.valueDeclaration] : []);
          for (const decl of decls) {
            if (!isAllowedTsFnDecl(decl, allowSameFile)) {
              continue;
            }
            if (
              (ts.isFunctionDeclaration(decl) ||
                ts.isMethodDeclaration(decl) ||
                ts.isFunctionExpression(decl) ||
                ts.isArrowFunction(decl)) &&
              decl.body !== undefined
            ) {
              out.push(decl);
              continue;
            }
            if (
              (ts.isVariableDeclaration(decl) ||
                ts.isPropertyAssignment(decl) ||
                ts.isPropertyDeclaration(decl)) &&
              decl.initializer !== undefined
            ) {
              out.push(
                ...extractTsFunctionsFromTsExpr(
                  decl.initializer,
                  allowSameFile,
                  visitedSyms,
                  visitedTsNodes,
                ),
              );
              continue;
            }
            if (ts.isShorthandPropertyAssignment(decl)) {
              const valueSym = checker.getShorthandAssignmentValueSymbol(decl);
              if (valueSym !== undefined) {
                out.push(
                  ...extractTsFunctionsFromSymbol(
                    valueSym,
                    allowSameFile,
                    visitedSyms,
                    visitedTsNodes,
                  ),
                );
              }
            }
          }
          return out;
        };

        const collectTsBindingSyms = (nameNode, out) => {
          if (nameNode === undefined || nameNode === null) {
            return;
          }
          if (ts.isIdentifier(nameNode)) {
            const sym = getTsNodeSymbol(nameNode);
            if (sym !== undefined) {
              out.push(sym);
            }
            return;
          }
          if (ts.isObjectBindingPattern(nameNode) || ts.isArrayBindingPattern(nameNode)) {
            for (const elem of nameNode.elements) {
              if (ts.isBindingElement(elem)) {
                collectTsBindingSyms(elem.name, out);
              }
            }
          }
        };

        const collectTsFnParamSpecs = (fnNode) => {
          const specs = [];
          for (const param of fnNode.parameters ?? []) {
            const syms = [];
            collectTsBindingSyms(param.name, syms);
            specs.push({ syms, isRest: param.dotDotDotToken !== undefined });
          }
          return specs;
        };

        const collectTsFunctionReturns = (fnNode) => {
          const returns = [];
          if (fnNode?.body === undefined) {
            return returns;
          }
          if (!ts.isBlock(fnNode.body)) {
            returns.push(fnNode.body);
            return returns;
          }
          const walkRet = (node) => {
            if (
              node !== fnNode &&
              (ts.isFunctionDeclaration(node) ||
                ts.isFunctionExpression(node) ||
                ts.isArrowFunction(node) ||
                ts.isMethodDeclaration(node))
            ) {
              return;
            }
            if (ts.isReturnStatement(node) && node.expression !== undefined) {
              returns.push(node.expression);
              return;
            }
            if (ts.isYieldExpression(node) && node.expression !== undefined) {
              returns.push(node.expression);
            }
            ts.forEachChild(node, walkRet);
          };
          ts.forEachChild(fnNode.body, walkRet);
          return returns;
        };

        const collectTsLvalues = (rawNode, out) => {
          const node = unwrapTsExpr(rawNode);
          if (node === undefined || node === null) {
            return;
          }
          if (
            ts.isPropertyAccessExpression(node) ||
            ts.isElementAccessExpression(node) ||
            ts.isIdentifier(node)
          ) {
            out.push(node);
            return;
          }
          if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
            collectTsLvalues(node.left, out);
            return;
          }
          if (ts.isSpreadElement(node) || ts.isSpreadAssignment(node)) {
            collectTsLvalues(node.expression, out);
            return;
          }
          if (ts.isObjectLiteralExpression(node)) {
            for (const prop of node.properties) {
              if (ts.isPropertyAssignment(prop)) {
                collectTsLvalues(prop.initializer, out);
              } else if (ts.isShorthandPropertyAssignment(prop)) {
                out.push(prop.name);
              } else if (ts.isSpreadAssignment(prop)) {
                collectTsLvalues(prop.expression, out);
              }
            }
            return;
          }
          if (ts.isArrayLiteralExpression(node)) {
            for (const elem of node.elements) {
              collectTsLvalues(elem, out);
            }
          }
        };

        const tsFunctionMutatesArgs = (
          tsFn,
          taintedArgIndices,
          spreadFromIndex,
          depth = 0,
          activeFns = new Set(),
        ) => {
          if (
            checker === null ||
            depth > 5 ||
            activeFns.has(tsFn) ||
            tsFn?.body === undefined
          ) {
            return false;
          }
          const cacheKey = `${[...taintedArgIndices].sort((a, b) => a - b).join(",")}|${String(spreadFromIndex)}`;
          let fnCache = externalMutationCache.get(tsFn);
          if (depth === 0 && fnCache !== undefined && fnCache.has(cacheKey)) {
            return fnCache.get(cacheKey);
          }

          const taintedSyms = new Set();
          const params = tsFn.parameters ?? [];
          for (let idx = 0; idx < params.length; idx += 1) {
            const param = params[idx];
            const isRest = param.dotDotDotToken !== undefined;
            const paramTainted =
              taintedArgIndices.has(idx) ||
              (spreadFromIndex !== null && idx >= spreadFromIndex) ||
              (isRest &&
                ([...taintedArgIndices].some((argIdx) => argIdx >= idx) ||
                  spreadFromIndex !== null));
            if (paramTainted) {
              const syms = [];
              collectTsBindingSyms(param.name, syms);
              for (const sym of syms) {
                taintedSyms.add(sym);
              }
            }
          }
          if (taintedSyms.size === 0) {
            return false;
          }

          const nextActive = new Set(activeFns);
          nextActive.add(tsFn);

          const tsVarLinks = [];
          const tsCallLinks = [];
          const tsCallbackLinks = [];
          const tsLocalFnMap = new Map();
          const tsLocalFnReturns = new Map();
          const tsMutationSites = [];
          const tsSubCalls = [];
          const tsObjLocals = new Set(["Object"]);
          const tsReflectLocals = new Set(["Reflect"]);
          const tsObjMutators = new Set();
          const tsReflectMutators = new Set();

          const registerTsLocalFn = (fnNode, symCandidate) => {
            if (symCandidate === undefined) {
              return;
            }
            tsLocalFnMap.set(symCandidate, collectTsFnParamSpecs(fnNode));
            tsLocalFnReturns.set(symCandidate, collectTsFunctionReturns(fnNode));
          };

          const extractTsCallTargetAndArgs = (callNode) => {
            const callee = unwrapTsExpr(callNode.expression);
            if (callee === undefined || callee === null) {
              return null;
            }
            if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
              const methodName = tsPropNameOf(callee);
              if (methodName === "call") {
                const target = unwrapTsExpr(callee.expression);
                if (target !== undefined) {
                  return { target, args: [...callNode.arguments].slice(1) };
                }
              }
              if (methodName === "apply") {
                const target = unwrapTsExpr(callee.expression);
                const argList = callNode.arguments[1];
                if (target !== undefined) {
                  if (argList === undefined) {
                    return { target, args: [] };
                  }
                  const unwrappedList = unwrapTsExpr(argList);
                  if (unwrappedList !== undefined && ts.isArrayLiteralExpression(unwrappedList)) {
                    return { target, args: [...unwrappedList.elements] };
                  }
                  return { target, args: [argList], forceSpreadAll: true };
                }
              }
            }
            return { target: callee, args: [...callNode.arguments] };
          };

          const walkTsBody = (node) => {
            if (ts.isFunctionDeclaration(node) && node.name !== undefined && node !== tsFn) {
              registerTsLocalFn(node, getTsNodeSymbol(node.name));
            } else if (ts.isMethodDeclaration(node) && node !== tsFn) {
              const sym = getTsNodeSymbol(node.name) ?? node.symbol;
              registerTsLocalFn(node, sym);
            } else if (
              (ts.isPropertyAssignment(node) || ts.isPropertyDeclaration(node)) &&
              node.initializer !== undefined
            ) {
              const init = unwrapTsExpr(node.initializer);
              if (init !== undefined && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
                const sym = getTsNodeSymbol(node.name) ?? node.symbol;
                registerTsLocalFn(init, sym);
              }
            } else if (ts.isVariableDeclaration(node) && node.initializer !== undefined) {
              const init = unwrapTsExpr(node.initializer);
              if (init !== undefined && ts.isIdentifier(init) && ts.isIdentifier(node.name)) {
                if (tsObjLocals.has(init.text)) {
                  tsObjLocals.add(node.name.text);
                }
                if (tsReflectLocals.has(init.text)) {
                  tsReflectLocals.add(node.name.text);
                }
              }
              if (init !== undefined && ts.isIdentifier(init) && ts.isObjectBindingPattern(node.name)) {
                const fromObj = tsObjLocals.has(init.text);
                const fromReflect = tsReflectLocals.has(init.text);
                for (const elem of node.name.elements) {
                  if (!ts.isBindingElement(elem) || !ts.isIdentifier(elem.name)) {
                    continue;
                  }
                  const propKey =
                    elem.propertyName !== undefined
                      ? ts.isIdentifier(elem.propertyName)
                        ? elem.propertyName.text
                        : ts.isComputedPropertyName(elem.propertyName)
                          ? tsStaticStringOf(elem.propertyName.expression)
                          : tsStaticStringOf(elem.propertyName)
                      : elem.name.text;
                  if (fromObj && propKey !== null && OBJECT_MUTATORS.has(propKey)) {
                    tsObjMutators.add(elem.name.text);
                  }
                  if (fromReflect && propKey !== null && REFLECT_MUTATORS.has(propKey)) {
                    tsReflectMutators.add(elem.name.text);
                  }
                }
              }
              if (
                ts.isIdentifier(node.name) &&
                init !== undefined &&
                (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
              ) {
                registerTsLocalFn(init, getTsNodeSymbol(node.name));
              }
              const syms = [];
              collectTsBindingSyms(node.name, syms);
              for (const sym of syms) {
                tsVarLinks.push({ sym, expr: node.initializer });
              }
            } else if (
              ts.isBinaryExpression(node) &&
              node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
              node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
            ) {
              const lhs = unwrapTsExpr(node.left);
              if (lhs !== undefined) {
                if (ts.isIdentifier(lhs)) {
                  const sym = getTsNodeSymbol(lhs);
                  if (sym !== undefined) {
                    tsVarLinks.push({ sym, expr: node.right });
                  }
                } else if (ts.isPropertyAccessExpression(lhs) || ts.isElementAccessExpression(lhs)) {
                  const lhsSym = getTsNodeSymbol(lhs);
                  if (lhsSym !== undefined) {
                    tsVarLinks.push({ sym: lhsSym, expr: node.right });
                  }
                  let cur = unwrapTsExpr(lhs.expression);
                  while (cur !== undefined) {
                    const curSym = getTsNodeSymbol(cur);
                    if (curSym !== undefined) {
                      tsVarLinks.push({ sym: curSym, expr: node.right });
                    }
                    if (!ts.isPropertyAccessExpression(cur) && !ts.isElementAccessExpression(cur)) {
                      break;
                    }
                    cur = unwrapTsExpr(cur.expression);
                  }
                }
              }
              const lvalues = [];
              collectTsLvalues(node.left, lvalues);
              for (const lv of lvalues) {
                if (ts.isPropertyAccessExpression(lv) || ts.isElementAccessExpression(lv)) {
                  tsMutationSites.push(lv.expression);
                }
              }
            } else if (
              (ts.isPrefixUnaryExpression(node) &&
                (node.operator === ts.SyntaxKind.PlusPlusToken ||
                  node.operator === ts.SyntaxKind.MinusMinusToken)) ||
              (ts.isPostfixUnaryExpression(node) &&
                (node.operator === ts.SyntaxKind.PlusPlusToken ||
                  node.operator === ts.SyntaxKind.MinusMinusToken))
            ) {
              const operand = unwrapTsExpr(node.operand);
              if (
                operand !== undefined &&
                (ts.isPropertyAccessExpression(operand) || ts.isElementAccessExpression(operand))
              ) {
                tsMutationSites.push(operand.expression);
              }
            } else if (ts.isDeleteExpression(node)) {
              const expr = unwrapTsExpr(node.expression);
              if (
                expr !== undefined &&
                (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr))
              ) {
                tsMutationSites.push(expr.expression);
              }
            } else if (ts.isForOfStatement(node)) {
              if (ts.isVariableDeclarationList(node.initializer)) {
                for (const decl of node.initializer.declarations) {
                  const syms = [];
                  collectTsBindingSyms(decl.name, syms);
                  for (const sym of syms) {
                    tsVarLinks.push({ sym, expr: node.expression });
                  }
                }
              } else {
                const lvalues = [];
                collectTsLvalues(node.initializer, lvalues);
                for (const lv of lvalues) {
                  if (ts.isPropertyAccessExpression(lv) || ts.isElementAccessExpression(lv)) {
                    tsMutationSites.push(lv.expression);
                  } else if (ts.isIdentifier(lv)) {
                    const sym = getTsNodeSymbol(lv);
                    if (sym !== undefined) {
                      tsVarLinks.push({ sym, expr: node.expression });
                    }
                  }
                }
              }
            } else if (ts.isForInStatement(node)) {
              if (!ts.isVariableDeclarationList(node.initializer)) {
                const lvalues = [];
                collectTsLvalues(node.initializer, lvalues);
                for (const lv of lvalues) {
                  if (ts.isPropertyAccessExpression(lv) || ts.isElementAccessExpression(lv)) {
                    tsMutationSites.push(lv.expression);
                  }
                }
              }
            } else if (ts.isCallExpression(node)) {
              const callee = unwrapTsExpr(node.expression);
              const callInfo = extractTsCallTargetAndArgs(node);
              if (callInfo !== null) {
                if (ts.isArrowFunction(callInfo.target) || ts.isFunctionExpression(callInfo.target)) {
                  tsCallLinks.push({
                    paramSpecs: collectTsFnParamSpecs(callInfo.target),
                    args: callInfo.args,
                    forceSpreadAll: callInfo.forceSpreadAll === true,
                  });
                } else {
                  const targetSym = getTsNodeSymbol(callInfo.target);
                  if (targetSym !== undefined) {
                    tsCallLinks.push({
                      calleeSym: targetSym,
                      args: callInfo.args,
                      forceSpreadAll: callInfo.forceSpreadAll === true,
                    });
                  }
                  tsSubCalls.push({
                    calleeExpr: callInfo.target,
                    calleeSym: targetSym,
                    args: callInfo.args,
                    forceSpreadAll: callInfo.forceSpreadAll === true,
                  });
                }
              }
              let isMutator = false;
              if (callee !== undefined && ts.isIdentifier(callee)) {
                isMutator = tsObjMutators.has(callee.text) || tsReflectMutators.has(callee.text);
              } else if (
                callee !== undefined &&
                (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee))
              ) {
                const methodName = tsPropNameOf(callee);
                const obj = unwrapTsExpr(callee.expression);
                if (obj !== undefined && methodName !== null) {
                  let storedArgs = null;
                  if (methodName === "push" || methodName === "unshift") {
                    storedArgs = [...node.arguments];
                  } else if (methodName === "fill" || methodName === "add") {
                    storedArgs = [...node.arguments].slice(0, 1);
                  } else if (methodName === "splice") {
                    storedArgs = [...node.arguments].slice(2);
                  } else if (methodName === "set") {
                    storedArgs = [...node.arguments].slice(1, 2);
                  }
                  if (storedArgs !== null) {
                    let cur = obj;
                    while (cur !== undefined) {
                      const cSym = getTsNodeSymbol(cur);
                      if (cSym !== undefined) {
                        for (const arg of storedArgs) {
                          tsVarLinks.push({
                            sym: cSym,
                            expr: ts.isSpreadElement(arg) ? arg.expression : arg,
                          });
                        }
                      }
                      if (!ts.isPropertyAccessExpression(cur) && !ts.isElementAccessExpression(cur)) {
                        break;
                      }
                      cur = unwrapTsExpr(cur.expression);
                    }
                  }
                  const iterMethods = new Set([
                    "forEach",
                    "map",
                    "filter",
                    "find",
                    "findLast",
                    "some",
                    "every",
                    "flatMap",
                  ]);
                  const cb0 = unwrapTsExpr(node.arguments[0]);
                  const collectParamSymsAt = (fn, indices) => {
                    const outSyms = [];
                    for (const idx of indices) {
                      const p = fn.parameters?.[idx];
                      if (p !== undefined) {
                        collectTsBindingSyms(p.name, outSyms);
                      }
                    }
                    return outSyms;
                  };
                  if (iterMethods.has(methodName) && cb0 !== undefined) {
                    if (ts.isArrowFunction(cb0) || ts.isFunctionExpression(cb0)) {
                      tsCallbackLinks.push({
                        receiverExpr: callee.expression,
                        paramSyms: collectParamSymsAt(cb0, [0, 2]),
                      });
                    } else {
                      const cbSym = getTsNodeSymbol(cb0);
                      if (cbSym !== undefined) {
                        tsCallbackLinks.push({
                          receiverExpr: callee.expression,
                          fnSym: cbSym,
                          paramIndices: [0, 2],
                        });
                      }
                    }
                  } else if ((methodName === "then" || methodName === "catch") && cb0 !== undefined) {
                    const cbs =
                      methodName === "then" ? [cb0, unwrapTsExpr(node.arguments[1])] : [cb0];
                    for (const pcb of cbs) {
                      if (pcb === undefined) {
                        continue;
                      }
                      if (ts.isArrowFunction(pcb) || ts.isFunctionExpression(pcb)) {
                        tsCallbackLinks.push({
                          receiverExpr: callee.expression,
                          paramSyms: collectParamSymsAt(pcb, [0]),
                        });
                      } else {
                        const cbSym = getTsNodeSymbol(pcb);
                        if (cbSym !== undefined) {
                          tsCallbackLinks.push({
                            receiverExpr: callee.expression,
                            fnSym: cbSym,
                            paramIndices: [0],
                          });
                        }
                      }
                    }
                  }
                  if (ts.isIdentifier(obj)) {
                    if (
                      tsObjLocals.has(obj.text) &&
                      methodName === "assign" &&
                      node.arguments.length > 1
                    ) {
                      const assignTarget = unwrapTsExpr(node.arguments[0]);
                      if (assignTarget !== undefined && ts.isIdentifier(assignTarget)) {
                        const tSym = getTsNodeSymbol(assignTarget);
                        if (tSym !== undefined) {
                          for (const src of [...node.arguments].slice(1)) {
                            tsVarLinks.push({
                              sym: tSym,
                              expr: ts.isSpreadElement(src) ? src.expression : src,
                            });
                          }
                        }
                      }
                    }
                    if (tsObjLocals.has(obj.text) && OBJECT_MUTATORS.has(methodName)) {
                      isMutator = true;
                    } else if (tsReflectLocals.has(obj.text) && REFLECT_MUTATORS.has(methodName)) {
                      isMutator = true;
                    }
                  }
                }
              }
              if (isMutator && node.arguments.length > 0) {
                tsMutationSites.push(node.arguments[0]);
              }
            }
            ts.forEachChild(node, walkTsBody);
          };
          walkTsBody(tsFn.body);

          const isTsExprTainted = (rawNode, visited = new Set()) => {
            const node = unwrapTsExpr(rawNode);
            if (node === undefined || node === null || visited.has(node)) {
              return false;
            }
            visited.add(node);
            if (ts.isIdentifier(node)) {
              const sym = getTsNodeSymbol(node);
              return sym !== undefined && taintedSyms.has(sym);
            }
            if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
              const sym = getTsNodeSymbol(node);
              if (sym !== undefined && taintedSyms.has(sym)) {
                return true;
              }
              return isTsExprTainted(node.expression, visited);
            }
            if (ts.isAwaitExpression(node) || ts.isYieldExpression(node)) {
              return node.expression !== undefined && isTsExprTainted(node.expression, visited);
            }
            if (ts.isArrayLiteralExpression(node)) {
              return node.elements.some((elem) =>
                ts.isSpreadElement(elem)
                  ? isTsExprTainted(elem.expression, visited)
                  : isTsExprTainted(elem, visited),
              );
            }
            if (ts.isObjectLiteralExpression(node)) {
              return node.properties.some((prop) => {
                if (ts.isSpreadAssignment(prop)) {
                  return isTsExprTainted(prop.expression, visited);
                }
                if (ts.isPropertyAssignment(prop)) {
                  return isTsExprTainted(prop.initializer, visited);
                }
                if (ts.isShorthandPropertyAssignment(prop)) {
                  return isTsExprTainted(prop.name, visited);
                }
                return false;
              });
            }
            if (ts.isConditionalExpression(node)) {
              return (
                isTsExprTainted(node.whenTrue, visited) || isTsExprTainted(node.whenFalse, visited)
              );
            }
            if (ts.isBinaryExpression(node)) {
              const op = node.operatorToken.kind;
              if (
                op === ts.SyntaxKind.BarBarToken ||
                op === ts.SyntaxKind.AmpersandAmpersandToken ||
                op === ts.SyntaxKind.QuestionQuestionToken
              ) {
                return isTsExprTainted(node.left, visited) || isTsExprTainted(node.right, visited);
              }
              if (op === ts.SyntaxKind.CommaToken) {
                return isTsExprTainted(node.right, visited);
              }
            }
            if (ts.isNewExpression(node)) {
              return (node.arguments ?? []).some((arg) =>
                isTsExprTainted(ts.isSpreadElement(arg) ? arg.expression : arg, visited),
              );
            }
            if (ts.isCallExpression(node)) {
              for (const arg of node.arguments) {
                if (isTsExprTainted(ts.isSpreadElement(arg) ? arg.expression : arg, visited)) {
                  return true;
                }
              }
              const callee = unwrapTsExpr(node.expression);
              if (callee !== undefined) {
                if (ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) {
                  if (collectTsFunctionReturns(callee).some((ret) => isTsExprTainted(ret, visited))) {
                    return true;
                  }
                }
                const calleeSym = getTsNodeSymbol(callee);
                if (calleeSym !== undefined) {
                  const rets = tsLocalFnReturns.get(calleeSym);
                  if (rets !== undefined && rets.some((ret) => isTsExprTainted(ret, visited))) {
                    return true;
                  }
                }
                if (
                  (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) &&
                  isTsExprTainted(callee.expression, visited)
                ) {
                  return true;
                }
              }
            }
            return false;
          };

          let changed = true;
          while (changed) {
            changed = false;
            for (const link of tsVarLinks) {
              if (!taintedSyms.has(link.sym) && isTsExprTainted(link.expr)) {
                taintedSyms.add(link.sym);
                changed = true;
              }
            }
            for (const call of tsCallLinks) {
              const paramSpecs =
                call.paramSpecs ??
                (call.calleeSym !== undefined ? tsLocalFnMap.get(call.calleeSym) : undefined);
              if (paramSpecs === undefined) {
                continue;
              }
              let callSpreadFrom = call.forceSpreadAll ? 0 : null;
              for (let argIdx = 0; argIdx < call.args.length; argIdx += 1) {
                const arg = call.args[argIdx];
                const isSpread = ts.isSpreadElement(arg);
                const rawArg = isSpread ? arg.expression : arg;
                if (!isTsExprTainted(rawArg)) {
                  continue;
                }
                if (isSpread && callSpreadFrom === null) {
                  callSpreadFrom = argIdx;
                }
                for (let pIdx = 0; pIdx < paramSpecs.length; pIdx += 1) {
                  const spec = paramSpecs[pIdx];
                  const matches =
                    pIdx === argIdx ||
                    (callSpreadFrom !== null && pIdx >= callSpreadFrom) ||
                    (spec.isRest && (argIdx >= pIdx || callSpreadFrom !== null));
                  if (!matches) {
                    continue;
                  }
                  for (const pSym of spec.syms) {
                    if (!taintedSyms.has(pSym)) {
                      taintedSyms.add(pSym);
                      changed = true;
                    }
                  }
                }
              }
            }
            for (const cb of tsCallbackLinks) {
              if (!isTsExprTainted(cb.receiverExpr)) {
                continue;
              }
              if (Array.isArray(cb.paramSyms)) {
                for (const pSym of cb.paramSyms) {
                  if (!taintedSyms.has(pSym)) {
                    taintedSyms.add(pSym);
                    changed = true;
                  }
                }
              } else if (cb.fnSym !== undefined && Array.isArray(cb.paramIndices)) {
                const paramSpecs = tsLocalFnMap.get(cb.fnSym);
                if (paramSpecs !== undefined) {
                  for (const idx of cb.paramIndices) {
                    for (const pSym of paramSpecs[idx]?.syms ?? []) {
                      if (!taintedSyms.has(pSym)) {
                        taintedSyms.add(pSym);
                        changed = true;
                      }
                    }
                  }
                }
              }
            }
          }

          let mutates = tsMutationSites.some((target) => isTsExprTainted(target));
          if (!mutates) {
            for (const sub of tsSubCalls) {
              if (sub.calleeSym !== undefined && tsLocalFnMap.has(sub.calleeSym)) {
                continue;
              }
              const subTainted = new Set();
              let subSpreadFrom = sub.forceSpreadAll ? 0 : null;
              for (let argIdx = 0; argIdx < sub.args.length; argIdx += 1) {
                const arg = sub.args[argIdx];
                const isSpread = ts.isSpreadElement(arg);
                const rawArg = isSpread ? arg.expression : arg;
                if (isTsExprTainted(rawArg)) {
                  subTainted.add(argIdx);
                  if (isSpread && subSpreadFrom === null) {
                    subSpreadFrom = argIdx;
                  }
                }
              }
              if (subTainted.size === 0 && subSpreadFrom === null) {
                continue;
              }
              const targetFns =
                sub.calleeSym !== undefined
                  ? extractTsFunctionsFromSymbol(sub.calleeSym, true)
                  : extractTsFunctionsFromTsExpr(sub.calleeExpr, true);
              if (
                targetFns.some((targetFn) =>
                  tsFunctionMutatesArgs(targetFn, subTainted, subSpreadFrom, depth + 1, nextActive),
                )
              ) {
                mutates = true;
                break;
              }
            }
          }

          if (depth === 0) {
            if (fnCache === undefined) {
              fnCache = new Map();
              externalMutationCache.set(tsFn, fnCache);
            }
            fnCache.set(cacheKey, mutates);
          }
          return mutates;
        };

        const isContextOrLayerFile = (fileName) =>
          /[\\/]node_modules[\\/](?:effect[\\/]dist[\\/](?:Context|Layer)|zod)[\\/]/i.test(
            fileName,
          );

        const isContextServiceType = (type) => {
          if (checker === null || type === null || type === undefined) {
            return false;
          }
          if (typeof type.isUnion === "function" && type.isUnion()) {
            return (type.types ?? []).some((t) => isContextServiceType(t));
          }
          if (checker.getPropertyOfType(type, "~effect/Context/Service") !== undefined) {
            return true;
          }
          const props = type.getProperties?.() ?? [];
          return props.some((prop) =>
            (prop.declarations ?? []).some((decl) =>
              /[\\/]node_modules[\\/]effect[\\/]dist[\\/]Context\.d\.ts$/i.test(
                decl?.getSourceFile?.()?.fileName ?? "",
              ),
            ),
          );
        };

        const isProtectedFrameworkOrExternalType = (type, includeExternalSrc) => {
          if (checker === null || type === null || type === undefined) {
            return false;
          }
          if (typeof type.isUnion === "function" && type.isUnion()) {
            return (type.types ?? []).some((t) =>
              isProtectedFrameworkOrExternalType(t, includeExternalSrc),
            );
          }
          if (isContextServiceType(type)) {
            return true;
          }
          if (checker.getPropertyOfType(type, "~effect/Layer") !== undefined) {
            return true;
          }
          const syms = [type.symbol, type.aliasSymbol].filter(Boolean);
          for (const sym of syms) {
            const decls =
              sym.declarations ?? (sym.valueDeclaration !== undefined ? [sym.valueDeclaration] : []);
            for (const decl of decls) {
              const fileName = decl?.getSourceFile?.()?.fileName ?? "";
              if (isContextOrLayerFile(fileName)) {
                return true;
              }
              if (includeExternalSrc) {
                const norm = normalizeFsPath(fileName).replaceAll("\\", "/");
                if (norm !== currentFileNorm && norm.includes("/src/")) {
                  return true;
                }
              }
            }
          }
          return false;
        };

        const isParameterSymbol = (sym) => {
          if (sym === undefined) {
            return false;
          }
          const decls =
            sym.declarations ?? (sym.valueDeclaration !== undefined ? [sym.valueDeclaration] : []);
          return decls.some((decl) => decl?.parent !== undefined && decl?.initializer === undefined && decl?.name !== undefined && Array.isArray(decl?.parent?.parameters) && decl.parent.parameters.includes(decl));
        };

        const isImportBindingSymbol = (sym) => {
          if (sym === undefined) {
            return false;
          }
          if ((sym.flags & TS_SYMBOL_FLAGS.Alias) !== 0 && checker !== null) {
            const aliased = checker.getAliasedSymbol(sym);
            const aliasedDecls =
              aliased?.declarations ??
              (aliased?.valueDeclaration !== undefined ? [aliased.valueDeclaration] : []);
            if (
              aliasedDecls.some((decl) => {
                const sf = decl?.getSourceFile?.()?.fileName;
                return sf !== undefined && normalizeFsPath(sf).replaceAll("\\", "/") !== currentFileNorm;
              })
            ) {
              return true;
            }
          }
          return false;
        };

        const collectPatternIdentifiers = (pattern, out) => {
          if (pattern === null || pattern === undefined) {
            return;
          }
          if (pattern.type === "Identifier") {
            out.push(pattern);
            return;
          }
          if (pattern.type === "AssignmentPattern") {
            collectPatternIdentifiers(pattern.left, out);
            return;
          }
          if (pattern.type === "RestElement") {
            collectPatternIdentifiers(pattern.argument, out);
            return;
          }
          if (pattern.type === "ArrayPattern") {
            for (const elem of pattern.elements) {
              collectPatternIdentifiers(elem, out);
            }
            return;
          }
          if (pattern.type === "ObjectPattern") {
            for (const prop of pattern.properties) {
              collectPatternIdentifiers(prop.type === "Property" ? prop.value : prop.argument, out);
            }
          }
        };

        const collectLvalues = (pattern, out) => {
          if (pattern === null || pattern === undefined) {
            return;
          }
          if (pattern.type === "Identifier" || pattern.type === "MemberExpression") {
            out.push(pattern);
            return;
          }
          if (pattern.type === "AssignmentPattern") {
            collectLvalues(pattern.left, out);
            return;
          }
          if (pattern.type === "RestElement") {
            collectLvalues(pattern.argument, out);
            return;
          }
          if (pattern.type === "ArrayPattern") {
            for (const elem of pattern.elements) {
              collectLvalues(elem, out);
            }
            return;
          }
          if (pattern.type === "ObjectPattern") {
            for (const prop of pattern.properties) {
              collectLvalues(prop.type === "Property" ? prop.value : prop.argument, out);
            }
          }
        };

        const collectFunctionReturns = (fnNode) => {
          const returns = [];
          if (fnNode === null || fnNode === undefined) {
            return returns;
          }
          if (fnNode.body?.type !== "BlockStatement") {
            if (fnNode.body !== undefined) {
              returns.push(fnNode.body);
            }
            return returns;
          }
          const walkBody = (stmt) => {
            if (stmt === null || stmt === undefined || typeof stmt !== "object") {
              return;
            }
            if (FUNCTION_NODE_TYPES.has(stmt.type) && stmt !== fnNode) {
              return;
            }
            if (stmt.type === "ReturnStatement" && stmt.argument !== null) {
              returns.push(stmt.argument);
              return;
            }
            if (
              stmt.type === "YieldExpression" &&
              stmt.argument !== null &&
              stmt.argument !== undefined
            ) {
              returns.push(stmt.argument);
            }
            for (const [key, value] of Object.entries(stmt)) {
              if (key === "parent") {
                continue;
              }
              if (Array.isArray(value)) {
                for (const child of value) {
                  walkBody(child);
                }
              } else if (value !== null && typeof value === "object") {
                walkBody(value);
              }
            }
          };
          walkBody(fnNode.body);
          return returns;
        };

        const collectPromiseResolveArgs = (fnNode) => {
          const resolved = [];
          const param0 = fnNode?.params?.[0];
          const resolveId =
            param0?.type === "Identifier"
              ? param0
              : param0?.type === "AssignmentPattern" && param0.left?.type === "Identifier"
                ? param0.left
                : null;
          if (resolveId === null || fnNode.body === undefined) {
            return resolved;
          }
          const resolveName = resolveId.name;
          const resolveSym = getTsSymbol(resolveId);
          const walk = (node) => {
            if (node === null || node === undefined || typeof node !== "object") {
              return;
            }
            if (node.type === "CallExpression") {
              const callee = unwrapExpr(node.callee);
              if (callee?.type === "Identifier") {
                const calleeSym = getTsSymbol(callee);
                const matches =
                  resolveSym !== undefined && calleeSym !== undefined
                    ? calleeSym === resolveSym
                    : callee.name === resolveName;
                if (matches && node.arguments.length > 0) {
                  const arg0 = node.arguments[0];
                  resolved.push(arg0.type === "SpreadElement" ? arg0.argument : arg0);
                }
              }
            }
            for (const [key, value] of Object.entries(node)) {
              if (key === "parent") {
                continue;
              }
              if (Array.isArray(value)) {
                for (const child of value) {
                  walk(child);
                }
              } else if (value !== null && typeof value === "object") {
                walk(value);
              }
            }
          };
          walk(fnNode.body);
          return resolved;
        };

        const isProtectedExpr = (rawNode, visited = new Set()) => {
          const node = unwrapExpr(rawNode);
          if (node === null || node === undefined || visited.has(node)) {
            return false;
          }
          visited.add(node);

          if (node.type === "YieldExpression") {
            if (node.argument === null || node.argument === undefined) {
              return false;
            }
            if (isProtectedExpr(node.argument, visited)) {
              return true;
            }
            const argType = getTsType(node.argument);
            return isContextServiceType(argType);
          }

          if (node.type === "AwaitExpression") {
            return isProtectedExpr(node.argument, visited);
          }

          if (node.type === "Identifier") {
            if (importedNames.has(node.name)) {
              return true;
            }
            const sym = getTsSymbol(node);
            if (sym !== undefined) {
              if (protectedSymbols.has(sym) || isImportBindingSymbol(sym)) {
                return true;
              }
              const exprType = getTsType(node);
              if (isProtectedFrameworkOrExternalType(exprType, isParameterSymbol(sym))) {
                return true;
              }
            }
            return false;
          }

          if (node.type === "MemberExpression") {
            const sym = getTsSymbol(node);
            if (sym !== undefined) {
              if (protectedSymbols.has(sym) || isImportBindingSymbol(sym)) {
                return true;
              }
              const propDecl = sym.valueDeclaration ?? sym.declarations?.[0];
              if (
                propDecl !== undefined &&
                propDecl.initializer !== undefined &&
                normalizeFsPath(propDecl.getSourceFile?.()?.fileName ?? "").replaceAll("\\", "/") ===
                  currentFileNorm
              ) {
                const initEstree = services.tsNodeToESTreeNodeMap?.get(propDecl.initializer);
                if (initEstree !== undefined) {
                  return isProtectedExpr(initEstree, visited);
                }
              }
            }
            return isProtectedExpr(node.object, visited);
          }

          if (node.type === "ArrayExpression") {
            return node.elements.some((elem) => {
              if (elem === null || elem === undefined) {
                return false;
              }
              return elem.type === "SpreadElement"
                ? isProtectedExpr(elem.argument, visited)
                : isProtectedExpr(elem, visited);
            });
          }

          if (node.type === "ObjectExpression") {
            return node.properties.some((prop) =>
              prop.type === "SpreadElement"
                ? isProtectedExpr(prop.argument, visited)
                : isProtectedExpr(prop.value, visited),
            );
          }

          if (node.type === "ConditionalExpression") {
            return (
              isProtectedExpr(node.consequent, visited) ||
              isProtectedExpr(node.alternate, visited)
            );
          }

          if (node.type === "LogicalExpression") {
            return isProtectedExpr(node.left, visited) || isProtectedExpr(node.right, visited);
          }

          if (node.type === "SequenceExpression") {
            const last = node.expressions[node.expressions.length - 1];
            return isProtectedExpr(last, visited);
          }

          if (node.type === "NewExpression") {
            return (node.arguments ?? []).some((arg) => {
              const rawArg = arg.type === "SpreadElement" ? arg.argument : arg;
              if (isProtectedExpr(rawArg, visited)) {
                return true;
              }
              const fn = unwrapExpr(rawArg);
              if (
                fn !== null &&
                fn !== undefined &&
                (fn.type === "ArrowFunctionExpression" || fn.type === "FunctionExpression")
              ) {
                if (collectPromiseResolveArgs(fn).some((val) => isProtectedExpr(val, visited))) {
                  return true;
                }
                if (collectFunctionReturns(fn).some((ret) => isProtectedExpr(ret, visited))) {
                  return true;
                }
              }
              return false;
            });
          }

          if (node.type === "CallExpression") {
            const callee = unwrapExpr(node.callee);
            if (isPackageImportCallee(callee)) {
              return true;
            }
            if (
              callee?.type === "ArrowFunctionExpression" ||
              callee?.type === "FunctionExpression"
            ) {
              if (collectFunctionReturns(callee).some((ret) => isProtectedExpr(ret, visited))) {
                return true;
              }
            }
            for (const arg of node.arguments ?? []) {
              const rawArg = arg.type === "SpreadElement" ? arg.argument : arg;
              if (isProtectedExpr(rawArg, visited)) {
                return true;
              }
            }
            const calleeTargets = fnTargetsOfExpr(callee);
            if (
              calleeTargets.localFns.some((fnInfo) =>
                fnInfo.returns.some((ret) => isProtectedExpr(ret, visited)),
              )
            ) {
              return true;
            }
            if (
              callee?.type === "Identifier" &&
              callee.name === "structuredClone" &&
              node.arguments.length > 0 &&
              isProtectedExpr(node.arguments[0], visited)
            ) {
              return true;
            }
            if (callee?.type === "MemberExpression") {
              const methodName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              const receiver = unwrapExpr(callee.object);
              const receiverPropagatingMethods = new Set([
                "at",
                "slice",
                "find",
                "findLast",
                "get",
                "pop",
                "shift",
                "values",
                "entries",
                "keys",
                "pipe",
                "concat",
                "flat",
                "flatMap",
                "toReversed",
                "toSorted",
                "toSpliced",
                "with",
                "filter",
                "map",
                "reduce",
                "reduceRight",
                "deref",
                "next",
              ]);
              if (
                methodName !== null &&
                receiverPropagatingMethods.has(methodName) &&
                isProtectedExpr(callee.object, visited)
              ) {
                return true;
              }
              if (
                (methodName === "concat" || methodName === "with") &&
                (node.arguments ?? []).some((arg) =>
                  isProtectedExpr(arg.type === "SpreadElement" ? arg.argument : arg, visited),
                )
              ) {
                return true;
              }
              if (
                methodName === "toSpliced" &&
                (node.arguments ?? []).slice(2).some((arg) =>
                  isProtectedExpr(arg.type === "SpreadElement" ? arg.argument : arg, visited),
                )
              ) {
                return true;
              }
              if (
                methodName === "reduce" ||
                methodName === "reduceRight" ||
                methodName === "flatMap" ||
                methodName === "map"
              ) {
                if (
                  (methodName === "reduce" || methodName === "reduceRight") &&
                  node.arguments[1] !== undefined &&
                  isProtectedExpr(node.arguments[1], visited)
                ) {
                  return true;
                }
                const cb = unwrapExpr(node.arguments[0]);
                if (cb !== null && cb !== undefined) {
                  if (cb.type === "ArrowFunctionExpression" || cb.type === "FunctionExpression") {
                    if (collectFunctionReturns(cb).some((ret) => isProtectedExpr(ret, visited))) {
                      return true;
                    }
                  } else {
                    const cbSym = getTsSymbol(cb);
                    if (cbSym !== undefined) {
                      const cbReturns = localFunctionReturns.get(cbSym);
                      if (
                        cbReturns !== undefined &&
                        cbReturns.some((ret) => isProtectedExpr(ret, visited))
                      ) {
                        return true;
                      }
                    }
                  }
                }
              }
              if (methodName === "finally") {
                return isProtectedExpr(callee.object, visited);
              }
              if (methodName === "then" || methodName === "catch") {
                if (isProtectedExpr(callee.object, visited)) {
                  return true;
                }
                const cbCount = methodName === "then" ? 2 : 1;
                for (const rawCb of (node.arguments ?? []).slice(0, cbCount)) {
                  const cb = unwrapExpr(rawCb);
                  if (cb === null || cb === undefined) {
                    continue;
                  }
                  if (cb.type === "ArrowFunctionExpression" || cb.type === "FunctionExpression") {
                    if (collectFunctionReturns(cb).some((ret) => isProtectedExpr(ret, visited))) {
                      return true;
                    }
                  } else {
                    const cbSym = getTsSymbol(cb);
                    if (cbSym !== undefined) {
                      const cbReturns = localFunctionReturns.get(cbSym);
                      if (
                        cbReturns !== undefined &&
                        cbReturns.some((ret) => isProtectedExpr(ret, visited))
                      ) {
                        return true;
                      }
                    }
                  }
                }
              }
              if (
                receiver?.type === "Identifier" &&
                aliasedObjectLocals.has(receiver.name) &&
                (methodName === "values" ||
                  methodName === "entries" ||
                  methodName === "fromEntries") &&
                node.arguments.length > 0 &&
                isProtectedExpr(node.arguments[0], visited)
              ) {
                return true;
              }
              if (
                receiver?.type === "Identifier" &&
                aliasedObjectLocals.has(receiver.name) &&
                methodName === "assign" &&
                node.arguments.slice(1).some((arg) =>
                  isProtectedExpr(arg.type === "SpreadElement" ? arg.argument : arg, visited),
                )
              ) {
                return true;
              }
              if (
                receiver?.type === "Identifier" &&
                receiver.name === "Promise" &&
                (methodName === "resolve" ||
                  methodName === "all" ||
                  methodName === "allSettled" ||
                  methodName === "race" ||
                  methodName === "any") &&
                node.arguments.length > 0 &&
                isProtectedExpr(node.arguments[0], visited)
              ) {
                return true;
              }
              if (
                receiver?.type === "Identifier" &&
                receiver.name === "Array" &&
                methodName === "from" &&
                node.arguments.length > 0 &&
                isProtectedExpr(node.arguments[0], visited)
              ) {
                return true;
              }
              if (
                receiver?.type === "Identifier" &&
                receiver.name === "Array" &&
                methodName === "of" &&
                (node.arguments ?? []).some((arg) =>
                  isProtectedExpr(arg.type === "SpreadElement" ? arg.argument : arg, visited),
                )
              ) {
                return true;
              }
              if (methodName === "succeed" || methodName === "some" || methodName === "getOrThrow") {
                const arg0 = node.arguments[0];
                if (arg0 !== undefined && isProtectedExpr(arg0, visited)) {
                  return true;
                }
              }
              if (methodName === "sync") {
                const thunk = unwrapExpr(node.arguments[0]);
                if (
                  thunk !== null &&
                  thunk !== undefined &&
                  (thunk.type === "ArrowFunctionExpression" || thunk.type === "FunctionExpression") &&
                  collectFunctionReturns(thunk).some((ret) => isProtectedExpr(ret, visited))
                ) {
                  return true;
                }
              }
              if (methodName === "getOrElse") {
                const arg0 = node.arguments[0];
                if (arg0 !== undefined && isProtectedExpr(arg0, visited)) {
                  return true;
                }
                const fallback = unwrapExpr(node.arguments[1]);
                if (
                  fallback !== null &&
                  fallback !== undefined &&
                  (fallback.type === "ArrowFunctionExpression" ||
                    fallback.type === "FunctionExpression") &&
                  collectFunctionReturns(fallback).some((ret) => isProtectedExpr(ret, visited))
                ) {
                  return true;
                }
              }
            }
            return false;
          }

          return false;
        };

        const collectFunctionParamSpecs = (fnNode) => {
          const paramSpecs = [];
          for (const param of fnNode?.params ?? []) {
            const ids = [];
            collectPatternIdentifiers(param, ids);
            const syms = ids.map((id) => getTsSymbol(id)).filter(Boolean);
            paramSpecs.push({ syms, isRest: param.type === "RestElement" });
          }
          return paramSpecs;
        };

        const registerFunction = (fnNode, ...idNodes) => {
          const syms = [];
          for (const idNode of idNodes) {
            if (idNode === null || idNode === undefined) {
              continue;
            }
            const sym = getTsSymbol(idNode);
            if (sym !== undefined) {
              syms.push(sym);
            }
            const tsNode = services?.esTreeNodeToTSNodeMap?.get(idNode);
            if (tsNode?.symbol !== undefined) {
              syms.push(tsNode.symbol);
            }
          }
          if (syms.length === 0) {
            return;
          }
          const paramSpecs = collectFunctionParamSpecs(fnNode);
          const returns = collectFunctionReturns(fnNode);
          for (const fnSym of syms) {
            localFunctionMap.set(fnSym, paramSpecs);
            localFunctionReturns.set(fnSym, returns);
          }
        };

        const resolveLocalFunctionBySymbol = (sym, visitedSyms = new Set()) => {
          if (sym === undefined || visitedSyms.has(sym)) {
            return null;
          }
          visitedSyms.add(sym);
          const directParams = localFunctionMap.get(sym);
          if (directParams !== undefined) {
            return {
              paramSpecs: directParams,
              returns: localFunctionReturns.get(sym) ?? [],
            };
          }
          const aliasExpr = fnAliasExprMap.get(sym);
          if (aliasExpr !== undefined) {
            const unwrappedAlias = unwrapExpr(aliasExpr);
            if (
              unwrappedAlias?.type === "ArrowFunctionExpression" ||
              unwrappedAlias?.type === "FunctionExpression"
            ) {
              return {
                paramSpecs: collectFunctionParamSpecs(unwrappedAlias),
                returns: collectFunctionReturns(unwrappedAlias),
              };
            }
            const aliasSym = getCalleeTsSymbol(unwrappedAlias);
            if (aliasSym !== undefined) {
              const found = resolveLocalFunctionBySymbol(aliasSym, visitedSyms);
              if (found !== null) {
                return found;
              }
            }
          }
          const resolved = unwrapAliasSymbol(sym);
          if (resolved !== undefined && resolved !== sym) {
            const resolvedParams = localFunctionMap.get(resolved);
            if (resolvedParams !== undefined) {
              return {
                paramSpecs: resolvedParams,
                returns: localFunctionReturns.get(resolved) ?? [],
              };
            }
          }
          const targetSym = resolved ?? sym;
          const decls =
            targetSym.declarations ??
            (targetSym.valueDeclaration !== undefined ? [targetSym.valueDeclaration] : []);
          for (const decl of decls) {
            const sf = decl?.getSourceFile?.();
            if (
              sf === undefined ||
              normalizeFsPath(sf.fileName).replaceAll("\\", "/") !== currentFileNorm
            ) {
              continue;
            }
            const estreeDecl = services?.tsNodeToESTreeNodeMap?.get(decl);
            if (estreeDecl === undefined) {
              continue;
            }
            let fnNode = null;
            if (estreeDecl.type === "FunctionDeclaration") {
              fnNode = estreeDecl;
            } else if (estreeDecl.type === "VariableDeclarator") {
              const init = unwrapExpr(estreeDecl.init);
              if (init?.type === "ArrowFunctionExpression" || init?.type === "FunctionExpression") {
                fnNode = init;
              }
            } else if (
              estreeDecl.type === "Property" ||
              estreeDecl.type === "MethodDefinition" ||
              estreeDecl.type === "PropertyDefinition"
            ) {
              const val = unwrapExpr(estreeDecl.value);
              if (val?.type === "ArrowFunctionExpression" || val?.type === "FunctionExpression") {
                fnNode = val;
              }
            }
            if (fnNode !== null) {
              const paramSpecs = collectFunctionParamSpecs(fnNode);
              const returns = collectFunctionReturns(fnNode);
              localFunctionMap.set(sym, paramSpecs);
              localFunctionReturns.set(sym, returns);
              localFunctionMap.set(targetSym, paramSpecs);
              localFunctionReturns.set(targetSym, returns);
              return { paramSpecs, returns };
            }
          }
          return null;
        };

        const isPackageImportCallee = (rawExpr, seen = new Set()) => {
          let cur = unwrapExpr(rawExpr);
          while (cur !== null && cur !== undefined) {
            if (seen.has(cur)) {
              return false;
            }
            seen.add(cur);
            if (cur.type === "MemberExpression") {
              cur = unwrapExpr(cur.object);
              continue;
            }
            if (cur.type === "Identifier") {
              if (packageImportedNames.has(cur.name)) {
                return true;
              }
              const sym = getTsSymbol(cur);
              if (sym !== undefined) {
                if (packageImportSymbols.has(sym)) {
                  return true;
                }
                const aliasExpr = fnAliasExprMap.get(sym);
                if (aliasExpr !== undefined) {
                  cur = unwrapExpr(aliasExpr);
                  continue;
                }
              }
            }
            return false;
          }
          return false;
        };

        const getInlineFnInfo = (fnNode) => {
          let info = inlineFnInfoCache.get(fnNode);
          if (info === undefined) {
            info = {
              paramSpecs: collectFunctionParamSpecs(fnNode),
              returns: collectFunctionReturns(fnNode),
            };
            inlineFnInfoCache.set(fnNode, info);
          }
          return info;
        };

        const isDeclarationInDtsOrNodeModules = (sym) => {
          const resolved = unwrapAliasSymbol(sym) ?? sym;
          const decls =
            resolved.declarations ??
            (resolved.valueDeclaration !== undefined ? [resolved.valueDeclaration] : []);
          if (decls.length === 0) {
            return false;
          }
          return decls.every((decl) => {
            const sf = decl?.getSourceFile?.();
            if (sf === undefined) {
              return false;
            }
            if (sf.isDeclarationFile) {
              return true;
            }
            const norm = normalizeFsPath(sf.fileName).replaceAll("\\", "/");
            return /(?:^|\/)node_modules\//i.test(norm);
          });
        };

        const collectPropFromObjectNode = (
          rawObj,
          propName,
          result,
          visitedNodes,
          visitedSyms,
          seenObj = new Set(),
        ) => {
          const obj = unwrapExpr(rawObj);
          if (obj === null || obj === undefined || seenObj.has(obj)) {
            return;
          }
          seenObj.add(obj);
          if (obj.type === "ObjectExpression") {
            for (const prop of obj.properties) {
              if (prop.type === "SpreadElement") {
                collectPropFromObjectNode(
                  prop.argument,
                  propName,
                  result,
                  visitedNodes,
                  visitedSyms,
                  seenObj,
                );
                continue;
              }
              const key =
                !prop.computed && prop.key.type === "Identifier"
                  ? prop.key.name
                  : staticStringOf(prop.key);
              if (key === propName) {
                collectFnTargets(prop.value, result, visitedNodes, visitedSyms);
              }
            }
            return;
          }
          if (obj.type === "Identifier") {
            const objSym = getTsSymbol(obj);
            if (objSym !== undefined) {
              const linked = fnExprLinksBySym.get(objSym);
              if (linked !== undefined) {
                for (const expr of linked) {
                  collectPropFromObjectNode(
                    expr,
                    propName,
                    result,
                    visitedNodes,
                    visitedSyms,
                    seenObj,
                  );
                }
              }
            }
            return;
          }
          if (obj.type === "ConditionalExpression") {
            collectPropFromObjectNode(
              obj.consequent,
              propName,
              result,
              visitedNodes,
              visitedSyms,
              seenObj,
            );
            collectPropFromObjectNode(
              obj.alternate,
              propName,
              result,
              visitedNodes,
              visitedSyms,
              seenObj,
            );
            return;
          }
          if (obj.type === "LogicalExpression") {
            collectPropFromObjectNode(
              obj.left,
              propName,
              result,
              visitedNodes,
              visitedSyms,
              seenObj,
            );
            collectPropFromObjectNode(
              obj.right,
              propName,
              result,
              visitedNodes,
              visitedSyms,
              seenObj,
            );
          }
        };

        const collectFnTargetsFromSymbol = (sym, result, visitedNodes, visitedSyms) => {
          if (sym === undefined || visitedSyms.has(sym)) {
            return;
          }
          visitedSyms.add(sym);

          const localInfo = resolveLocalFunctionBySymbol(sym);
          if (localInfo !== null && !result.localSet.has(localInfo.paramSpecs)) {
            result.localSet.add(localInfo.paramSpecs);
            result.localFns.push(localInfo);
          }

          const extFns = extractTsFunctionsFromSymbol(sym, false);
          for (const tsFn of extFns) {
            if (!result.externalSet.has(tsFn)) {
              result.externalSet.add(tsFn);
              result.externalTsFns.push(tsFn);
            }
          }

          const aliasExpr = fnAliasExprMap.get(sym);
          if (aliasExpr !== undefined) {
            collectFnTargets(aliasExpr, result, visitedNodes, visitedSyms);
          }

          const linkedExprs = fnExprLinksBySym.get(sym);
          if (linkedExprs !== undefined) {
            for (const linkedExpr of linkedExprs) {
              collectFnTargets(linkedExpr, result, visitedNodes, visitedSyms);
            }
          }

          const resolved = unwrapAliasSymbol(sym);
          if (resolved !== undefined && resolved !== sym) {
            collectFnTargetsFromSymbol(resolved, result, visitedNodes, visitedSyms);
          }
          const targetSym = resolved ?? sym;
          const decls =
            targetSym.declarations ??
            (targetSym.valueDeclaration !== undefined ? [targetSym.valueDeclaration] : []);
          for (const decl of decls) {
            const sf = decl?.getSourceFile?.();
            if (
              sf === undefined ||
              normalizeFsPath(sf.fileName).replaceAll("\\", "/") !== currentFileNorm
            ) {
              continue;
            }
            if (ts.isShorthandPropertyAssignment(decl) && checker !== null) {
              const valueSym = checker.getShorthandAssignmentValueSymbol(decl);
              if (valueSym !== undefined) {
                collectFnTargetsFromSymbol(valueSym, result, visitedNodes, visitedSyms);
              }
              continue;
            }
            const estreeDecl = services?.tsNodeToESTreeNodeMap?.get(decl);
            if (estreeDecl === undefined) {
              continue;
            }
            if (
              estreeDecl.type === "VariableDeclarator" &&
              estreeDecl.init !== null &&
              estreeDecl.init !== undefined
            ) {
              collectFnTargets(estreeDecl.init, result, visitedNodes, visitedSyms);
            } else if (
              (estreeDecl.type === "Property" || estreeDecl.type === "PropertyDefinition") &&
              estreeDecl.value !== null &&
              estreeDecl.value !== undefined
            ) {
              collectFnTargets(estreeDecl.value, result, visitedNodes, visitedSyms);
            }
          }
        };

        const collectFnTargets = (rawExpr, result, visitedNodes, visitedSyms) => {
          const node = unwrapExpr(rawExpr);
          if (node === null || node === undefined || visitedNodes.has(node)) {
            return;
          }
          visitedNodes.add(node);

          if (node.type === "ArrowFunctionExpression" || node.type === "FunctionExpression") {
            const info = getInlineFnInfo(node);
            if (!result.localSet.has(info.paramSpecs)) {
              result.localSet.add(info.paramSpecs);
              result.localFns.push(info);
            }
            return;
          }

          if (node.type === "Identifier") {
            const sym = getTsSymbol(node);
            if (sym !== undefined) {
              collectFnTargetsFromSymbol(sym, result, visitedNodes, visitedSyms);
            }
            return;
          }

          if (node.type === "MemberExpression") {
            const sym = getCalleeTsSymbol(node);
            if (sym !== undefined) {
              const localBefore = result.localFns.length;
              const extBefore = result.externalTsFns.length;
              collectFnTargetsFromSymbol(sym, result, visitedNodes, visitedSyms);
              if (
                result.localFns.length === localBefore &&
                result.externalTsFns.length === extBefore &&
                !isDeclarationInDtsOrNodeModules(sym)
              ) {
                const propName =
                  !node.computed && node.property.type === "Identifier"
                    ? node.property.name
                    : staticStringOf(node.property);
                if (propName !== null) {
                  collectPropFromObjectNode(
                    node.object,
                    propName,
                    result,
                    visitedNodes,
                    visitedSyms,
                  );
                }
              }
              return;
            }
            const obj = unwrapExpr(node.object);
            if (
              node.computed &&
              node.property?.type === "Literal" &&
              typeof node.property.value === "number" &&
              obj?.type === "ArrayExpression"
            ) {
              const idx = node.property.value;
              const hasSpreadBefore = obj.elements
                .slice(0, idx + 1)
                .some((el) => el?.type === "SpreadElement");
              if (!hasSpreadBefore && idx >= 0 && idx < obj.elements.length) {
                const elem = obj.elements[idx];
                if (elem !== null && elem !== undefined) {
                  collectFnTargets(elem, result, visitedNodes, visitedSyms);
                }
                return;
              }
            }
            collectFnTargets(node.object, result, visitedNodes, visitedSyms);
            return;
          }

          if (node.type === "ArrayExpression") {
            for (const elem of node.elements) {
              if (elem === null || elem === undefined) {
                continue;
              }
              collectFnTargets(
                elem.type === "SpreadElement" ? elem.argument : elem,
                result,
                visitedNodes,
                visitedSyms,
              );
            }
            return;
          }

          if (node.type === "ObjectExpression") {
            for (const prop of node.properties) {
              collectFnTargets(
                prop.type === "SpreadElement" ? prop.argument : prop.value,
                result,
                visitedNodes,
                visitedSyms,
              );
            }
            return;
          }

          if (node.type === "ConditionalExpression") {
            collectFnTargets(node.consequent, result, visitedNodes, visitedSyms);
            collectFnTargets(node.alternate, result, visitedNodes, visitedSyms);
            return;
          }

          if (node.type === "LogicalExpression") {
            collectFnTargets(node.left, result, visitedNodes, visitedSyms);
            collectFnTargets(node.right, result, visitedNodes, visitedSyms);
            return;
          }

          if (node.type === "SequenceExpression") {
            const last = node.expressions[node.expressions.length - 1];
            collectFnTargets(last, result, visitedNodes, visitedSyms);
            return;
          }

          if (node.type === "AwaitExpression" || node.type === "YieldExpression") {
            if (node.argument !== null && node.argument !== undefined) {
              collectFnTargets(node.argument, result, visitedNodes, visitedSyms);
            }
            return;
          }

          if (node.type === "CallExpression") {
            const callee = unwrapExpr(node.callee);
            if (callee === null || callee === undefined) {
              return;
            }
            if (callee.type === "MemberExpression") {
              const borrowProp =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              if (
                borrowProp !== null &&
                FUNCTION_BORROW_METHODS.has(borrowProp) &&
                node.arguments.length > 0
              ) {
                borrowedArrayMutatorCalls.push({
                  reportNode: node,
                  fnExpr: callee.object,
                  borrowProp,
                  args: node.arguments,
                });
              }
            }
            if (node.arguments.length > 0) {
              boundArrayMutatorCallerCalls.push({
                reportNode: node,
                calleeExpr: callee,
                args: node.arguments,
              });
            }
            if (callee.type === "ArrowFunctionExpression" || callee.type === "FunctionExpression") {
              for (const ret of collectFunctionReturns(callee)) {
                collectFnTargets(ret, result, visitedNodes, visitedSyms);
              }
              return;
            }
            let effectiveCallee = callee;
            if (callee.type === "MemberExpression") {
              const methodName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              const receiver = unwrapExpr(callee.object);
              if (methodName === "call" || methodName === "apply") {
                effectiveCallee = receiver ?? callee;
              }
              const fnContainerMethods = new Set([
                "bind",
                "at",
                "slice",
                "find",
                "findLast",
                "get",
                "pop",
                "shift",
                "values",
                "entries",
                "concat",
                "flat",
                "filter",
                "toReversed",
                "toSorted",
                "toSpliced",
                "with",
              ]);
              if (methodName !== null && fnContainerMethods.has(methodName)) {
                collectFnTargets(callee.object, result, visitedNodes, visitedSyms);
                if (methodName === "concat" || methodName === "with") {
                  for (const arg of node.arguments ?? []) {
                    collectFnTargets(
                      arg.type === "SpreadElement" ? arg.argument : arg,
                      result,
                      visitedNodes,
                      visitedSyms,
                    );
                  }
                }
              }
              if (
                receiver?.type === "Identifier" &&
                aliasedObjectLocals.has(receiver.name) &&
                (methodName === "values" || methodName === "entries") &&
                node.arguments.length > 0
              ) {
                collectFnTargets(node.arguments[0], result, visitedNodes, visitedSyms);
              }
              if (
                receiver?.type === "Identifier" &&
                receiver.name === "Array" &&
                methodName === "from" &&
                node.arguments.length > 0
              ) {
                collectFnTargets(node.arguments[0], result, visitedNodes, visitedSyms);
              }
              if (
                receiver?.type === "Identifier" &&
                receiver.name === "Array" &&
                methodName === "of"
              ) {
                for (const arg of node.arguments ?? []) {
                  collectFnTargets(
                    arg.type === "SpreadElement" ? arg.argument : arg,
                    result,
                    visitedNodes,
                    visitedSyms,
                  );
                }
              }
              if (
                receiver?.type === "Identifier" &&
                receiver.name === "Promise" &&
                methodName === "resolve" &&
                node.arguments.length > 0
              ) {
                collectFnTargets(node.arguments[0], result, visitedNodes, visitedSyms);
              }
            }
            const calleeTargets = fnTargetsOfExpr(effectiveCallee, visitedNodes, visitedSyms);
            for (const localFn of calleeTargets.localFns) {
              for (const ret of localFn.returns) {
                collectFnTargets(ret, result, visitedNodes, visitedSyms);
              }
            }
            for (const extFn of calleeTargets.externalTsFns) {
              for (const ret of collectTsFunctionReturns(extFn)) {
                for (const returnedFn of extractTsFunctionsFromTsExpr(ret, false)) {
                  if (!result.externalSet.has(returnedFn)) {
                    result.externalSet.add(returnedFn);
                    result.externalTsFns.push(returnedFn);
                  }
                }
              }
            }
          }
        };

        const fnTargetsOfExpr = (
          rawExpr,
          visitedNodes = new Set(),
          visitedSyms = new Set(),
        ) => {
          const result = {
            localFns: [],
            localSet: new Set(),
            externalTsFns: [],
            externalSet: new Set(),
          };
          collectFnTargets(rawExpr, result, visitedNodes, visitedSyms);
          return result;
        };

        const isEffectNamespaceExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (expr.type === "Identifier") {
            if (effectNamespaceNames.has(expr.name)) {
              return true;
            }
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              if (effectNamespaceSymbols.has(sym)) {
                return true;
              }
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined) {
                return isEffectNamespaceExpr(aliasExpr, seen);
              }
            }
          }
          return false;
        };

        const getEffectCombinatorName = (rawCallee, seen = new Set()) => {
          const expr = unwrapExpr(rawCallee);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return null;
          }
          seen.add(expr);
          if (expr.type === "MemberExpression") {
            const propName =
              !expr.computed && expr.property.type === "Identifier"
                ? expr.property.name
                : staticStringOf(expr.property);
            if (
              propName !== null &&
              (EFFECT_VALUE_COMBINATORS.has(propName) ||
                EFFECT_AMBIENT_SERVICE_COMBINATORS.has(propName)) &&
              isEffectNamespaceExpr(expr.object)
            ) {
              return propName;
            }
            return null;
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              const direct = effectCombinatorBySym.get(sym);
              if (direct !== undefined) {
                return direct;
              }
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined) {
                return getEffectCombinatorName(aliasExpr, seen);
              }
            }
          }
          return null;
        };

        const isProtectedEffectValueSource = (rawExpr) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined) {
            return false;
          }
          if (expr.type === "CallExpression") {
            const callee = unwrapExpr(expr.callee);
            if (callee?.type === "MemberExpression" && isEffectNamespaceExpr(callee.object)) {
              const methodName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              if (methodName === "succeed") {
                const arg0 = expr.arguments?.[0];
                return arg0 !== undefined && isProtectedExpr(arg0);
              }
              if (methodName === "sync") {
                const thunk = unwrapExpr(expr.arguments?.[0]);
                if (
                  thunk !== null &&
                  thunk !== undefined &&
                  (thunk.type === "ArrowFunctionExpression" || thunk.type === "FunctionExpression")
                ) {
                  return collectFunctionReturns(thunk).some((ret) => isProtectedExpr(ret));
                }
              }
            }
          }
          return isProtectedExpr(expr);
        };

        const isCollectionType = (type, seen = new Set()) => {
          if (checker === null || type === null || type === undefined || seen.has(type)) {
            return false;
          }
          seen.add(type);
          if (typeof type.isUnionOrIntersection === "function" && type.isUnionOrIntersection()) {
            return (type.types ?? []).some((t) => isCollectionType(t, seen));
          }
          const syms = [type.symbol, type.aliasSymbol].filter(Boolean);
          for (const sym of syms) {
            if (COLLECTION_TYPE_NAMES.has(sym.name)) {
              return true;
            }
          }
          if (typeof type.getBaseTypes === "function") {
            for (const base of type.getBaseTypes() ?? []) {
              if (isCollectionType(base, seen)) {
                return true;
              }
            }
          }
          return false;
        };

        const isCollectionReceiverExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (expr.type === "NewExpression") {
            const ctor = unwrapExpr(expr.callee);
            if (ctor?.type === "Identifier" && COLLECTION_TYPE_NAMES.has(ctor.name)) {
              return true;
            }
          }
          if (expr.type === "MemberExpression") {
            const propName =
              !expr.computed && expr.property.type === "Identifier"
                ? expr.property.name
                : staticStringOf(expr.property);
            if (propName === "prototype") {
              const ctor = unwrapExpr(expr.object);
              if (ctor?.type === "Identifier" && COLLECTION_TYPE_NAMES.has(ctor.name)) {
                return true;
              }
            }
          }
          if (checker !== null) {
            const exprType = getTsType(expr);
            if (isCollectionType(exprType)) {
              return true;
            }
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined && isCollectionReceiverExpr(aliasExpr, seen)) {
                return true;
              }
            }
          }
          return false;
        };

        const isCollectionMutatorExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (expr.type === "MemberExpression") {
            const propName =
              !expr.computed && expr.property.type === "Identifier"
                ? expr.property.name
                : staticStringOf(expr.property);
            if (propName !== null && COLLECTION_MUTATOR_METHODS.has(propName)) {
              if (isCollectionReceiverExpr(expr.object)) {
                return true;
              }
            }
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              if (borrowedCollectionMutatorSyms.has(sym)) {
                return true;
              }
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined && isCollectionMutatorExpr(aliasExpr, seen)) {
                return true;
              }
              const linkedExprs = fnExprLinksBySym.get(sym);
              if (linkedExprs !== undefined) {
                for (const linked of linkedExprs) {
                  if (isCollectionMutatorExpr(linked, seen)) {
                    return true;
                  }
                }
              }
            }
          }
          return false;
        };

        const isArrayType = (type, seen = new Set()) => {
          if (checker === null || type === null || type === undefined || seen.has(type)) {
            return false;
          }
          seen.add(type);
          if (typeof type.isUnionOrIntersection === "function" && type.isUnionOrIntersection()) {
            return (type.types ?? []).some((t) => isArrayType(t, seen));
          }
          if (typeof checker.isArrayType === "function" && checker.isArrayType(type)) {
            return true;
          }
          if (typeof checker.isTupleType === "function" && checker.isTupleType(type)) {
            return true;
          }
          const syms = [type.symbol, type.aliasSymbol].filter(Boolean);
          for (const sym of syms) {
            if (sym.name === "Array" || sym.name === "ReadonlyArray") {
              return true;
            }
          }
          if (typeof type.getBaseTypes === "function") {
            for (const base of type.getBaseTypes() ?? []) {
              if (isArrayType(base, seen)) {
                return true;
              }
            }
          }
          return false;
        };

        const isArrayReceiverExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (expr.type === "ArrayExpression") {
            return true;
          }
          if (expr.type === "NewExpression") {
            const ctor = unwrapExpr(expr.callee);
            if (ctor?.type === "Identifier" && ctor.name === "Array") {
              return true;
            }
          }
          if (expr.type === "CallExpression") {
            const callee = unwrapExpr(expr.callee);
            if (callee?.type === "Identifier" && callee.name === "Array") {
              return true;
            }
            if (callee?.type === "MemberExpression") {
              const obj = unwrapExpr(callee.object);
              const mName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              if (obj?.type === "Identifier" && obj.name === "Array" && (mName === "from" || mName === "of")) {
                return true;
              }
            }
          }
          if (expr.type === "MemberExpression") {
            const propName =
              !expr.computed && expr.property.type === "Identifier"
                ? expr.property.name
                : staticStringOf(expr.property);
            if (propName === "prototype") {
              const ctor = unwrapExpr(expr.object);
              if (ctor?.type === "Identifier" && ctor.name === "Array") {
                return true;
              }
            }
          }
          if (checker !== null) {
            const exprType = getTsType(expr);
            if (isArrayType(exprType)) {
              return true;
            }
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined && isArrayReceiverExpr(aliasExpr, seen)) {
                return true;
              }
              const linkedExprs = fnExprLinksBySym.get(sym);
              if (linkedExprs !== undefined) {
                for (const linked of linkedExprs) {
                  if (isArrayReceiverExpr(linked, seen)) {
                    return true;
                  }
                }
              }
            }
          }
          return false;
        };

        const isArrayMutatorExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (expr.type === "MemberExpression") {
            const propName =
              !expr.computed && expr.property.type === "Identifier"
                ? expr.property.name
                : staticStringOf(expr.property);
            if (propName !== null && ARRAY_MUTATOR_METHODS.has(propName)) {
              if (isArrayReceiverExpr(expr.object)) {
                return true;
              }
            }
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              if (borrowedArrayMutatorSyms.has(sym)) {
                return true;
              }
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined && isArrayMutatorExpr(aliasExpr, seen)) {
                return true;
              }
              const linkedExprs = fnExprLinksBySym.get(sym);
              if (linkedExprs !== undefined) {
                for (const linked of linkedExprs) {
                  if (isArrayMutatorExpr(linked, seen)) {
                    return true;
                  }
                }
              }
            }
          }
          return false;
        };

        const isFunctionPrototypeExpr = (rawExpr) => {
          const expr = unwrapExpr(rawExpr);
          if (expr?.type !== "MemberExpression") {
            return false;
          }
          const propName =
            !expr.computed && expr.property.type === "Identifier"
              ? expr.property.name
              : staticStringOf(expr.property);
          if (propName !== "prototype") {
            return false;
          }
          const ctor = unwrapExpr(expr.object);
          return ctor?.type === "Identifier" && ctor.name === "Function";
        };

        const isFunctionReceiverExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (
            isFunctionPrototypeExpr(expr) ||
            expr.type === "FunctionExpression" ||
            expr.type === "ArrowFunctionExpression"
          ) {
            return true;
          }
          if (isArrayMutatorExpr(expr) || isFunctionBorrowMethodExpr(expr, seen)) {
            return true;
          }
          if (checker !== null) {
            const exprType = getTsType(expr);
            if ((exprType?.getCallSignatures?.()?.length ?? 0) > 0) {
              return true;
            }
          }
          return false;
        };

        const isFunctionBorrowMethodExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (expr.type === "MemberExpression") {
            const propName =
              !expr.computed && expr.property.type === "Identifier"
                ? expr.property.name
                : staticStringOf(expr.property);
            if (
              propName !== null &&
              FUNCTION_BORROW_METHODS.has(propName) &&
              isFunctionReceiverExpr(expr.object, seen)
            ) {
              return true;
            }
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              if (borrowedFunctionBorrowSyms.has(sym)) {
                return true;
              }
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined && isFunctionBorrowMethodExpr(aliasExpr, seen)) {
                return true;
              }
              const linkedExprs = fnExprLinksBySym.get(sym);
              if (linkedExprs !== undefined) {
                for (const linked of linkedExprs) {
                  if (isFunctionBorrowMethodExpr(linked, seen)) {
                    return true;
                  }
                }
              }
            }
          }
          return false;
        };

        const containsArrayMutatorExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (isArrayMutatorExpr(expr)) {
            return true;
          }
          if (expr.type === "ArrayExpression") {
            return expr.elements.some((elem) => {
              if (elem === null || elem === undefined) {
                return false;
              }
              return containsArrayMutatorExpr(
                elem.type === "SpreadElement" ? elem.argument : elem,
                seen,
              );
            });
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined && containsArrayMutatorExpr(aliasExpr, seen)) {
                return true;
              }
              const linkedExprs = fnExprLinksBySym.get(sym);
              if (linkedExprs !== undefined) {
                for (const linked of linkedExprs) {
                  if (containsArrayMutatorExpr(linked, seen)) {
                    return true;
                  }
                }
              }
            }
          }
          return false;
        };

        const isBoundArrayMutatorCallerExpr = (rawExpr, seen = new Set()) => {
          const expr = unwrapExpr(rawExpr);
          if (expr === null || expr === undefined || seen.has(expr)) {
            return false;
          }
          seen.add(expr);
          if (expr.type === "CallExpression") {
            const callee = unwrapExpr(expr.callee);
            if (callee?.type === "MemberExpression") {
              const propName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              if (
                propName === "bind" &&
                isFunctionBorrowMethodExpr(callee.object) &&
                expr.arguments.length >= 1
              ) {
                const firstArg = expr.arguments[0];
                if (firstArg?.type === "SpreadElement") {
                  if (
                    expr.arguments.some((arg) =>
                      containsArrayMutatorExpr(
                        arg.type === "SpreadElement" ? arg.argument : arg,
                      ),
                    )
                  ) {
                    return true;
                  }
                } else if (firstArg !== undefined && isArrayMutatorExpr(firstArg)) {
                  return true;
                }
              }
            }
          }
          if (expr.type === "Identifier") {
            const sym = getTsSymbol(expr);
            if (sym !== undefined) {
              const aliasExpr = fnAliasExprMap.get(sym);
              if (aliasExpr !== undefined && isBoundArrayMutatorCallerExpr(aliasExpr, seen)) {
                return true;
              }
              const linkedExprs = fnExprLinksBySym.get(sym);
              if (linkedExprs !== undefined) {
                for (const linked of linkedExprs) {
                  if (isBoundArrayMutatorCallerExpr(linked, seen)) {
                    return true;
                  }
                }
              }
            }
          }
          return false;
        };

        const isEffectOrZodRuntimeType = (type, seen = new Set()) => {
          if (checker === null || type === null || type === undefined || seen.has(type)) {
            return false;
          }
          seen.add(type);
          if (typeof type.isUnionOrIntersection === "function" && type.isUnionOrIntersection()) {
            return (type.types ?? []).some((t) => isEffectOrZodRuntimeType(t, seen));
          }
          if (isContextServiceType(type)) {
            return true;
          }
          if (
            checker.getPropertyOfType(type, "~effect/Layer") !== undefined ||
            checker.getPropertyOfType(type, "_zod") !== undefined
          ) {
            return true;
          }
          for (const prop of type.getProperties?.() ?? []) {
            if (
              typeof prop.name === "string" &&
              (prop.name.startsWith("~effect/") || prop.name === "_zod")
            ) {
              return true;
            }
          }
          const sym = type.symbol;
          if (sym !== undefined) {
            const decls =
              sym.declarations ?? (sym.valueDeclaration !== undefined ? [sym.valueDeclaration] : []);
            for (const decl of decls) {
              const fileName = decl?.getSourceFile?.()?.fileName ?? "";
              if (/[\\/]node_modules[\\/]effect[\\/]dist[\\/](?:Context|Layer)[\\/]/i.test(fileName)) {
                return true;
              }
            }
          }
          return false;
        };

        const isPackageDerivedExpr = (rawNode, visited = new Set()) => {
          const node = unwrapExpr(rawNode);
          if (node === null || node === undefined || visited.has(node)) {
            return false;
          }
          visited.add(node);
          if (node.type === "Identifier") {
            if (packageImportedNames.has(node.name)) {
              return true;
            }
            const sym = getTsSymbol(node);
            if (sym !== undefined) {
              if (packageImportSymbols.has(sym) || packageDerivedSymbols.has(sym)) {
                return true;
              }
            }
            return isEffectOrZodRuntimeType(getTsType(node));
          }
          if (node.type === "MemberExpression") {
            if (isPackageDerivedExpr(node.object, visited)) {
              return true;
            }
            return isEffectOrZodRuntimeType(getTsType(node));
          }
          if (node.type === "CallExpression") {
            const callee = unwrapExpr(node.callee);
            if (isPackageImportCallee(callee)) {
              return true;
            }
            if (
              callee?.type === "ArrowFunctionExpression" ||
              callee?.type === "FunctionExpression"
            ) {
              if (collectFunctionReturns(callee).some((ret) => isPackageDerivedExpr(ret, visited))) {
                return true;
              }
            }
            const calleeTargets = fnTargetsOfExpr(callee);
            if (
              calleeTargets.localFns.some((fnInfo) =>
                fnInfo.returns.some((ret) => isPackageDerivedExpr(ret, visited)),
              )
            ) {
              return true;
            }
            if (callee?.type === "MemberExpression") {
              const methodName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              if (
                (methodName === "pipe" ||
                  methodName === "at" ||
                  methodName === "slice" ||
                  methodName === "find" ||
                  methodName === "get" ||
                  methodName === "pop" ||
                  methodName === "shift") &&
                isPackageDerivedExpr(callee.object, visited)
              ) {
                return true;
              }
            }
            return isEffectOrZodRuntimeType(getTsType(node));
          }
          if (node.type === "AwaitExpression") {
            if (
              node.argument !== null &&
              node.argument !== undefined &&
              isPackageDerivedExpr(node.argument, visited)
            ) {
              return true;
            }
            return isEffectOrZodRuntimeType(getTsType(node));
          }
          if (node.type === "YieldExpression") {
            if (node.argument !== null && node.argument !== undefined) {
              if (isContextServiceType(getTsType(node.argument))) {
                return true;
              }
              if (isPackageImportCallee(node.argument)) {
                return true;
              }
            }
            return isEffectOrZodRuntimeType(getTsType(node));
          }
          if (node.type === "ConditionalExpression") {
            return (
              isPackageDerivedExpr(node.consequent, visited) ||
              isPackageDerivedExpr(node.alternate, visited)
            );
          }
          if (node.type === "LogicalExpression") {
            return (
              isPackageDerivedExpr(node.left, visited) || isPackageDerivedExpr(node.right, visited)
            );
          }
          if (node.type === "SequenceExpression") {
            const last = node.expressions[node.expressions.length - 1];
            return isPackageDerivedExpr(last, visited);
          }
          if (node.type === "ArrayExpression") {
            return node.elements.some((elem) =>
              elem !== null && elem !== undefined
                ? isPackageDerivedExpr(elem.type === "SpreadElement" ? elem.argument : elem, visited)
                : false,
            );
          }
          return false;
        };

        const recordDestructureObjectProp = (pattern, initNode) => {
          if (pattern.type === "Identifier") {
            const sym = getTsSymbol(pattern);
            if (sym !== undefined && initNode !== null && initNode !== undefined) {
              varLinks.push({ sym, expr: initNode });
            }
            return;
          }
          if (pattern.type === "AssignmentPattern") {
            recordDestructureObjectProp(pattern.left, initNode);
            return;
          }
          if (pattern.type === "ObjectPattern" && initNode?.type === "ObjectExpression") {
            for (const prop of pattern.properties) {
              if (prop.type !== "Property") {
                continue;
              }
              const keyName =
                !prop.computed && prop.key.type === "Identifier"
                  ? prop.key.name
                  : staticStringOf(prop.key);
              const matchingProp =
                keyName !== null
                  ? initNode.properties.find((initProp) => {
                      if (initProp.type !== "Property") {
                        return false;
                      }
                      const initKey =
                        !initProp.computed && initProp.key.type === "Identifier"
                          ? initProp.key.name
                          : staticStringOf(initProp.key);
                      return initKey === keyName;
                    })
                  : undefined;
              recordDestructureObjectProp(
                prop.value,
                matchingProp?.type === "Property" ? matchingProp.value : initNode,
              );
            }
            return;
          }
          const ids = [];
          collectPatternIdentifiers(pattern, ids);
          for (const id of ids) {
            const sym = getTsSymbol(id);
            if (sym !== undefined && initNode !== null && initNode !== undefined) {
              varLinks.push({ sym, expr: initNode });
            }
          }
        };

        const recordMutationTarget = (reportNode, lvalue, message) => {
          const target = unwrapExpr(lvalue);
          if (target === null || target === undefined) {
            return;
          }
          if (target.type === "MemberExpression") {
            mutationSites.push({ reportNode, targetNode: target.object, message });
            return;
          }
          if (target.type === "Identifier") {
            mutationSites.push({ reportNode, targetNode: target, message, identifierOnly: true });
          }
        };

        const collectParamSymsAt = (fn, indices) => {
          const syms = [];
          for (const idx of indices) {
            const p = fn.params?.[idx];
            if (p === undefined) {
              continue;
            }
            const ids = [];
            collectPatternIdentifiers(p, ids);
            for (const id of ids) {
              const s = getTsSymbol(id);
              if (s !== undefined) {
                syms.push(s);
              }
            }
          }
          return syms;
        };

        const registerCallbackLink = ({
          reportNode,
          receiverExpr,
          cbNode,
          paramIndices,
          alwaysProtected = false,
          effectValueSource = false,
          packageDerived = false,
        }) => {
          if (cbNode === null || cbNode === undefined) {
            return;
          }
          if (
            cbNode.type === "ArrowFunctionExpression" ||
            cbNode.type === "FunctionExpression"
          ) {
            callbackLinks.push({
              reportNode,
              receiverExpr,
              paramSyms: collectParamSymsAt(cbNode, paramIndices),
              alwaysProtected,
              effectValueSource,
              packageDerived,
            });
          } else {
            callbackLinks.push({
              reportNode,
              receiverExpr,
              cbExpr: cbNode,
              fnSym: getCalleeTsSymbol(cbNode),
              paramIndices,
              alwaysProtected,
              effectValueSource,
              packageDerived,
            });
          }
        };

        return {
          ImportDeclaration(node) {
            if (node.importKind === "type") {
              return;
            }
            const isPackageImport =
              typeof node.source?.value === "string" && !node.source.value.startsWith(".");
            const isEffectPkg = node.source?.value === "effect";
            for (const spec of node.specifiers ?? []) {
              if (spec.importKind === "type") {
                continue;
              }
              if (spec.local?.name) {
                importedNames.add(spec.local.name);
                if (isPackageImport) {
                  packageImportedNames.add(spec.local.name);
                }
                const sym = getTsSymbol(spec.local);
                if (sym !== undefined) {
                  protectedSymbols.add(sym);
                  if (isPackageImport) {
                    packageImportSymbols.add(sym);
                    packageDerivedSymbols.add(sym);
                  }
                }
                if (
                  isEffectPkg &&
                  spec.type === "ImportSpecifier" &&
                  exportedNameOf(spec.imported) === "Effect"
                ) {
                  effectNamespaceNames.add(spec.local.name);
                  if (sym !== undefined) {
                    effectNamespaceSymbols.add(sym);
                  }
                }
              }
            }
          },
          FunctionDeclaration(node) {
            if (node.id !== null) {
              registerFunction(node, node.id, node);
            }
          },
          "ObjectExpression > Property"(node) {
            const val = unwrapExpr(node.value);
            if (val?.type === "FunctionExpression" || val?.type === "ArrowFunctionExpression") {
              registerFunction(val, node.key, node);
            }
          },
          MethodDefinition(node) {
            const val = unwrapExpr(node.value);
            if (val?.type === "FunctionExpression" || val?.type === "ArrowFunctionExpression") {
              registerFunction(val, node.key, node);
            }
          },
          PropertyDefinition(node) {
            const val = unwrapExpr(node.value);
            if (val?.type === "FunctionExpression" || val?.type === "ArrowFunctionExpression") {
              registerFunction(val, node.key, node);
            }
          },
          VariableDeclarator(node) {
            if (node.init === null || node.init === undefined) {
              return;
            }
            const init = unwrapExpr(node.init);
            recordMutatorAlias(node.id, init, { aliasedObjectLocals, aliasedReflectLocals, aliasedObjectMutators, aliasedReflectMutators }, unwrapExpr);
            if (init?.type === "Identifier" && node.id.type === "Identifier") {
              if (aliasedObjectLocals.has(init.name)) {
                aliasedObjectLocals.add(node.id.name);
              }
              if (aliasedReflectLocals.has(init.name)) {
                aliasedReflectLocals.add(node.id.name);
              }
              if (aliasedObjectIntrospectors.has(init.name)) {
                aliasedObjectIntrospectors.add(node.id.name);
              }
              if (isEffectNamespaceExpr(init)) {
                const lhsSym = getTsSymbol(node.id);
                if (lhsSym !== undefined) {
                  effectNamespaceSymbols.add(lhsSym);
                }
              }
              const initCombinator = getEffectCombinatorName(init);
              if (initCombinator !== null) {
                const lhsSym = getTsSymbol(node.id);
                if (lhsSym !== undefined) {
                  effectCombinatorBySym.set(lhsSym, initCombinator);
                }
              }
            }
            if (node.id.type === "Identifier" && init?.type === "MemberExpression") {
              const propName =
                !init.computed && init.property.type === "Identifier"
                  ? init.property.name
                  : staticStringOf(init.property);
              const initObj = unwrapExpr(init.object);
              if (
                initObj?.type === "Identifier" &&
                aliasedObjectLocals.has(initObj.name) &&
                propName !== null &&
                OBJECT_VALUE_INTROSPECTORS.has(propName)
              ) {
                aliasedObjectIntrospectors.add(node.id.name);
              }
              if (
                propName !== null &&
                (EFFECT_VALUE_COMBINATORS.has(propName) ||
                  EFFECT_AMBIENT_SERVICE_COMBINATORS.has(propName)) &&
                isEffectNamespaceExpr(init.object)
              ) {
                const lhsSym = getTsSymbol(node.id);
                if (lhsSym !== undefined) {
                  effectCombinatorBySym.set(lhsSym, propName);
                }
              }
            }
            if (node.id.type === "ObjectPattern" && init?.type === "Identifier") {
              const fromObj = aliasedObjectLocals.has(init.name);
              const fromReflect = aliasedReflectLocals.has(init.name);
              const fromEffect = isEffectNamespaceExpr(init);
              for (const prop of node.id.properties) {
                if (prop.type !== "Property") {
                  continue;
                }
                const keyName =
                  prop.key.type === "Identifier" ? prop.key.name : staticStringOf(prop.key);
                if (
                  fromObj &&
                  keyName !== null &&
                  OBJECT_MUTATORS.has(keyName) &&
                  prop.value.type === "Identifier"
                ) {
                  aliasedObjectMutators.add(prop.value.name);
                }
                if (
                  fromObj &&
                  keyName !== null &&
                  OBJECT_VALUE_INTROSPECTORS.has(keyName) &&
                  prop.value.type === "Identifier"
                ) {
                  aliasedObjectIntrospectors.add(prop.value.name);
                }
                if (
                  fromReflect &&
                  keyName !== null &&
                  REFLECT_MUTATORS.has(keyName) &&
                  prop.value.type === "Identifier"
                ) {
                  aliasedReflectMutators.add(prop.value.name);
                }
                if (
                  fromEffect &&
                  keyName !== null &&
                  (EFFECT_VALUE_COMBINATORS.has(keyName) ||
                    EFFECT_AMBIENT_SERVICE_COMBINATORS.has(keyName)) &&
                  prop.value.type === "Identifier"
                ) {
                  const valSym = getTsSymbol(prop.value);
                  if (valSym !== undefined) {
                    effectCombinatorBySym.set(valSym, keyName);
                  }
                }
              }
            }
            if (node.id.type === "ObjectPattern" && isCollectionReceiverExpr(init)) {
              for (const prop of node.id.properties) {
                if (prop.type !== "Property") {
                  continue;
                }
                const keyName =
                  !prop.computed && prop.key.type === "Identifier"
                    ? prop.key.name
                    : staticStringOf(prop.key);
                const bindingId =
                  prop.value.type === "Identifier"
                    ? prop.value
                    : prop.value.type === "AssignmentPattern" &&
                        prop.value.left?.type === "Identifier"
                      ? prop.value.left
                      : null;
                if (
                  bindingId !== null &&
                  keyName !== null &&
                  COLLECTION_MUTATOR_METHODS.has(keyName)
                ) {
                  const valSym = getTsSymbol(bindingId);
                  if (valSym !== undefined) {
                    borrowedCollectionMutatorSyms.add(valSym);
                  }
                }
              }
            }
            if (node.id.type === "ObjectPattern" && isArrayReceiverExpr(init)) {
              for (const prop of node.id.properties) {
                if (prop.type !== "Property") {
                  continue;
                }
                const keyName =
                  !prop.computed && prop.key.type === "Identifier"
                    ? prop.key.name
                    : staticStringOf(prop.key);
                const bindingId =
                  prop.value.type === "Identifier"
                    ? prop.value
                    : prop.value.type === "AssignmentPattern" &&
                        prop.value.left?.type === "Identifier"
                      ? prop.value.left
                      : null;
                if (
                  bindingId !== null &&
                  keyName !== null &&
                  ARRAY_MUTATOR_METHODS.has(keyName)
                ) {
                  const valSym = getTsSymbol(bindingId);
                  if (valSym !== undefined) {
                    borrowedArrayMutatorSyms.add(valSym);
                  }
                }
              }
            }
            if (node.id.type === "ObjectPattern" && isFunctionPrototypeExpr(init)) {
              for (const prop of node.id.properties) {
                if (prop.type !== "Property") {
                  continue;
                }
                const keyName =
                  !prop.computed && prop.key.type === "Identifier"
                    ? prop.key.name
                    : staticStringOf(prop.key);
                const bindingId =
                  prop.value.type === "Identifier"
                    ? prop.value
                    : prop.value.type === "AssignmentPattern" &&
                        prop.value.left?.type === "Identifier"
                      ? prop.value.left
                      : null;
                if (
                  bindingId !== null &&
                  keyName !== null &&
                  FUNCTION_BORROW_METHODS.has(keyName)
                ) {
                  const valSym = getTsSymbol(bindingId);
                  if (valSym !== undefined) {
                    borrowedFunctionBorrowSyms.add(valSym);
                  }
                }
              }
            }
            if (
              node.id.type === "Identifier" &&
              init?.type === "CallExpression" &&
              init.arguments.length === 1
            ) {
              const initCallInfo = extractCallTargetAndArgs(init);
              const combName = getEffectCombinatorName(initCallInfo?.target ?? init.callee);
              const combArgs = initCallInfo?.args ?? init.arguments;
              if (
                combName !== null &&
                EFFECT_VALUE_COMBINATORS.has(combName) &&
                combArgs.length === 1
              ) {
                const lhsSym = getTsSymbol(node.id);
                if (lhsSym !== undefined) {
                  effectPipeStepCbBySym.set(lhsSym, unwrapExpr(combArgs[0]));
                }
              }
            }
            if (
              node.id.type === "ObjectPattern" &&
              (init?.type === "Identifier" || init?.type === "MemberExpression") &&
              isPackageImportCallee(init)
            ) {
              const ids = [];
              collectPatternIdentifiers(node.id, ids);
              for (const id of ids) {
                const sym = getTsSymbol(id);
                if (sym !== undefined) {
                  packageImportSymbols.add(sym);
                }
              }
            }
            if (
              node.id.type === "Identifier" &&
              (init?.type === "ArrowFunctionExpression" || init?.type === "FunctionExpression")
            ) {
              registerFunction(init, node.id);
            } else if (
              node.id.type === "Identifier" &&
              (init?.type === "Identifier" || init?.type === "MemberExpression")
            ) {
              const lhsSym = getTsSymbol(node.id);
              if (lhsSym !== undefined) {
                fnAliasExprMap.set(lhsSym, init);
              }
            }
            if (init?.type === "CallExpression") {
              const initCallee = unwrapExpr(init.callee);
              if (
                initCallee?.type === "MemberExpression" &&
                unwrapExpr(initCallee.object)?.type === "Identifier" &&
                unwrapExpr(initCallee.object).name === "Promise" &&
                ((!initCallee.computed &&
                  initCallee.property.type === "Identifier" &&
                  initCallee.property.name === "withResolvers") ||
                  staticStringOf(initCallee.property) === "withResolvers")
              ) {
                if (node.id.type === "Identifier") {
                  const holderSym = getTsSymbol(node.id);
                  if (holderSym !== undefined) {
                    withResolversHolders.add(holderSym);
                  }
                } else if (node.id.type === "ObjectPattern") {
                  let promiseSym;
                  let resolveSym;
                  for (const prop of node.id.properties) {
                    if (prop.type !== "Property") {
                      continue;
                    }
                    const keyName =
                      !prop.computed && prop.key.type === "Identifier"
                        ? prop.key.name
                        : staticStringOf(prop.key);
                    const bindingId =
                      prop.value.type === "Identifier"
                        ? prop.value
                        : prop.value.type === "AssignmentPattern" &&
                            prop.value.left?.type === "Identifier"
                          ? prop.value.left
                          : null;
                    if (bindingId === null) {
                      continue;
                    }
                    if (keyName === "promise") {
                      promiseSym = getTsSymbol(bindingId);
                    } else if (keyName === "resolve") {
                      resolveSym = getTsSymbol(bindingId);
                    }
                  }
                  if (promiseSym !== undefined && resolveSym !== undefined) {
                    withResolversResolveMap.set(resolveSym, promiseSym);
                  }
                }
              }
            }
            recordDestructureObjectProp(node.id, init);
          },
          ForOfStatement(node) {
            const right = unwrapExpr(node.right);
            if (node.left.type === "VariableDeclaration") {
              if (right === null || right === undefined) {
                return;
              }
              for (const decl of node.left.declarations) {
                recordDestructureObjectProp(decl.id, right);
              }
              return;
            }
            const lvalues = [];
            collectLvalues(node.left, lvalues);
            for (const target of lvalues) {
              recordMutationTarget(
                node,
                target,
                "Mutating imported bindings or Context service values is banned in src/.",
              );
            }
            if (right === null || right === undefined) {
              return;
            }
            const ids = [];
            collectPatternIdentifiers(node.left, ids);
            for (const id of ids) {
              const sym = getTsSymbol(id);
              if (sym !== undefined) {
                varLinks.push({ sym, expr: right });
              }
            }
          },
          ForInStatement(node) {
            if (node.left.type !== "VariableDeclaration") {
              const lvalues = [];
              collectLvalues(node.left, lvalues);
              for (const target of lvalues) {
                recordMutationTarget(
                  node,
                  target,
                  "Mutating imported bindings or Context service values is banned in src/.",
                );
              }
            }
          },
          AssignmentExpression(node) {
            const rhs = unwrapExpr(node.right);
            const lhs = unwrapExpr(node.left);
            recordMutatorAlias(lhs, rhs, { aliasedObjectLocals, aliasedReflectLocals, aliasedObjectMutators, aliasedReflectMutators }, unwrapExpr);
            if (rhs !== null && rhs !== undefined) {
              if (lhs?.type === "Identifier") {
                const sym = getTsSymbol(lhs);
                if (sym !== undefined) {
                  varLinks.push({ sym, expr: rhs });
                }
              } else if (lhs?.type === "MemberExpression") {
                const lhsSym = getTsSymbol(lhs);
                if (lhsSym !== undefined) {
                  varLinks.push({ sym: lhsSym, expr: rhs });
                }
                let cur = unwrapExpr(lhs.object);
                while (cur !== null && cur !== undefined) {
                  const curSym = getTsSymbol(cur);
                  if (curSym !== undefined) {
                    varLinks.push({ sym: curSym, expr: rhs });
                  }
                  if (cur.type !== "MemberExpression") {
                    break;
                  }
                  cur = unwrapExpr(cur.object);
                }
              }
            }
            const lvalues = [];
            collectLvalues(node.left, lvalues);
            for (const target of lvalues) {
              recordMutationTarget(
                node,
                target,
                "Mutating imported bindings or Context service values is banned in src/.",
              );
            }
          },
          UpdateExpression(node) {
            recordMutationTarget(
              node,
              node.argument,
              "Mutating imported bindings or Context service values is banned in src/.",
            );
          },
          "UnaryExpression[operator='delete']"(node) {
            recordMutationTarget(
              node,
              node.argument,
              "Deleting members on imported bindings or Context service values is banned in src/.",
            );
          },
          MemberExpression(node) {
            const propName =
              !node.computed && node.property.type === "Identifier"
                ? node.property.name
                : staticStringOf(node.property);
            if (propName !== null && FUNCTION_BORROW_METHODS.has(propName)) {
              borrowedMutatorSites.push({
                reportNode: node,
                fnExpr: node.object,
              });
            }
          },
          CallExpression(node) {
            const callee = unwrapExpr(node.callee);
            if (callee === null || callee === undefined) {
              return;
            }
            if (callee.type === "MemberExpression") {
              const borrowProp =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              if (
                borrowProp !== null &&
                FUNCTION_BORROW_METHODS.has(borrowProp) &&
                node.arguments.length > 0
              ) {
                borrowedArrayMutatorCalls.push({
                  reportNode: node,
                  fnExpr: callee.object,
                  borrowProp,
                  args: node.arguments,
                });
              }
            }
            if (node.arguments.length > 0) {
              boundArrayMutatorCallerCalls.push({
                reportNode: node,
                calleeExpr: callee,
                args: node.arguments,
              });
            }
            const callInfo = extractCallTargetAndArgs(node);
            if (callInfo !== null) {
              if (
                callInfo.target.type === "ArrowFunctionExpression" ||
                callInfo.target.type === "FunctionExpression"
              ) {
                callLinks.push({
                  paramSpecs: collectFunctionParamSpecs(callInfo.target),
                  args: callInfo.args,
                });
              } else {
                const targetSym = getCalleeTsSymbol(callInfo.target);
                callLinks.push({
                  calleeExpr: callInfo.target,
                  calleeSym: targetSym,
                  args: callInfo.args,
                });
                externalCallSites.push({
                  reportNode: node,
                  calleeExpr: callInfo.target,
                  calleeSym: targetSym,
                  args: callInfo.args,
                });
              }
            }
            const effectiveTarget = callInfo?.target ?? callee;
            const effectiveArgs = callInfo?.args ?? node.arguments ?? [];
            const effectCombinator = getEffectCombinatorName(effectiveTarget);
            if (effectCombinator !== null) {
              if (
                EFFECT_AMBIENT_SERVICE_COMBINATORS.has(effectCombinator) &&
                effectiveArgs.length >= 1
              ) {
                registerCallbackLink({
                  reportNode: node,
                  receiverExpr: null,
                  cbNode: unwrapExpr(effectiveArgs[0]),
                  paramIndices: [0],
                  alwaysProtected: true,
                  packageDerived: true,
                });
              } else if (
                EFFECT_VALUE_COMBINATORS.has(effectCombinator) &&
                effectiveArgs.length >= 2
              ) {
                registerCallbackLink({
                  reportNode: node,
                  receiverExpr: effectiveArgs[0],
                  cbNode: unwrapExpr(effectiveArgs[1]),
                  paramIndices: [0],
                  effectValueSource: true,
                });
              }
            }
            let isObjectIntrospectorCall = false;
            if (
              effectiveTarget?.type === "Identifier" &&
              aliasedObjectIntrospectors.has(effectiveTarget.name)
            ) {
              isObjectIntrospectorCall = true;
            } else if (effectiveTarget?.type === "MemberExpression") {
              const targetProp =
                !effectiveTarget.computed && effectiveTarget.property.type === "Identifier"
                  ? effectiveTarget.property.name
                  : staticStringOf(effectiveTarget.property);
              const targetObj = unwrapExpr(effectiveTarget.object);
              if (
                targetObj?.type === "Identifier" &&
                aliasedObjectLocals.has(targetObj.name) &&
                targetProp !== null &&
                OBJECT_VALUE_INTROSPECTORS.has(targetProp)
              ) {
                isObjectIntrospectorCall = true;
              }
            }
            if (isObjectIntrospectorCall && effectiveArgs.length > 0) {
              const firstArg = effectiveArgs[0];
              if (firstArg !== undefined) {
                objectIntrospectionSites.push({
                  reportNode: node,
                  targetNode: firstArg.type === "SpreadElement" ? firstArg.argument : firstArg,
                });
              }
            }
            const calleeSym = getCalleeTsSymbol(callee);
            if (calleeSym !== undefined) {
              const linkedPromiseSym = withResolversResolveMap.get(calleeSym);
              if (linkedPromiseSym !== undefined && node.arguments.length > 0) {
                const arg0 = node.arguments[0];
                varLinks.push({
                  sym: linkedPromiseSym,
                  expr: arg0.type === "SpreadElement" ? arg0.argument : arg0,
                });
              }
            }
            if (callee.type === "MemberExpression") {
              const methodName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              const obj = unwrapExpr(callee.object);
              if (
                methodName === "resolve" &&
                obj?.type === "Identifier" &&
                node.arguments.length > 0
              ) {
                const holderSym = getTsSymbol(obj);
                if (holderSym !== undefined && withResolversHolders.has(holderSym)) {
                  const arg0 = node.arguments[0];
                  varLinks.push({
                    sym: holderSym,
                    expr: arg0.type === "SpreadElement" ? arg0.argument : arg0,
                  });
                }
              }
              if (obj !== null && obj !== undefined && methodName !== null) {
                let storedArgs = null;
                if (methodName === "push" || methodName === "unshift") {
                  storedArgs = node.arguments;
                } else if (methodName === "fill" || methodName === "add") {
                  storedArgs = node.arguments.slice(0, 1);
                } else if (methodName === "splice") {
                  storedArgs = node.arguments.slice(2);
                } else if (methodName === "set") {
                  storedArgs = node.arguments.slice(1, 2);
                }
                if (storedArgs !== null) {
                  let cur = obj;
                  while (cur !== null && cur !== undefined) {
                    const containerSym = getTsSymbol(cur);
                    if (containerSym !== undefined) {
                      for (const arg of storedArgs) {
                        const argExpr = arg.type === "SpreadElement" ? arg.argument : arg;
                        varLinks.push({ sym: containerSym, expr: argExpr });
                      }
                    }
                    if (cur.type !== "MemberExpression") {
                      break;
                    }
                    cur = unwrapExpr(cur.object);
                  }
                }
                if (methodName === "pipe") {
                  for (const pipeArgRaw of node.arguments ?? []) {
                    const pipeArg = unwrapExpr(pipeArgRaw);
                    if (pipeArg === null || pipeArg === undefined) {
                      continue;
                    }
                    if (pipeArg.type === "CallExpression") {
                      const pipeCallInfo = extractCallTargetAndArgs(pipeArg);
                      const pipeComb = getEffectCombinatorName(
                        pipeCallInfo?.target ?? pipeArg.callee,
                      );
                      const pipeArgs = pipeCallInfo?.args ?? pipeArg.arguments ?? [];
                      if (
                        pipeComb !== null &&
                        EFFECT_VALUE_COMBINATORS.has(pipeComb) &&
                        pipeArgs.length === 1
                      ) {
                        registerCallbackLink({
                          reportNode: node,
                          receiverExpr: callee.object,
                          cbNode: unwrapExpr(pipeArgs[0]),
                          paramIndices: [0],
                          effectValueSource: true,
                        });
                      }
                    } else if (pipeArg.type === "Identifier") {
                      const stepSym = getTsSymbol(pipeArg);
                      const stepCb =
                        stepSym !== undefined ? effectPipeStepCbBySym.get(stepSym) : undefined;
                      if (stepCb !== undefined) {
                        registerCallbackLink({
                          reportNode: node,
                          receiverExpr: callee.object,
                          cbNode: stepCb,
                          paramIndices: [0],
                          effectValueSource: true,
                        });
                      }
                    }
                  }
                }
                const iterMethods = new Set([
                  "forEach",
                  "map",
                  "filter",
                  "find",
                  "findLast",
                  "some",
                  "every",
                  "flatMap",
                ]);
                const cbNode = unwrapExpr(node.arguments[0]);
                if (
                  iterMethods.has(methodName) &&
                  !isEffectNamespaceExpr(callee.object) &&
                  cbNode !== null &&
                  cbNode !== undefined
                ) {
                  registerCallbackLink({
                    reportNode: node,
                    receiverExpr: callee.object,
                    cbNode,
                    paramIndices: [0, 2],
                  });
                } else if (
                  (methodName === "then" || methodName === "catch") &&
                  cbNode !== null &&
                  cbNode !== undefined
                ) {
                  const promiseCbArgs =
                    methodName === "then"
                      ? [cbNode, unwrapExpr(node.arguments[1])]
                      : [cbNode];
                  for (const promiseCb of promiseCbArgs) {
                    if (promiseCb === null || promiseCb === undefined) {
                      continue;
                    }
                    registerCallbackLink({
                      reportNode: node,
                      receiverExpr: callee.object,
                      cbNode: promiseCb,
                      paramIndices: [0],
                    });
                  }
                } else if (
                  (methodName === "reduce" || methodName === "reduceRight") &&
                  cbNode !== null &&
                  cbNode !== undefined
                ) {
                  registerCallbackLink({
                    reportNode: node,
                    receiverExpr: callee.object,
                    cbNode,
                    paramIndices: [0, 1, 3],
                  });
                  if (node.arguments[1] !== undefined) {
                    registerCallbackLink({
                      reportNode: node,
                      receiverExpr: node.arguments[1],
                      cbNode,
                      paramIndices: [0],
                    });
                  }
                }
              }
              if (obj?.type === "Identifier" && methodName !== null) {
                if (
                  aliasedObjectLocals.has(obj.name) &&
                  methodName === "assign" &&
                  node.arguments.length > 1
                ) {
                  const assignTarget = unwrapExpr(node.arguments[0]);
                  if (assignTarget?.type === "Identifier") {
                    const targetSym = getTsSymbol(assignTarget);
                    if (targetSym !== undefined) {
                      for (const src of node.arguments.slice(1)) {
                        const srcExpr = src.type === "SpreadElement" ? src.argument : src;
                        varLinks.push({ sym: targetSym, expr: srcExpr });
                      }
                    }
                  }
                }
              }
            }
            const mutatorTarget = extractMutatorCallTarget(node, { aliasedObjectLocals, aliasedReflectLocals, aliasedObjectMutators, aliasedReflectMutators }, unwrapExpr);
            if (mutatorTarget !== null) {
              mutationSites.push({
                reportNode: node,
                targetNode: mutatorTarget,
                message:
                  "Mutating imported bindings or Context service values via Object/Reflect helpers is banned in src/.",
              });
            }
          },
          "Program:exit"() {
            const addFnExprLink = (sym, expr) => {
              if (sym === undefined || expr === null || expr === undefined) {
                return false;
              }
              let exprs = fnExprLinksBySym.get(sym);
              if (exprs === undefined) {
                exprs = new Set();
                fnExprLinksBySym.set(sym, exprs);
              }
              if (exprs.has(expr)) {
                return false;
              }
              exprs.add(expr);
              return true;
            };
            for (const link of varLinks) {
              addFnExprLink(link.sym, link.expr);
            }
            for (const [sym, expr] of fnAliasExprMap.entries()) {
              addFnExprLink(sym, expr);
            }
            let fnLinksChanged = true;
            let fnLinkPasses = 0;
            while (fnLinksChanged && fnLinkPasses < 16) {
              fnLinksChanged = false;
              fnLinkPasses += 1;
              for (const call of callLinks) {
                const targetLocalFns =
                  call.paramSpecs !== undefined
                    ? [{ paramSpecs: call.paramSpecs, returns: [] }]
                    : fnTargetsOfExpr(call.calleeExpr).localFns;
                if (targetLocalFns.length === 0) {
                  continue;
                }
                for (const fnInfo of targetLocalFns) {
                  let spreadFrom = null;
                  for (let argIdx = 0; argIdx < call.args.length; argIdx += 1) {
                    const arg = call.args[argIdx];
                    if (arg === undefined) {
                      continue;
                    }
                    const isSpread = arg.type === "SpreadElement";
                    const rawArg = isSpread ? arg.argument : arg;
                    if (isSpread && spreadFrom === null) {
                      spreadFrom = argIdx;
                    }
                    for (let pIdx = 0; pIdx < fnInfo.paramSpecs.length; pIdx += 1) {
                      const spec = fnInfo.paramSpecs[pIdx];
                      const matches =
                        pIdx === argIdx ||
                        (spreadFrom !== null && pIdx >= spreadFrom) ||
                        (spec.isRest && (argIdx >= pIdx || spreadFrom !== null));
                      if (!matches) {
                        continue;
                      }
                      for (const paramSym of spec.syms) {
                        if (addFnExprLink(paramSym, rawArg)) {
                          fnLinksChanged = true;
                        }
                      }
                    }
                  }
                }
              }
              for (const cb of callbackLinks) {
                if (Array.isArray(cb.paramSyms)) {
                  for (const paramSym of cb.paramSyms) {
                    if (addFnExprLink(paramSym, cb.receiverExpr)) {
                      fnLinksChanged = true;
                    }
                  }
                } else if (cb.cbExpr !== undefined && Array.isArray(cb.paramIndices)) {
                  const targetLocalFns = fnTargetsOfExpr(cb.cbExpr).localFns;
                  for (const fnInfo of targetLocalFns) {
                    for (const idx of cb.paramIndices) {
                      for (const paramSym of fnInfo.paramSpecs[idx]?.syms ?? []) {
                        if (addFnExprLink(paramSym, cb.receiverExpr)) {
                          fnLinksChanged = true;
                        }
                      }
                    }
                  }
                }
              }
            }

            let changed = true;
            while (changed) {
              changed = false;
              for (const link of varLinks) {
                if (!protectedSymbols.has(link.sym) && isProtectedExpr(link.expr)) {
                  protectedSymbols.add(link.sym);
                  changed = true;
                }
              }
              for (const call of callLinks) {
                const targetLocalFns =
                  call.paramSpecs !== undefined
                    ? [{ paramSpecs: call.paramSpecs, returns: [] }]
                    : fnTargetsOfExpr(call.calleeExpr).localFns;
                if (targetLocalFns.length === 0) {
                  continue;
                }
                for (const fnInfo of targetLocalFns) {
                  const paramSpecs = fnInfo.paramSpecs;
                  let spreadFrom = null;
                  for (let argIdx = 0; argIdx < call.args.length; argIdx += 1) {
                    const arg = call.args[argIdx];
                    if (arg === undefined) {
                      continue;
                    }
                    const isSpread = arg.type === "SpreadElement";
                    const rawArg = isSpread ? arg.argument : arg;
                    if (!isProtectedExpr(rawArg)) {
                      continue;
                    }
                    if (isSpread && spreadFrom === null) {
                      spreadFrom = argIdx;
                    }
                    for (let pIdx = 0; pIdx < paramSpecs.length; pIdx += 1) {
                      const spec = paramSpecs[pIdx];
                      const matches =
                        pIdx === argIdx ||
                        (spreadFrom !== null && pIdx >= spreadFrom) ||
                        (spec.isRest && (argIdx >= pIdx || spreadFrom !== null));
                      if (!matches) {
                        continue;
                      }
                      for (const paramSym of spec.syms) {
                        if (!protectedSymbols.has(paramSym)) {
                          protectedSymbols.add(paramSym);
                          changed = true;
                        }
                      }
                    }
                  }
                }
              }
              for (const cb of callbackLinks) {
                const cbProtected = cb.alwaysProtected
                  ? true
                  : cb.effectValueSource
                    ? isProtectedEffectValueSource(cb.receiverExpr)
                    : isProtectedExpr(cb.receiverExpr);
                if (!cbProtected) {
                  continue;
                }
                if (Array.isArray(cb.paramSyms)) {
                  for (const paramSym of cb.paramSyms) {
                    if (!protectedSymbols.has(paramSym)) {
                      protectedSymbols.add(paramSym);
                      changed = true;
                    }
                  }
                } else if (cb.cbExpr !== undefined && Array.isArray(cb.paramIndices)) {
                  const targetLocalFns = fnTargetsOfExpr(cb.cbExpr).localFns;
                  for (const fnInfo of targetLocalFns) {
                    for (const idx of cb.paramIndices) {
                      for (const paramSym of fnInfo.paramSpecs[idx]?.syms ?? []) {
                        if (!protectedSymbols.has(paramSym)) {
                          protectedSymbols.add(paramSym);
                          changed = true;
                        }
                      }
                    }
                  }
                }
              }
            }
            if (objectIntrospectionSites.length > 0) {
              let pkgChanged = true;
              while (pkgChanged) {
                pkgChanged = false;
                for (const link of varLinks) {
                  if (!packageDerivedSymbols.has(link.sym) && isPackageDerivedExpr(link.expr)) {
                    packageDerivedSymbols.add(link.sym);
                    pkgChanged = true;
                  }
                }
                for (const call of callLinks) {
                  const targetLocalFns =
                    call.paramSpecs !== undefined
                      ? [{ paramSpecs: call.paramSpecs, returns: [] }]
                      : fnTargetsOfExpr(call.calleeExpr).localFns;
                  if (targetLocalFns.length === 0) {
                    continue;
                  }
                  for (const fnInfo of targetLocalFns) {
                    let spreadFrom = null;
                    for (let argIdx = 0; argIdx < call.args.length; argIdx += 1) {
                      const arg = call.args[argIdx];
                      if (arg === undefined) {
                        continue;
                      }
                      const isSpread = arg.type === "SpreadElement";
                      const rawArg = isSpread ? arg.argument : arg;
                      if (!isPackageDerivedExpr(rawArg)) {
                        continue;
                      }
                      if (isSpread && spreadFrom === null) {
                        spreadFrom = argIdx;
                      }
                      for (let pIdx = 0; pIdx < fnInfo.paramSpecs.length; pIdx += 1) {
                        const spec = fnInfo.paramSpecs[pIdx];
                        const matches =
                          pIdx === argIdx ||
                          (spreadFrom !== null && pIdx >= spreadFrom) ||
                          (spec.isRest && (argIdx >= pIdx || spreadFrom !== null));
                        if (!matches) {
                          continue;
                        }
                        for (const paramSym of spec.syms) {
                          if (!packageDerivedSymbols.has(paramSym)) {
                            packageDerivedSymbols.add(paramSym);
                            pkgChanged = true;
                          }
                        }
                      }
                    }
                  }
                }
                for (const cb of callbackLinks) {
                  const cbPkgDerived = cb.packageDerived
                    ? true
                    : cb.effectValueSource
                      ? isProtectedEffectValueSource(cb.receiverExpr) &&
                        isPackageDerivedExpr(cb.receiverExpr)
                      : isPackageDerivedExpr(cb.receiverExpr);
                  if (!cbPkgDerived) {
                    continue;
                  }
                  if (Array.isArray(cb.paramSyms)) {
                    for (const paramSym of cb.paramSyms) {
                      if (!packageDerivedSymbols.has(paramSym)) {
                        packageDerivedSymbols.add(paramSym);
                        pkgChanged = true;
                      }
                    }
                  } else if (cb.cbExpr !== undefined && Array.isArray(cb.paramIndices)) {
                    const targetLocalFns = fnTargetsOfExpr(cb.cbExpr).localFns;
                    for (const fnInfo of targetLocalFns) {
                      for (const idx of cb.paramIndices) {
                        for (const paramSym of fnInfo.paramSpecs[idx]?.syms ?? []) {
                          if (!packageDerivedSymbols.has(paramSym)) {
                            packageDerivedSymbols.add(paramSym);
                            pkgChanged = true;
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
            for (const site of mutationSites) {
              if (site.identifierOnly) {
                const target = unwrapExpr(site.targetNode);
                const sym = getTsSymbol(target);
                if (
                  (target?.type === "Identifier" && importedNames.has(target.name)) ||
                  (sym !== undefined && isImportBindingSymbol(sym))
                ) {
                  context.report({ node: site.reportNode, message: site.message });
                }
                continue;
              }
              if (isProtectedExpr(site.targetNode)) {
                context.report({ node: site.reportNode, message: site.message });
              }
            }
            for (const site of borrowedMutatorSites) {
              if (isCollectionMutatorExpr(site.fnExpr)) {
                context.report({
                  node: site.reportNode,
                  message:
                    "Borrowing Map/Set/WeakMap/WeakSet mutators via .call/.apply/.bind is banned in src/.",
                });
              }
            }
            const isReceiverArgProtected = (args, targetIndex) => {
              let firstSpreadIdx = -1;
              for (let i = 0; i <= targetIndex && i < args.length; i += 1) {
                if (args[i]?.type === "SpreadElement") {
                  firstSpreadIdx = i;
                  break;
                }
              }
              if (firstSpreadIdx !== -1) {
                for (let i = firstSpreadIdx; i < args.length; i += 1) {
                  const arg = args[i];
                  if (arg === undefined) {
                    continue;
                  }
                  const rawArg = arg.type === "SpreadElement" ? arg.argument : arg;
                  if (isProtectedExpr(rawArg)) {
                    return true;
                  }
                }
                return false;
              }
              const targetArg = args[targetIndex];
              return targetArg !== undefined && isProtectedExpr(targetArg);
            };
            const reportedBorrowedArrayCallNodes = new Set();
            const reportBorrowedArrayMutatorCall = (reportNode) => {
              if (reportedBorrowedArrayCallNodes.has(reportNode)) {
                return;
              }
              reportedBorrowedArrayCallNodes.add(reportNode);
              context.report({
                node: reportNode,
                message:
                  "Borrowing Array mutators via .call/.apply/.bind on imported bindings or Context service values is banned in src/.",
              });
            };
            for (const site of borrowedArrayMutatorCalls) {
              if (isArrayMutatorExpr(site.fnExpr) && isReceiverArgProtected(site.args, 0)) {
                reportBorrowedArrayMutatorCall(site.reportNode);
                continue;
              }
              if (isFunctionBorrowMethodExpr(site.fnExpr)) {
                const firstArg = site.args[0];
                const hasMutator =
                  firstArg?.type === "SpreadElement"
                    ? site.args.some((arg) =>
                        containsArrayMutatorExpr(
                          arg.type === "SpreadElement" ? arg.argument : arg,
                        ),
                      )
                    : firstArg !== undefined && isArrayMutatorExpr(firstArg);
                const receiverProtected =
                  firstArg?.type === "SpreadElement"
                    ? isReceiverArgProtected(site.args, 0)
                    : isReceiverArgProtected(site.args, 1);
                if (hasMutator && receiverProtected) {
                  reportBorrowedArrayMutatorCall(site.reportNode);
                }
              }
            }
            for (const site of boundArrayMutatorCallerCalls) {
              if (
                isBoundArrayMutatorCallerExpr(site.calleeExpr) &&
                isReceiverArgProtected(site.args, 0)
              ) {
                reportBorrowedArrayMutatorCall(site.reportNode);
              }
            }
            for (const site of objectIntrospectionSites) {
              if (isPackageDerivedExpr(site.targetNode)) {
                context.report({
                  node: site.reportNode,
                  message:
                    "Inspecting Effect/Zod bindings or package-factory values via Object.values/Object.entries is banned in src/.",
                });
              }
            }
            for (const extCall of externalCallSites) {
              const taintedArgIndices = new Set();
              let spreadFromIndex = null;
              for (let argIdx = 0; argIdx < extCall.args.length; argIdx += 1) {
                const arg = extCall.args[argIdx];
                if (arg === undefined) {
                  continue;
                }
                const isSpread = arg.type === "SpreadElement";
                const rawArg = isSpread ? arg.argument : arg;
                if (isProtectedExpr(rawArg)) {
                  taintedArgIndices.add(argIdx);
                  if (isSpread && spreadFromIndex === null) {
                    spreadFromIndex = argIdx;
                  }
                }
              }
              if (taintedArgIndices.size === 0 && spreadFromIndex === null) {
                continue;
              }
              const externalFns = fnTargetsOfExpr(extCall.calleeExpr).externalTsFns;
              if (
                externalFns.some((tsFn) =>
                  tsFunctionMutatesArgs(tsFn, taintedArgIndices, spreadFromIndex),
                )
              ) {
                context.report({
                  node: extCall.reportNode,
                  message:
                    "Passing an imported binding or Context service value to a cross-module helper that mutates its parameter is banned in src/.",
                });
              }
            }
            const reportedCallbackNodes = new Set();
            for (const cb of callbackLinks) {
              const cbProtected = cb.alwaysProtected
                ? true
                : cb.effectValueSource
                  ? isProtectedEffectValueSource(cb.receiverExpr)
                  : isProtectedExpr(cb.receiverExpr);
              if (
                cb.cbExpr === undefined ||
                !Array.isArray(cb.paramIndices) ||
                cb.reportNode === undefined ||
                reportedCallbackNodes.has(cb.reportNode) ||
                !cbProtected
              ) {
                continue;
              }
              const externalFns = fnTargetsOfExpr(cb.cbExpr).externalTsFns;
              if (
                externalFns.some((tsFn) =>
                  tsFunctionMutatesArgs(tsFn, new Set(cb.paramIndices), null),
                )
              ) {
                reportedCallbackNodes.add(cb.reportNode);
                context.report({
                  node: cb.reportNode,
                  message:
                    "Passing an imported binding or Context service value to a cross-module helper that mutates its parameter is banned in src/.",
                });
              }
            }
          },
        };
      },
    },
    "no-regexp-legacy-statics": {
      meta: {
        type: "problem",
        schema: [],
      },
      create(context) {
        const legacyStatics = new Set(REGEXP_LEGACY_STATICS);
        const reportLegacyStatic = (node, propName) => {
          context.report({
            node,
            message: `Access to RegExp legacy static property '${propName}' is banned in src/.`,
          });
        };
        return {
          MemberExpression(node) {
            const propName =
              !node.computed && node.property.type === "Identifier"
                ? node.property.name
                : node.computed
                  ? staticStringOf(node.property)
                  : null;
            if (propName !== null && legacyStatics.has(propName)) {
              reportLegacyStatic(node, propName);
            }
          },
          "ObjectPattern > Property"(node) {
            const keyName =
              !node.computed && node.key.type === "Identifier"
                ? node.key.name
                : staticStringOf(node.key);
            if (keyName !== null && legacyStatics.has(keyName)) {
              reportLegacyStatic(node, keyName);
            }
          },
          "BinaryExpression[operator='in']"(node) {
            const leftStr = staticStringOf(node.left);
            if (leftStr !== null && legacyStatics.has(leftStr)) {
              reportLegacyStatic(node, leftStr);
            }
          },
        };
      },
    },
  },
});
