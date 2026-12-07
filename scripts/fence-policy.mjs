import path from "node:path";
import { EXPLICIT_INTRINSIC_NAMES, REGEXP_LEGACY_STATICS } from "./harden-intrinsics.mjs";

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

export const BUILTIN_HOST_GLOBAL_NAMES = deepFreeze([
  "__zod_globalConfig",
  "__zod_globalRegistry",
  "atob",
  "btoa",
  "clearImmediate",
  "clearInterval",
  "clearTimeout",
  "console",
  "crypto",
  "decodeURI",
  "decodeURIComponent",
  "encodeURI",
  "encodeURIComponent",
  "escape",
  "eval",
  "fetch",
  "global",
  "globalThis",
  "isFinite",
  "isNaN",
  "navigator",
  "parseFloat",
  "parseInt",
  "performance",
  "process",
  "queueMicrotask",
  "setImmediate",
  "setInterval",
  "setTimeout",
  "structuredClone",
  "unescape",
]);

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
  effect: ["Cause", "Context", "Data", "Effect", "Layer", "Option", "Schema", "SchemaGetter"],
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
  "MemberExpression[computed=false][property.name=/^(custom|instanceof|instanceOf|function|config|globalRegistry|core|regexes|locales)$/]",
  "MemberExpression[computed=true][property.value=/^(custom|instanceof|instanceOf|function|config|globalRegistry|core|regexes|locales)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(custom|instanceof|instanceOf|function|config|globalRegistry|core|regexes|locales)$/]",
  "ObjectPattern > Property[key.name=/^(custom|instanceof|instanceOf|function|config|globalRegistry|core|regexes|locales)$/], ObjectPattern > Property[key.value=/^(custom|instanceof|instanceOf|function|config|globalRegistry|core|regexes|locales)$/]",
  "MemberExpression[computed=false][property.name=/^(declare|declareConstructor|declareRefinement)$/]",
  "MemberExpression[computed=true][property.value=/^(declare|declareConstructor|declareRefinement)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(declare|declareConstructor|declareRefinement)$/]",
  "ObjectPattern > Property[key.name=/^(declare|declareConstructor|declareRefinement)$/], ObjectPattern > Property[key.value=/^(declare|declareConstructor|declareRefinement)$/]",
]);

export const SYNTAX_UNSAFE_MEMBER_SELECTORS = deepFreeze([
  "MemberExpression[computed=false][property.name=/^(cast|unsafe.*|requestUnsafe)$/]",
  "MemberExpression[computed=true][property.value=/^(cast|unsafe.*|requestUnsafe)$/]",
  "MemberExpression[computed=true][property.type='TemplateLiteral'][property.expressions.length=0][property.quasis.0.value.cooked=/^(cast|unsafe.*|requestUnsafe)$/]",
  "ObjectPattern > Property[key.name=/^(cast|unsafe.*|requestUnsafe)$/], ObjectPattern > Property[key.value=/^(cast|unsafe.*|requestUnsafe)$/]",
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
  allowHttpTransportLiveImport,
  forbidHttpTransportLiveReexport,
  boundHttpTransportLocals,
  kind,
  specifiers,
}) => {
  const resolvedBase = resolved.replace(EXT_SUFFIX_RE, "");
  const restriction = CAPABILITY_RUNNER_RESTRICTIONS.find(
    (entry) => entry.modulePath === resolvedBase,
  );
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

        const checkWriteTarget = (reportNode, target) => {
          if (isBuiltinOrPrototypeWriteTarget(target)) {
            context.report({
              node: reportNode,
              message: "Mutating built-in globals or prototypes is banned in src/.",
            });
          }
        };

        return {
          VariableDeclarator(node) {
            if (node.init === null || node.init === undefined) {
              return;
            }
            if (node.init.type === "Identifier") {
              if (aliasedObjectLocals.has(node.init.name) && node.id.type === "Identifier") {
                aliasedObjectLocals.add(node.id.name);
              }
              if (aliasedReflectLocals.has(node.init.name) && node.id.type === "Identifier") {
                aliasedReflectLocals.add(node.id.name);
              }
            }
            const unwrappedInit = unwrapChain(node.init);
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
            const callee = unwrapChain(node.callee);
            if (callee === null || callee === undefined) {
              return;
            }
            let isBuiltinMutatorCall = false;
            if (callee.type === "Identifier") {
              isBuiltinMutatorCall =
                aliasedObjectMutators.has(callee.name) || aliasedReflectMutators.has(callee.name);
            } else if (callee.type === "MemberExpression") {
              const methodName =
                !callee.computed && callee.property.type === "Identifier"
                  ? callee.property.name
                  : staticStringOf(callee.property);
              const obj = unwrapChain(callee.object);
              if (obj?.type === "Identifier" && methodName !== null) {
                if (aliasedObjectLocals.has(obj.name) && OBJECT_MUTATORS.has(methodName)) {
                  isBuiltinMutatorCall = true;
                } else if (aliasedReflectLocals.has(obj.name) && REFLECT_MUTATORS.has(methodName)) {
                  isBuiltinMutatorCall = true;
                }
              }
            }
            if (isBuiltinMutatorCall && node.arguments.length > 0) {
              const target = node.arguments[0];
              if (isBuiltinOrPrototypeValue(target)) {
                context.report({
                  node,
                  message: "Mutating built-in globals or prototypes via Object/Reflect helpers is banned in src/.",
                });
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

        return {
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
        const REFLECT_MUTATORS = new Set([
          "defineProperty",
          "deleteProperty",
          "set",
          "setPrototypeOf",
        ]);

        const importedNames = new Set();
        const aliasedObjectLocals = new Set(["Object"]);
        const aliasedReflectLocals = new Set(["Reflect"]);
        const aliasedObjectMutators = new Set();
        const aliasedReflectMutators = new Set();
        const protectedSymbols = new Set();
        const varLinks = [];
        const callLinks = [];
        const callbackLinks = [];
        const localFunctionMap = new Map();
        const localFunctionReturns = new Map();
        const withResolversHolders = new Set();
        const withResolversResolveMap = new Map();
        const mutationSites = [];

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
            const calleeSym = getTsSymbol(callee);
            if (calleeSym !== undefined) {
              const fnReturns = localFunctionReturns.get(calleeSym);
              if (fnReturns !== undefined && fnReturns.some((ret) => isProtectedExpr(ret, visited))) {
                return true;
              }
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

        const registerFunction = (fnNode, idNode) => {
          const fnSym = idNode !== null && idNode !== undefined ? getTsSymbol(idNode) : undefined;
          if (fnSym === undefined) {
            return;
          }
          const paramSyms = [];
          for (const param of fnNode.params ?? []) {
            const ids = [];
            collectPatternIdentifiers(param, ids);
            const syms = ids.map((id) => getTsSymbol(id)).filter(Boolean);
            paramSyms.push(syms);
          }
          localFunctionMap.set(fnSym, paramSyms);
          localFunctionReturns.set(fnSym, collectFunctionReturns(fnNode));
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

        return {
          ImportDeclaration(node) {
            if (node.importKind === "type") {
              return;
            }
            for (const spec of node.specifiers ?? []) {
              if (spec.importKind === "type") {
                continue;
              }
              if (spec.local?.name) {
                importedNames.add(spec.local.name);
                const sym = getTsSymbol(spec.local);
                if (sym !== undefined) {
                  protectedSymbols.add(sym);
                }
              }
            }
          },
          FunctionDeclaration(node) {
            if (node.id !== null) {
              registerFunction(node, node.id);
            }
          },
          VariableDeclarator(node) {
            if (node.init === null || node.init === undefined) {
              return;
            }
            const init = unwrapExpr(node.init);
            if (init?.type === "Identifier" && node.id.type === "Identifier") {
              if (aliasedObjectLocals.has(init.name)) {
                aliasedObjectLocals.add(node.id.name);
              }
              if (aliasedReflectLocals.has(init.name)) {
                aliasedReflectLocals.add(node.id.name);
              }
            }
            if (node.id.type === "ObjectPattern" && init?.type === "Identifier") {
              const fromObj = aliasedObjectLocals.has(init.name);
              const fromReflect = aliasedReflectLocals.has(init.name);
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
                  fromReflect &&
                  keyName !== null &&
                  REFLECT_MUTATORS.has(keyName) &&
                  prop.value.type === "Identifier"
                ) {
                  aliasedReflectMutators.add(prop.value.name);
                }
              }
            }
            if (
              node.id.type === "Identifier" &&
              (init?.type === "ArrowFunctionExpression" || init?.type === "FunctionExpression")
            ) {
              registerFunction(init, node.id);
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
          CallExpression(node) {
            const callee = unwrapExpr(node.callee);
            if (callee === null || callee === undefined) {
              return;
            }
            const calleeSym = getTsSymbol(callee);
            if (calleeSym !== undefined) {
              callLinks.push({ calleeSym, args: node.arguments ?? [] });
              const linkedPromiseSym = withResolversResolveMap.get(calleeSym);
              if (linkedPromiseSym !== undefined && node.arguments.length > 0) {
                const arg0 = node.arguments[0];
                varLinks.push({
                  sym: linkedPromiseSym,
                  expr: arg0.type === "SpreadElement" ? arg0.argument : arg0,
                });
              }
            }
            let isMutatorCall = false;
            if (callee.type === "Identifier") {
              isMutatorCall =
                aliasedObjectMutators.has(callee.name) || aliasedReflectMutators.has(callee.name);
            } else if (callee.type === "MemberExpression") {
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
                if (iterMethods.has(methodName) && cbNode !== null && cbNode !== undefined) {
                  if (
                    cbNode.type === "ArrowFunctionExpression" ||
                    cbNode.type === "FunctionExpression"
                  ) {
                    callbackLinks.push({
                      receiverExpr: callee.object,
                      paramSyms: collectParamSymsAt(cbNode, [0, 2]),
                    });
                  } else {
                    const cbSym = getTsSymbol(cbNode);
                    if (cbSym !== undefined) {
                      callbackLinks.push({
                        receiverExpr: callee.object,
                        fnSym: cbSym,
                        paramIndices: [0, 2],
                      });
                    }
                  }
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
                    if (
                      promiseCb.type === "ArrowFunctionExpression" ||
                      promiseCb.type === "FunctionExpression"
                    ) {
                      callbackLinks.push({
                        receiverExpr: callee.object,
                        paramSyms: collectParamSymsAt(promiseCb, [0]),
                      });
                    } else {
                      const cbSym = getTsSymbol(promiseCb);
                      if (cbSym !== undefined) {
                        callbackLinks.push({
                          receiverExpr: callee.object,
                          fnSym: cbSym,
                          paramIndices: [0],
                        });
                      }
                    }
                  }
                } else if (
                  (methodName === "reduce" || methodName === "reduceRight") &&
                  cbNode !== null &&
                  cbNode !== undefined
                ) {
                  if (
                    cbNode.type === "ArrowFunctionExpression" ||
                    cbNode.type === "FunctionExpression"
                  ) {
                    callbackLinks.push({
                      receiverExpr: callee.object,
                      paramSyms: collectParamSymsAt(cbNode, [0, 1, 3]),
                    });
                    if (node.arguments[1] !== undefined) {
                      callbackLinks.push({
                        receiverExpr: node.arguments[1],
                        paramSyms: collectParamSymsAt(cbNode, [0]),
                      });
                    }
                  } else {
                    const cbSym = getTsSymbol(cbNode);
                    if (cbSym !== undefined) {
                      callbackLinks.push({
                        receiverExpr: callee.object,
                        fnSym: cbSym,
                        paramIndices: [0, 1, 3],
                      });
                      if (node.arguments[1] !== undefined) {
                        callbackLinks.push({
                          receiverExpr: node.arguments[1],
                          fnSym: cbSym,
                          paramIndices: [0],
                        });
                      }
                    }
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
                if (aliasedObjectLocals.has(obj.name) && OBJECT_MUTATORS.has(methodName)) {
                  isMutatorCall = true;
                } else if (aliasedReflectLocals.has(obj.name) && REFLECT_MUTATORS.has(methodName)) {
                  isMutatorCall = true;
                }
              }
            }
            if (isMutatorCall && node.arguments.length > 0) {
              mutationSites.push({
                reportNode: node,
                targetNode: node.arguments[0],
                message:
                  "Mutating imported bindings or Context service values via Object/Reflect helpers is banned in src/.",
              });
            }
          },
          "Program:exit"() {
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
                const paramSymsList = localFunctionMap.get(call.calleeSym);
                if (paramSymsList === undefined) {
                  continue;
                }
                for (let idx = 0; idx < paramSymsList.length; idx += 1) {
                  const arg = call.args[idx];
                  if (arg === undefined || !isProtectedExpr(arg)) {
                    continue;
                  }
                  for (const paramSym of paramSymsList[idx] ?? []) {
                    if (!protectedSymbols.has(paramSym)) {
                      protectedSymbols.add(paramSym);
                      changed = true;
                    }
                  }
                }
              }
              for (const cb of callbackLinks) {
                if (!isProtectedExpr(cb.receiverExpr)) {
                  continue;
                }
                if (Array.isArray(cb.paramSyms)) {
                  for (const paramSym of cb.paramSyms) {
                    if (!protectedSymbols.has(paramSym)) {
                      protectedSymbols.add(paramSym);
                      changed = true;
                    }
                  }
                } else if (cb.fnSym !== undefined && Array.isArray(cb.paramIndices)) {
                  const paramSymsList = localFunctionMap.get(cb.fnSym);
                  if (paramSymsList !== undefined) {
                    for (const idx of cb.paramIndices) {
                      for (const paramSym of paramSymsList[idx] ?? []) {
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
