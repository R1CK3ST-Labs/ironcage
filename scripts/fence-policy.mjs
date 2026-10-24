/**
 * Shared fence policy. eslint.config.mjs applies it, and the verifier
 * requires the loaded config to still contain it.
 */

export const REQUIRED_HOST_ROOTS = [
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
];

export const hostImportGroups = REQUIRED_HOST_ROOTS.flatMap((name) => [
  name,
  `${name}/*`,
  `node:${name}`,
  `node:${name}/*`,
]);

export const extraHostSpecifiers = [
  "fs/promises",
  "node:fs/promises",
  "dns/promises",
  "node:dns/promises",
  "readline/promises",
  "node:readline/promises",
];

export const requiredHostImportSpecs = [
  ...REQUIRED_HOST_ROOTS.flatMap((name) => [name, `node:${name}`]),
  ...extraHostSpecifiers,
];

export const AGENT_GLOBAL_NAMES = [
  "console",
  "eval",
  "fetch",
  "Function",
  "global",
  "globalThis",
  "process",
  "Reflect",
  "self",
  "window",
];

export const SYNTAX_DYNAMIC_IMPORT = "ImportExpression";
export const SYNTAX_TRY = "TryStatement";
export const SYNTAX_REQUIRE = "CallExpression[callee.name='require']";
export const SYNTAX_GLOBAL_MEMBER =
  "MemberExpression[object.name=/^(globalThis|global|window|self)$/]";
export const SYNTAX_GLOBAL_COMPUTED =
  "MemberExpression[computed=true][object.name=/^(window|global|globalThis|self|process)$/]";

export const REQUIRED_SYNTAX_SELECTORS = [
  SYNTAX_DYNAMIC_IMPORT,
  SYNTAX_TRY,
  SYNTAX_REQUIRE,
  SYNTAX_GLOBAL_MEMBER,
  SYNTAX_GLOBAL_COMPUTED,
];

export const CLASSIFIED_PROPERTY = "__classifiedValue";
