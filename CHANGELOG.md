# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Exported `hasSealedClassifiedBox` from `ironcage/security/pii` (`src/security/pii.ts`) so `isClassifiedBox` in `src/shared/type-guards.ts` checks for a genuine `SealedBox` instance rather than duck-typed properties, and exported `./harden` (`import { hardenIntrinsics } from "ironcage/harden"`, backed by `scripts/harden-intrinsics.mjs` and `.d.mts`) in `package.json`.

### Changed

- AST fence (`eslint.config.mjs`, `scripts/fence-policy.mjs`, `scripts/fence-invariants.mjs`) replaces the `src/` import denylist with an explicit allowlist permitting only exact package roots `effect` and `zod` plus canonical relative imports inside `src/` (blocking unreviewed subpaths such as `effect/socket`, `effect/http`, `effect/process`, devDependencies such as `typescript`, `eslint`, and `vitest`, and relative escapes into `scripts/`, `tests/`, or `node_modules/`).
- Confined user-defined TypeScript type predicates (`x is T`) to `src/shared/type-guards.ts`, removed `makeSealedClassifiedBoxGuard`, and moved `isForbiddenObjectKey` into that audited module.
- Extended `tests/` fence coverage across `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.mjs`, and `.cjs` (excluding the audited `tests/review/cli-harness.mjs` test helper from host imports, `process`, and `try/finally` only).
- `fence.lock.json` (`LOCK_FILES`) now tracks `.npmrc`, `package-lock.json`, `scripts/bootstrap-codegen.mjs`, `scripts/bootstrap-harden.mjs`, `scripts/cli-gate.mjs`, `scripts/cli-init.mjs`, `scripts/cli-review.mjs`, `scripts/cli-runtime.mjs`, `scripts/eslint-worker.mjs`, `scripts/harden-intrinsics.mjs`, `scripts/ironcage-cli-main.mjs`, `scripts/ironcage-cli.mjs`, `src/security/pii.ts`, `src/shared/type-guards.ts`, `tests/fence/dist-eval-preload.mjs`, `tests/fence/harden-preload.mjs`, `tests/fence/singleton-hostile-probe.mjs`, and `tests/review/cli-harness.mjs` in addition to `package.json`, `.gitleaks.toml`, `tsconfig*.json`, `vitest.config.mjs`, the remaining fence scripts, and CI workflows; any edit to those locked files requires regenerating and committing `fence.lock.json` via `node scripts/verify-fence.mjs --update`.

### Security

- Banned Node built-in modules by default (`node:*`), JavaScript source files under `src/`, ambient `declare` statements, additional network globals (`WebSocket`, `EventSource`, `XMLHttpRequest`), direct capability runner imports outside `src/capabilities/` (limiting `HttpTransportLive` imports strictly to `src/decision/provider.ts` and `src/review/llm-provider.ts` and forbidding them from re-exporting it), and mutating built-in globals or prototypes (`fence/no-builtin-mutation`).
- Replaced exported Zod schema singletons (`ClassifiedEmail`, `ClassifiedToken`, `ClassifiedPhone`, `ClassifiedSecret`, `UserPayload`) with frozen `{ parse, safeParse }` facades, froze exported service implementations/Layers (`HttpTransportLive`, `AuditLogLive`, `ReachabilityLive`, `LoggerLive`, `ClockLive`, `makeMemoryAuditLog`, `makeReviewLayer`, `makeDecisionLayer`, `makeSecretExecLive`) and gate policies (`DEFAULT_NOUL_GATE_POLICY`, `DEFAULT_SCORE_GATE_POLICY`, `DEFAULT_DIFF_GATE_POLICY`, `policy-file.ts`), and added type/symbol-resolved `fence/no-imported-member-mutation`.
- Banned `.constructor` member/computed/template/destructured access, `'constructor'` string/template literals, reflection APIs (`Object.getOwnPropertyDescriptor(s)`, `Object.getOwnPropertyNames`, `Object.getOwnPropertySymbols`, `Object.getPrototypeOf`, `Reflect.get*`) outside locked `src/shared/type-guards.ts`, and type-laundering schema hooks (`z.custom`, `z.instanceof`, `z.function`, `Schema.declare*`) in `src/`.
- Extended AST fence capability-runner restrictions on `src/capabilities/secret-exec.ts` to cover `makeSecretExecLive` and `childEnvironment` (replacing removed `SecretExecLive`).
- Enforced `--disallow-code-generation-from-strings` (with behavioral `EvalError` verification, normalized `--no`/`--no-`/underscore/`=false`/`=0` flag stripping, `win32` `SIGHUP`/`SIGBREAK` -> `SIGTERM` mapping, Unix `SIGQUIT` forwarding, and gated `await import("./ironcage-cli-main.mjs")` so the unflagged parent evaluates zero `dist/` modules) across the CLI entrypoints (`scripts/ironcage.mjs` and `scripts/ironcage-cli.mjs`), npm scripts (`review`, `gate`, `doctor`), `.github/workflows/review.yml`, and Vitest workers (`vitest.config.mjs`). In the CLI process only (NOT in Vitest workers), enforced fail-closed startup intrinsic freezing (`scripts/bootstrap-harden.mjs`, override-mistake-taming and freezing `Error.prototype` plus hidden iterator/generator/async-function prototypes) and `CLI_CONTAINMENT_LAYER` isolation (empty `ConfigProvider`, `Logger.layer([])`, silent `Console`, and root-fiber `defaultValue` binding in `scripts/cli-runtime.mjs`). External library consumers importing `dist/` directly must opt in by starting Node with `--disallow-code-generation-from-strings` and invoking `import { hardenIntrinsics } from "ironcage/harden"` (`scripts/harden-intrinsics.mjs`).
- Normalized all static and dynamic relative module specifiers (`import`, `import type`, `export from`, `export *`, dynamic `import()`, `import("...").T`) before matching capability-runner bans and rejected non-canonical spellings (`/./`, `//`, directory bounce `..`).
- Hardened `scripts/fence-invariants.mjs` to assert loaded configs for `.mts`, `.mjs`, `tests/` probes, `src/shared/type-guards.ts`, and wiring files, verify parsed codegen-flag and `scripts/*.mjs` containment (`Effect.run*` restricted to `scripts/cli-runtime.mjs`), enforce a strictly comment-only `.npmrc` (rejecting any active `key=value` or directive line including `node-options`, `ignore-scripts`, `userconfig`, `globalconfig`, and `registry`), detect `TSImportEqualsDeclaration` (`import = require`) and symlinks under `src/`, and create unique `wx`-opened temporary probe files without mutating `src/` during tree scans.
- Restricted Windows `SystemRoot` for `planKeychainRead` strictly to `C:\` paths matching `windir` case-insensitively without UNC, `..`, or trailing-separator tricks (falling back to `C:\Windows`).
- Re-validated `parsePublicHttpsUrl` inside `executeHttps`, blocked RFC 5737 documentation CIDRs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and added a custom DNS lookup check that rejects non-public resolved addresses and pins sockets to the vetted IP.

### Removed (breaking)

- Switched `SecretExec` (`childEnvironment`, `executeSecretCommand`, and `makeSecretExecLive`) from inheriting the parent environment to a minimal OS environment allowlist checked with `Object.hasOwn` against frozen null-prototype lookup tables into null-prototype child environments and `spawn` options (breaking change for wrappers relying on host secrets, `OP_*`, `AWS_*`, `VAULT_*`, `GOOGLE_APPLICATION_CREDENTIALS`, or `IRONCAGE_*`), binding the opt-in eight-variable `credential-helper` profile (`SSH_AUTH_SOCK`, `GNUPGHOME`, `GPG_AGENT_INFO`, `PASSWORD_STORE_DIR`, `XDG_CONFIG_HOME`, `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`) strictly to the configured `IRONCAGE_CREDENTIAL_HELPER` command path.
- Removed public `redactSealedText` from `src/security/pii.ts` and `src/index.ts`; `executeAuthorizedHttp` maps `declassify` failures to fixed tagged messages. Removed `neutralizeUntrustedDelimiters` re-export from `src/review/prompt.ts` (import from `src/shared/validation.js` instead).
- Restricted `src/` imports of `effect` strictly to `Cause`, `Context`, `Data`, `Effect`, `Layer`, `Option`, `Schema`, and `SchemaGetter` and `zod` strictly to `z` (`ALLOWED_SRC_PACKAGE_IMPORTS` in `scripts/fence-policy.mjs`): namespace imports (`import *`), default imports, side-effect imports, re-exports (`export *` / `export { ... } from`), unallowlisted package exports (`Config`, `ConfigProvider`, `Console`, `Logger`, `Predicate`, `Function`, `cast`, `FileSystem`, `Path`, `Terminal`, `Stdio`, `Glob`), symbol-resolved `Effect.log*`/`Effect.run*` and `*Unsafe`/`unsafe*` calls (`fence/no-effect-escape`), `Schema.instanceOf`, TypeScript overload signatures, `import =` aliases, non-literal `in` left operands, and computed member/destructuring keys other than literal strings, literal numbers, or `src/`-declared enum members are now compile/lint-rejected. Adopters needing logging must route logging through the project `Logger` capability service (`src/capabilities/logger.ts`); Effect's `Logger` export is banned in `src/`.

### Fixed

- `SecretExec` ignores `EPIPE` on a credential command's stdin. A helper that exits without reading no longer crashes the process. The command's exit status is unchanged, and stdin and stdout are not logged.
- A non-EPIPE stdin error stops that command and still reports `spawn-failed`.
- Stdout and stderr `error` events are consumed. `EOF`, `ECONNRESET`, and `ERR_STREAM_DESTROYED` on stdin are treated like `EPIPE`. A stop sends `SIGTERM`, then `SIGKILL` if the command has not exited. The escalation timer does not keep the process alive.
- `ClassifiedBox` stores plaintext in an ECMAScript private class field (`SealedBox`) instead of a `WeakMap`; in the CLI after `scripts/bootstrap-harden.mjs` freezes intrinsics at startup (including override-mistake-tamed `Error.prototype` and hidden iterator/generator/async-function prototypes) alongside frozen `makeSecretExecLive` / service Layers and null-prototype `SecretExec` `env` + `spawnOptions`, built-in prototype hooks cannot intercept sealed credentials (library callers importing `dist/` directly must start Node with `--disallow-code-generation-from-strings` and invoke `import { hardenIntrinsics } from "ironcage/harden"` from `scripts/harden-intrinsics.mjs` themselves).
- `buildPrompt` and `buildDiffChecklistRequest` wrap `Files touched:` and unified diffs inside per-run random-nonce `<untrusted_diff_${nonce}>` tags without NFKC-normalizing or stripping invisible characters from reviewed code or file paths; `&`, `<`, and `>` inside the untrusted block are escaped injectively to `&amp;`, `&lt;`, and `&gt;` before rendering stealth/bidi/default-ignorable/confusable Unicode (including Cyrillic, Greek, Armenian, Cherokee, and Mathematical Alphanumerics) as unambiguous `&#xXXXX;` character references with a prompt warning banner and `stealth_unicode` gate question.
- `GateCliContext` (`scripts/cli-gate.mjs` / `scripts/cli-gate.d.mts`) and `ReviewCliContext` (`scripts/cli-review.mjs` / `scripts/cli-review.d.mts`) now require `secretExecLayer` and fail closed with `"no SecretExec layer wired in GateCliContext"` / `"no SecretExec layer wired in ReviewCliContext"` instead of falling back to `SecretExecLive` or an empty environment.
- `resolveEndpoint`, `resolveDecisionEndpoint`, and `executeHttps` reject private, loopback, link-local, unique-local, CGNAT, metadata, and RFC 5737 documentation hosts (`parsePublicHttpsUrl`), and `resolveEndpoint` rejects query parameters and fragments.

## [0.1.0] - 2026-10-25

First public version. It is not published to npm and it is not a git tag.

### Added

- AST fence for agent-written TypeScript: ESLint plus a strict compiler, with no `any`, no type assertions, no dynamic `import` / `require` / `eval`, and no ambient host globals. Raw `try` / `catch` is rejected.
- Host I/O stays in `src/capabilities/`. Only `src/capabilities/logger.ts` may call `console`.
- Opaque `ClassifiedBox` values for email and token fields, audited `declassify`, and redaction from `toJSON`, `toString`, `valueOf`, and Node inspect.
- Fence lock (`fence.lock.json`) over the ESLint config, the shared policy, the verifier, `CODEOWNERS`, and the CI workflow.
- `ironcage review` sends a diff and `checklist/` to a model that is not the author, using a key you supply. `ironcage doctor` reports that key as `set` or `missing` and does not send it.
- Versioned checklist rules under `checklist/`, including an example path from a silent catch to a rule.
- CI runs lint, typecheck, tests, the fence lock, `npm audit`, gitleaks, and Semgrep. Actions are pinned to commit SHAs.
- Apache-2.0 license, `SECURITY.md`, `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md`.
