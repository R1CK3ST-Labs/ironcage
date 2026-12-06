# Threat model

This document covers the independent reviewer, `ironcage doctor`, and the handling of the provider credential. It is the model for the code in `src/review/`, `src/capabilities/llm-http.ts`, `src/capabilities/secret-exec.ts`, `src/capabilities/reachability.ts`, and `scripts/ironcage.mjs`.

The runtime controls — `--disallow-code-generation-from-strings`, frozen intrinsics (including `Intl`, all `Intl.*` constructors and prototypes, `%IntlSegmentsPrototype%`, `%IntlSegmentIteratorPrototype%`, `Iterator`, `Iterator.prototype`, `%IteratorHelperPrototype%`, `%WrapForValidIteratorPrototype%`, hidden iterator/generator/async-function prototypes, and override-mistake-taming `Error.prototype` plus all seven native Error subclass prototypes `TypeError.prototype`, `RangeError.prototype`, `SyntaxError.prototype`, `EvalError.prototype`, `ReferenceError.prototype`, `URIError.prototype`, and `AggregateError.prototype` before freezing), frozen module singletons (schema facades, service implementations, all 8 exported `Context.Service` tag classes and prototypes, `ServiceProto`, `Layer.empty`, shared `Effect.*` primitives, Layers, and gate policies), null-prototype environment and `spawn` options objects, and the CLI containment layer (`scripts/cli-runtime.mjs`, overriding both `.defaultValue` and `"~effect/Context/defaultValue"` cache entries on `Logger.CurrentLoggers`, `Console.Console`, and `ConfigProvider.ConfigProvider`) — are the security boundary. The ESLint/AST fence (`eslint.config.mjs`, `scripts/fence-policy.mjs`, `scripts/fence-invariants.mjs`) is defense in depth and a convenience for authors; TypeScript types are unsound and are NOT the security boundary, and the fence does not sandbox a running Node process. Under `src/`, packages are restricted to an exact named-import allowlist (`effect` exports `Cause`, `Context`, `Data`, `Effect`, `Layer`, `Option`, `Schema`, `SchemaGetter` only; `zod` exports `z` only — blocking ambient `Config`, `ConfigProvider`, `Console`, `Logger`, `Predicate`, `Function`, `cast`, `FileSystem`, `Path`, `Terminal`, `Stdio`, `Glob`), symbol-resolved `Effect.log*`/`Effect.run*` and `*Unsafe`/`unsafe*` calls (`fence/no-effect-escape`), built-in/prototype mutations (`fence/no-builtin-mutation`, resolved by type/symbol as well as identifier), imported-binding and `Context` service mutations across covered shapes — direct aliases, object/array holders, 1-hop helper-parameter indirections, container mutations (`push`/`unshift`/`fill`/`add`/`splice`/`set`), `Map`/`Set`/`WeakMap` constructor seeding, `for..of` iteration, `.values()`/`.entries()`/`.keys()`/`Array.from`, array callbacks (`forEach`/`map`/`filter`/`find`/`findLast`/`some`/`every`/`flatMap`/`reduce`/`reduceRight`), and `Effect.succeed`/`Effect.sync`/`Option.some`/`Option.getOrThrow`/`Option.getOrElse` round-trips (`fence/no-imported-member-mutation`), `Schema.instanceOf`, TypeScript overload signatures, `import =` aliases, non-literal `in` left operands, and computed keys other than source-level literal strings/numbers or `src/`-declared enum members (`fence/no-dynamic-computed-key`) are rejected regardless of inferred key type.

As runtime defense in depth against string code evaluation and prototype poisoning, `--disallow-code-generation-from-strings` applies to the bin/re-exec child (`scripts/ironcage.mjs` and direct `scripts/ironcage-cli-main.mjs` self-re-exec before `loadCliDeps()` dynamically imports `dist/` modules), npm scripts (`review`, `gate`, `doctor`), and Vitest workers (`vitest.config.mjs`). `.github/workflows/review.yml` is unchanged in this PR: after merge, its existing unflagged `node scripts/ironcage.mjs review ...` invocation runs `scripts/ironcage.mjs`'s self-re-exec gate, `scripts/fence-invariants.mjs` (`verify-fence`) asserts that invocation shape, and the gate does not apply to a PR whose base predates the merge. Note that `--disallow-code-generation-from-strings` does NOT block `node:vm` or `node:worker_threads` (`eval: true`) and does NOT block `import { env } from "node:process"`, so `src/capabilities/` enforces an explicit `node:` host-module allowlist (`node:https`, `node:dns`, `node:net`, type-only `node:http`, and `node:child_process` in `src/capabilities/secret-exec.ts` only) and bans `vm`, `worker_threads`, `process`/`node:process`, `inspector`, `module`, `repl`, `v8`, `wasi`, `cluster`, and `fs`. The CLI entrypoints (`scripts/ironcage.mjs` and self-gating `scripts/ironcage-cli-main.mjs`) statically import only `scripts/bootstrap-codegen.mjs` (gating top-level re-exec strictly on `isAllowedCliEntryArgv1(process.argv[1])` so non-entry host scripts importing `scripts/ironcage-cli-main.mjs` never spawn a re-exec child, and enforcing `--disallow-code-generation-from-strings` via behavioral `EvalError` verification, normalized `--no`/`--no-`/underscore/`=false`/`=0` flag stripping, async `spawn` with `shell: false`, forwarding `SIGINT`/`SIGTERM`/`SIGHUP` plus `SIGQUIT` on Unix and `SIGBREAK` on `win32` — mapping `SIGHUP`/`SIGBREAK` to `SIGTERM` on `win32` with `try/catch` fallback so `UV_ENOSYS` never crashes the parent — mirroring exit codes/signals, and scrubbing `IRONCAGE_CODEGEN_REEXEC` immediately in the flagged child so descendants such as `SecretExec` helpers never inherit it) and `scripts/bootstrap-harden.mjs` (calling `hardenIntrinsics({ throwOnFailure: false })` and `hardenEffectPrimitives()`, exiting 1 if any freeze fails, locking `Error.prepareStackTrace`, override-mistake-taming `Error.prototype` and all 7 native Error subclass prototypes `name`/`message`/`toString`/`constructor` and freezing them alongside all other built-in, `Intl`, `Iterator` helper, and hidden iterator/generator/async-function prototypes plus `ServiceProto`, `Layer.empty`, and shared `Effect.*` primitives). Only after `!isReexecChildRunning` (and, in `loadCliDeps()`, `isEvalBlockedByBehavior()`) is verified do the CLI entrypoints dynamically import `dist/` modules, so an unflagged parent evaluates zero `dist/` modules. Startup intrinsic freezing (`scripts/bootstrap-harden.mjs`) and `CLI_CONTAINMENT_LAYER` (`scripts/cli-runtime.mjs`) apply ONLY in the CLI process, NOT in Vitest workers (which receive `--disallow-code-generation-from-strings` only). Direct library consumers importing `dist/` directly are NOT protected by the CLI bootstrap and must start Node with `--disallow-code-generation-from-strings` and invoke `import { hardenRuntime } from "ironcage/harden"` at startup before importing `dist/` modules for full fail-closed runtime hardening (built-in intrinsics, Effect primitives, and Zod globals; `import { hardenIntrinsics } from "ironcage/harden"` remains available for built-in intrinsics only): `"ironcage/harden"` throws fail-closed by default if any freeze fails (unless `{ throwOnFailure: false }` is passed), and fails open if a library consumer omits calling it. `scripts/eslint-worker.mjs` intentionally runs ESLint without `--disallow-code-generation-from-strings` using the parent environment because `ajv` requires string code generation; it is strictly test and `verify-fence` tooling only, unreachable from `src/` and the CLI, locked in `fence.lock.json`, and fixed to `eslint.config.mjs`.

## Assets

| Asset | Why it matters |
| --- | --- |
| Provider credential | Spend, account access, and a durable secret if it leaks into logs or a pull request |
| Author and reviewer identity | The claim that the reviewer is a different model and a new session |
| Diff under review | Source code, which may itself contain secrets or unreleased work |
| Audit entries | Evidence of who declassified the credential, why, and when |
| Checklist | The rules a review is judged against |

## Trust boundaries

```text
authoring session
    |  writes a diff and, optionally, ironcage.author.json or PR trailers
    v
scripts/ironcage.mjs -> ironcage-cli-main.mjs   reads process.env, files, and argv
    |  passes strings into src/review (sealing happens in src/review/credentials.ts; see Residual risk)
    v
src/review                    checks format, independence, checklist, findings; resolves & seals credential
    |
    +--> SecretExec            keychain or helper, shell false, stdout only on exit 0
    +--> ClassifiedToken       seals the credential
    +--> llm-http              declassifies once, HTTPS POST, redacts the value
    +--> Reachability          HTTPS GET, no credential
    v
provider API                  the host in IRONCAGE_REVIEW_BASE_URL or the default
```

`src/` cannot read `process` or `globalThis`. The CLI scripts (`scripts/ironcage-cli-main.mjs`, `scripts/cli-gate.mjs`, `scripts/cli-review.mjs`) are the environment-variable boundary. `src/capabilities/` enforces an explicit `node:` host-module allowlist (`node:https`, `node:dns`, `node:net`, type-only `node:http`, and `node:child_process` in `src/capabilities/secret-exec.ts` only) and bans `vm`, `worker_threads`, `process`/`node:process`, `inspector`, `module`, `repl`, `v8`, `wasi`, `cluster`, and `fs` because `--disallow-code-generation-from-strings` does NOT block `node:vm`, `node:worker_threads` (`eval: true`), or `import { env } from "node:process"`. Capability files still may not read `process`. Only `src/capabilities/logger.ts` may call `console`.

## Credential handling

The credential is accepted from the keychain, a credential helper, or `IRONCAGE_API_KEY`. It is rejected as a command-line argument. The parser drops the argument text instead of echoing it.

Resolution stops at the first source that returns a value. Later sources are `skipped` and are not read.

Format checks return a reason code. The code is one of `ok`, `empty`, `too-short`, `too-long`, `whitespace`, `unsupported-character`, and `unexpected-prefix`. The value, its prefix, and its length are not part of the message.

`ClassifiedToken` (and the other schema exports in `src/security/pii.ts` and `src/example.ts`) are frozen `{ parse, safeParse }` facades over module-private Zod schemas, and `ClassifiedToken` stores plaintext in an ECMAScript private class field (`#value` on a frozen `SealedBox`) rather than a `WeakMap`. `toJSON`, `toString`, `valueOf`, and Node inspect return `[REDACTED_ClassifiedToken]`. Built-in prototype methods, `Intl`, `Iterator` helper prototypes, and hidden iterator/generator/async-function prototypes (including override-mistake-tamed `Error.prototype` and all 7 native Error subclass prototypes) are frozen in the CLI at startup by `scripts/bootstrap-harden.mjs`, while direct library consumers importing `dist/` must start Node with `--disallow-code-generation-from-strings` and invoke `import { hardenRuntime } from "ironcage/harden"` (`scripts/harden-intrinsics.mjs`, with `hardenIntrinsics` remaining for built-in intrinsics only) at startup before importing `dist/` modules (failing closed by throwing if a freeze fails, and failing open if the consumer omits calling it). `declassify` writes an audit entry with `actor`, `purpose`, and `at`. The entry has no value field, and the call fails if a recorded field would contain the value. Exported service implementations/Layers (`HttpTransportLive`, `AuditLogLive`, `ReachabilityLive`, `LoggerLive`, `ClockLive`, `makeSecretExecLive`), all 8 exported `Context.Service` tag classes and prototypes (`HttpTransport`, `SecretExec`, `AuditLog`, `Clock`, `Logger`, `Reachability`, `DecisionProvider`, `ReviewProvider`), `ServiceProto`, `Layer.empty`, shared `Effect.*` primitives, and default gate policies are frozen (`Object.freeze`). Freezing stops MUTATION only, NOT Effect dependency SUBSTITUTION. In the current codebase, `resolveCredentialForCli` seals plaintext resolved in `src/review/credentials.ts`, and `executeAuthorizedHttp` in `src/capabilities/llm-http.ts` (called by `completeReview` in `src/review/llm-provider.ts`) calls `declassify` with purpose `auth-handshake` and actor `capabilities.llm-http` (see Residual risk below for the unclosed credential capability boundary).

The live HTTP call places the credential on `authorization` (OpenAI), `x-api-key` (Anthropic), or `x-goog-api-key` (Gemini). It is not written into the URL or the JSON body. Provider errors and the model text are passed through `redactSecret` before they are returned. The CLI redacts again before writing stdout and stderr.

`SecretExec` discards stderr and discards stdout unless the process exits 0. Output larger than 4096 bytes is dropped. The error channel carries `spawn-failed`, `timeout`, or `too-large`. A helper that prints the credential twice (`secret=` twice) is treated as unavailable, and the value is not kept. A command that closes stdin without reading can raise `EPIPE`, `EOF`, `ECONNRESET`, or `ERR_STREAM_DESTROYED` on the write. Those are ignored so they cannot crash the process; the command's exit status is still the result. Any other stdin error stops the command and is `spawn-failed`. A stop sends `SIGTERM`, then `SIGKILL` if the process has not exited. The escalation timer does not keep the process alive, and it is cleared when the process exits. The signal goes to that child, not its process group. Stdout and stderr errors are discarded. Stdin and stdout are not logged. Instead of inheriting the parent environment, `SecretExec` scrubs child processes through an allowlist (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `TMP`, `TEMP`, `SystemRoot`, `SystemDrive`, `windir`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `PATHEXT`, `ComSpec`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`, `__CF_USER_TEXT_ENCODING`, `SecuritySessionID`). Only the `credential-helper` profile additionally passes `SSH_AUTH_SOCK`, `GNUPGHOME`, `GPG_AGENT_INFO`, `PASSWORD_STORE_DIR`, `XDG_CONFIG_HOME`, `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`; host API keys, tokens, and `IRONCAGE_*` variables are stripped by copying only own string properties (`Object.entries` + `Object.hasOwn`) matching frozen null-prototype lookup tables into a null-prototype child environment and null-prototype `spawn` options object (reinforced in the CLI by frozen intrinsics via `scripts/bootstrap-harden.mjs`).

### Doctor does not transmit the credential

`ironcage doctor` GETs `{base}/models` with `accept: application/json` and no authentication header. Any HTTP status means the host answered. Timeouts and connection errors are `unreachable`. Redirects are not followed. Node's error text is dropped, so a URL or a credential cannot ride out in a message.

A reachable doctor result means the host answered. It does not mean the credential was accepted. Sending the credential to prove acceptance would hand it to whatever host `IRONCAGE_REVIEW_BASE_URL` names. That probe is intentionally absent.

`review` does send the credential, after independence and format checks, to the configured https endpoint. A hostile or mistyped base URL receives the credential on that path. Set the base URL only for a provider you trust. The default hosts are `api.openai.com`, `api.anthropic.com`, and `generativelanguage.googleapis.com`.

## Reviewer session

Every review mints a new UUID v4 in the CLI. The id is not read from the environment. The provider request is one system message and one user message. There is no author transcript and no earlier reviewer turn.

The author model and author session come from one record:

1. `ironcage.author.json` (`schema` `ironcage.author/v1`)
2. `Ironcage-Author-Model` and `Ironcage-Author-Session` lines in pull-request metadata
3. `IRONCAGE_AUTHOR_MODEL` and `IRONCAGE_AUTHOR_SESSION`

The manifest wins as a pair. A model from the file is not combined with a session from the environment. If the reviewer model matches the recorded author model, or the new session id matches the recorded author session, the run fails before the provider is called and the credential is not declassified.

The review report records `authorSource`, the author model, and the author session id. Those fields are identifiers, not the API credential. `doctor` prints author model and session only as `set` or `missing`.

### What the author record is not

The author can write the manifest and the pull-request body. Nothing here proves that a different organization, process, or model actually produced the diff. Independence is a recorded claim that the reviewer refuses to ignore when the claim collides with the reviewer. It is not a cryptographic attestation of the authoring session.

A missing author record does not block the review. The report then says `authorSource: none`. Treat that as "no independence evidence", not as "independent".

## GitHub Actions

`.github/workflows/review.yml` reads `secrets.IRONCAGE_API_KEY` into the environment of the review step. The preceding step checks that the secret is non-empty and writes `configured=true` or `configured=false`. It does not print the secret. When the secret is absent the job skips and exits 0.

The pull request body is passed as `IRONCAGE_PR_BODY`. The script parses the two author lines and does not print the body. A committed `ironcage.author.json` still takes priority.

Actions are pinned to full commit SHAs. Dependabot opens updates. Pinning does not review the Action's code; it makes a tag move visible as a diff.

`permissions: contents: read` is the workflow's GitHub token scope. The provider credential is a repository secret. Repository variables hold the reviewer model and the optional provider URL. They must not hold the credential.

## Diffs and checklist examples

The diff is sent to the provider as the user message. Anyone who can read the provider account can read that diff. Checklist examples in this repository are placeholders. A new rule must not include a live credential or a working exploit. [incidents/silent-catch.md](incidents/silent-catch.md) is the pattern.

## Decision gate (`ironcage gate` & `ironcage review --fast-gate`)

`ironcage gate` and `ironcage review --fast-gate` call `gemini-decision-1` (`POST /v1beta/decisions`) through `executeAuthorizedHttp` with no external SDK. `scripts/ironcage-cli-main.mjs` (gated behind `scripts/ironcage.mjs`) remains the `process.env` reader and passes environment inputs into `scripts/cli-gate.mjs` (all locked in `fence.lock.json` alongside `scripts/cli-init.mjs`). Decision credentials resolve via OS keychain (`ironcage` / `decision-api-key`), credential helper, or `IRONCAGE_DECISION_API_KEY` (falling back to `IRONCAGE_API_KEY` when `IRONCAGE_REVIEW_PROVIDER=gemini`). Gate evaluation is fail-closed (`deny > escalate > allow`) and never auto-approves on low confidence, borderline scores, provider errors, or parse failures. See [docs/decision-gate.md](decision-gate.md).

## Residual risk

- **KNOWN RESIDUAL (credential capability boundary):** Substitutable `HttpTransport` and `AuditLog` around `executeAuthorizedHttp` and `declassify`, an arbitrary `SecretExec` runner, and plaintext passing through unlocked `src/review/` (`src/review/credentials.ts`) remain unclosed in this PR. Freezing `Context.Service` tag classes/prototypes, `ServiceProto`, Layers, and shared `Effect.*` primitives stops MUTATION only, NOT Effect dependency SUBSTITUTION. Closing this credential capability boundary is tracked in the separate design-first PR (`docs/design/credential-capability-redesign.md` on `sec/credential-capability-redesign`) and is NOT closed in this PR.
- A debugger or a memory dump can read the `SealedBox` private field in heap memory while the process is alive. `node:inspector` is banned at lint time only.
- The audit log and the `safeLog` drop counter are process memory. They are not a durable ledger.
- The author record can be false. See above.
- `doctor` connects to the configured host. That reveals the machine's network address to that host and does not reveal the credential.
- Keychain prompts and helper processes are outside this repo. A malicious helper is a trusted local program by the time it is configured.
- Shell history and CI logs are safe only when the commands in this document are followed. Pasting the credential into argv is rejected; pasting it into a committed file is a secret-scanning failure, not a fence failure.
- gitleaks and Semgrep run in CI. They do not see a secret that never lands in git, and they do not replace the credential rules above.
- Vitest workers run with `--disallow-code-generation-from-strings`, not with startup intrinsic freezing (`scripts/bootstrap-harden.mjs`) or `CLI_CONTAINMENT_LAYER` (`scripts/cli-runtime.mjs`); those apply to the CLI process only.
- `scripts/cli-runtime.mjs` couples to Effect 4's internal `"~effect/Context/defaultValue"` cache key when overriding warmed root `Reference` defaults (`Logger.CurrentLoggers`, `Console.Console`, `ConfigProvider.ConfigProvider`). Right after installing those overrides at `containmentDepth === 0`, it runs a behavioral self-check (`Effect.runSync(Logger.CurrentLoggers) === loggers && loggers.size === 0`, `Effect.runSync(Console.Console) === silentConsole`, `Effect.runSync(ConfigProvider.ConfigProvider) === cfg`) and fails closed (restores root defaults, writes to stderr, exits 1, and throws) if an Effect upgrade renames or bypasses the cache key.
- `scripts/eslint-worker.mjs` runs ESLint without `--disallow-code-generation-from-strings` for `ajv` compatibility and is test/`verify-fence` tooling only.
- Library consumers importing `dist/` directly must opt in to `--disallow-code-generation-from-strings` and `import { hardenIntrinsics } from "ironcage/harden"` at startup before importing `dist/` modules: `"ironcage/harden"` throws fail-closed if a freeze fails when called, and fails open if a library consumer omits calling it.
- Outside the CLI (or when a direct `dist/` consumer omits calling `hardenIntrinsics()`), built-in prototypes remain mutable, though `SecretExec` still isolates child environments and `spawn` options using null-prototype objects and `Object.hasOwn` own-property copying.
- Locking `Error.prepareStackTrace` by default (`lockPrepareStackTrace: true`, always enforced by the CLI in `scripts/bootstrap-harden.mjs`) is incompatible with third-party libraries that assign `Error.prepareStackTrace` (such as `source-map-support`, `callsites`, or `depd`). Library consumers using `hardenRuntime()` or `hardenIntrinsics()` alongside such libraries can pass `{ lockPrepareStackTrace: false }` to keep `Error.prepareStackTrace` assignable via an accessor while still freezing `Error`.
- `hardenRuntime()` defaults to `{ requireCodegenFlag: true, throwOnFailure: true }`, throwing fail-closed with an `ironcage/harden check failed (process.codegenFlag)` error when Node was not started with `--disallow-code-generation-from-strings` (while `hardenIntrinsics()` keeps `requireCodegenFlag: false` for intrinsics-only callers; pass `{ requireCodegenFlag: false }` only when opting out of the codegen guard check).
