# Ironcage

> Deterministic TypeScript and Effect-TS harness for autonomous AI coding agents.

[![TypeScript](https://img.shields.io/badge/TypeScript-6.0-blue.svg?logo=typescript)](https://www.typescriptlang.org/)
[![Effect-TS](https://img.shields.io/badge/Effect--TS-4.0-black.svg?logo=effect)](https://effect.website/)
[![ESLint](https://img.shields.io/badge/AST%20Guard-ESLint%2010-4B32C3.svg?logo=eslint)](https://eslint.org/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Zero-Escape AST](https://img.shields.io/badge/Type%20Escapes-0%20Allowed-red.svg)](#guarantees)

Ironcage is a quality gate for AI-written TypeScript. The fence is ESLint plus a strict compiler. Host I/O is an Effect capability. Personal data is a `ClassifiedBox` that does not stringify, inspect, or log as plaintext. `ironcage review` sends a diff to a model that is not the author, using a key you supply. `ironcage doctor` checks that key and the provider, and it prints `set` or `missing`.

Start with [docs/walkthrough.md](docs/walkthrough.md). The license is [Apache-2.0](LICENSE). Publishing to npm and changing repository visibility are maintainer steps in [docs/launch-checklist.md](docs/launch-checklist.md). Report security issues through [SECURITY.md](SECURITY.md).

## Agent guidance

Ironcage is AI-first and ships guidance for coding agents on purpose. These files are part of the repository, not leftover editor settings.

- [`AGENTS.md`](AGENTS.md) is the source of truth for the fence, classified data, and the verification commands.
- [`CLAUDE.md`](CLAUDE.md), [`.cursorrules`](.cursorrules), and [`.github/copilot-instructions.md`](.github/copilot-instructions.md) are short pointers so Claude Code, Cursor, and GitHub Copilot load that same guidance.
- [`.agent/skills/ironcage/SKILL.md`](.agent/skills/ironcage/SKILL.md) is the skill entry for agents that read the skill format.

Change the rules in `AGENTS.md`. The pointer files stay thin so a second copy cannot drift. To scaffold `checklist/`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `.github/copilot-instructions.md` into another repository without overwriting existing files unless `--force` is passed:

```bash
node scripts/ironcage.mjs init [--dir <target>] [--force]
```

## Guarantees

1. **Logging cannot call `console`.** `console`, `process`, `globalThis`, `fetch`, `Function`, `Reflect`, `window`, and `eval` are banned globals. `src/capabilities/logger.ts` is the only file allowed to call `console`. Everything else logs through the `Logger` capability.
2. **Host modules stay in `src/capabilities/`.** Imports of `fs`, `child_process`, `net`, `http`, `https`, `os`, `vm`, `worker_threads`, `process`, and the other roots in `scripts/fence-policy.mjs` are errors in both the `name` and `node:name` forms, including subpaths such as `fs/promises`. Dynamic `import()` and `require()` are syntax errors. `globalThis.process` and computed `globalThis["process"]` are syntax errors.
3. **The fence is locked.** Inline `eslint-disable` comments are ignored (`noInlineConfig`). CI checks a SHA-256 lock of the config, the policy, the verifier, CODEOWNERS, and the workflow, and it re-reads the loaded rule set. See [docs/fence-lock.md](docs/fence-lock.md).
4. **Declassification is audited.** `declassify` records who (`actor`), why (`purpose`), and when (`Clock.nowIso`). The entry has no value field, and the call is refused if a recorded field would contain the value. `toJSON`, `toString`, `valueOf`, and Node inspect all return `[REDACTED_<Tag>]`.
5. **Dropped logs are visible.** `safeLog` accepts only a `string` at compile time. `safeLogRuntime` increments `readDroppedLogCount()` and writes a `Logger` warning that does not include the refused value.

The fence is lint and CI. It is not a runtime sandbox: executing a file with Node does not run ESLint. Because ESM static `import` statements hoist and evaluate before top-level module code, library consumers importing `dist/` directly must start Node with `--disallow-code-generation-from-strings` and invoke `hardenRuntime()` **before** importing `dist/` — either via a `--import` preload module or via a bootstrap entry module that calls `import { hardenRuntime } from "ironcage/harden"; hardenRuntime();` and then dynamically `await import(...)`s `dist/` and application modules. Importing `dist/` alone freezes only Ironcage's own exported facades, service tags (`freezeServiceTag`), and `Data.TaggedError` classes plus their per-class anonymous bases (`freezeErrorClass`), leaving Effect shared/operation prototypes (`Data.Error.prototype`, `YieldableError.prototype`, `Effect`/`Option`/`Exit`/`Cause`/`Redacted` prototypes), Zod schema prototypes, and built-in/host globals unfrozen until `hardenRuntime()` runs.

`hardenRuntime()` combines two distinct Effect/Zod hardening and verification mechanisms:
- **Seeded + module-export hardening inventories:** `collectEffectHardeningTargets()` and `collectZodHardeningTargets()` build unique-labeled seeded + module-export hardening inventories — covering non-Exit Effect combinators such as `Effect.exit` and `Effect.withFiberSucceed`, `Config`, `Metric`, `DateTime`, `Semaphore`, `Latch`, `Effectable`, `PubSub`, `Optic`, `Match`, `Layer` MemoMap, Effect error/module constructors (plus constructor superclasses and generator/empty ES class prototypes), and Zod schema prototypes/constructors — verified by `inspectEffectFreezeStatus()` and `inspectZodFreezeStatus()` (whose key counts match the unique target counts). All **29/29** unique Effect `Context.Reference` instances in `effect@4.1.4` (`Context.isReference(x) === true`, such as `Logger.CurrentLoggers`, `Console.Console`, `ConfigProvider.ConfigProvider`, `References.*`, `Clock.Clock`, `Scheduler.Scheduler`, and `Tracer.Tracer`) are pre-warmed, descriptor-locked (`key`, `~effect/Context/Reference`, `defaultValue`, `~effect/Context/defaultValue`), and frozen (`Object.isFrozen === true`), alongside their override-mistake-tamed and frozen shared `ServiceProto`; in the CLI, `scripts/bootstrap-harden.mjs` installs the CLI root containment hook (`installCliRootContainmentHook()`) before `hardenRuntime()`, so **0** `Context.Reference` instances stay writable for `cli-runtime`.
- **Inventory-independent completeness walk:** `hardenRuntime()` additionally executes an inventory-independent post-hardening discovery-completeness walk: `findUnhardenedReachableEffectPrototypes()` walks all `EffectPkg` module exports (`DISCOVERY_EFFECT_NAMESPACE_NAMES`, derived from canonical `ALLOWED_SRC_EFFECT_IMPORTS` plus every remaining `EffectPkg` `Module` namespace, skipping native built-in stop prototypes and ephemeral probe objects) and the public `Effect.*` combinator surface (with non-Exit probes, excluding `run*`/`fork*` runners and unexported private factories) plus representative pure synchronous factories and all 29 `Context.Reference` instances, failing closed (`ironcage/harden check failed (...)`) if any prototype, `Context.Reference` descriptor lock, or `~effect/Effect/evaluate` carrier reachable across that walked surface remains extensible, writable, or configurable. Note that `HardenOptions.extraEffectTargets` and `extraZodTargets` are verification-only post-hardening checks (no taming or freezing is attempted on them, unlike `extraTargets`), formatting failures as `ironcage/harden check failed (...)`.
- **`effect` upgrade guidance (`effect@4.1.4`):** This release is tested against `effect@4.1.4`. Because `hardenRuntime()` fails closed on any unhardened prototype, `Context.Reference` descriptor lock, or `~effect/Effect/evaluate` carrier discovered across the walked `EffectPkg` module exports and public `Effect.*` combinator surface at startup, upgrading to a newer `effect` `4.x` version under the caret dependency `"effect": "^4.1.2"` may cause `hardenRuntime()` to throw fatally at startup (`ironcage/harden check failed (...)`). Pin `effect` to `4.1.4` or run a staging smoke test of `hardenRuntime()` before rollout when upgrading `effect`.

**Override-mistake taming compatibility:** `hardenRuntime()` and `hardenIntrinsics()` override-mistake-tame own data methods/properties on `Object.prototype` (`constructor`, `hasOwnProperty`, `isPrototypeOf`, `propertyIsEnumerable`, `toString`, `valueOf`, `toLocaleString`), `Function.prototype` (`constructor`, `apply`, `bind`, `call`, `toString`), `Error.prototype` and native `Error` subclass prototypes (`name`, `message`, `toString`, `constructor`), and tamed Effect prototypes before freezing, converting them into `{ get, set, enumerable, configurable: false }` **accessor descriptors** (`Object.getOwnPropertyDescriptor(proto, key).value === undefined`). Callers must read methods via normal property access (`Function.prototype.call`, `Object.prototype.toString`) rather than `Object.getOwnPropertyDescriptor(...).value`. Known affected patterns are `get-intrinsic`-style descriptor `.value` readers, polyfill/feature-detection probes testing `typeof desc.value === "function"`, and strict descriptor-comparing deep-equal or serializer utilities.

`hardenRuntime()` defaults to `requireCodegenFlag: true` and `throwOnFailure: true`, failing fast before freezing or mutating any prototype or global when `requireCodegenFlag` is active and `throwOnFailure` is `true` (with `{ throwOnFailure: false }`, hardening still runs and returns `process.codegenFlag` in `failed`; pass `{ requireCodegenFlag: false }` only to opt out of the codegen guard check, while `hardenIntrinsics()` remains available for intrinsics-only opt-in); if a later target freeze fails (for example in `extraTargets`), prior freezes are not rolled back, so treat any `hardenRuntime()` throw as fatal. `hardenRuntime()` locks every non-allowlisted string- and symbol-keyed own function/object binding on `globalThis` via `Reflect.ownKeys(globalThis)` (including `Symbol(undici.globalDispatcher.*)`, except `UNLOCKED_GLOBAL_BINDING_ALLOWLIST = ["process"]`) non-writable/non-configurable while scoping value-freezing strictly to known JavaScript/Web/Node intrinsics (`EXPLICIT_INTRINSIC_NAMES` + `KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS`), provenance-discovered native intrinsics, and host functions, leaving consumer globals' own object state mutable. Do **not** call `hardenRuntime()` inside shared test-runner workers (locking `setTimeout`/`setInterval` crashes Vitest runs and breaks `vi.useFakeTimers()` / `vi.stubGlobal()`) or before post-startup global-patching APM/instrumentation (`globalThis.fetch = wrap(fetch)` throws `TypeError` in strict mode and is silently ignored in sloppy mode). The `globalThis` lock is permanent and is a call-time snapshot: globals added after `hardenRuntime()` stay writable and flip `inspectIntrinsicFreezeStatus().globalBindingsLocked` to `false`. Run `hardenRuntime()` only in the production entrypoint, via an `--import` preload, or inside dedicated subprocesses; if a non-critical global must stay patchable (for example `fetch`), pass `{ unlockedGlobals: ["fetch"] }` — only the exact 5 host globals in `UNLOCK_ELIGIBLE_HOST_GLOBALS` (`fetch`, `setTimeout`, `clearTimeout`, `setInterval`, `clearInterval`) plus consumer-defined own globals (excluding native functions, native platform objects, and WebIDL constructors carrying `prototype[Symbol.toStringTag]`) are eligible, validated fail-fast before freezing against `LOCKED_GLOBAL_DENYLIST` (derived as a strict superset of `EXPLICIT_INTRINSIC_NAMES`, `KNOWN_WEB_AND_NODE_GLOBAL_INTRINSICS`, `LOCKED_GLOBAL_CROWN_JEWELS`, non-eligible `LOCKED_HOST_GLOBAL_NAMES`, and provenance-discovered native functions, native platform objects, and WebIDL constructors) and rejecting unknown names that are not own properties of `globalThis`. **Host footgun:** unlocking an eligible global (such as `fetch` or `setTimeout`) leaves **both** its `globalThis` binding **and** its underlying function/object value and prototype unfrozen, losing runtime tamper protection for that global. On `Error`, `Error.prepareStackTrace` is locked by default (`{ lockPrepareStackTrace: false }` keeps it assignable via a non-configurable accessor), while `Error.stackTraceLimit` stays `{ writable: true, configurable: false }` under `Object.preventExtensions(Error)` (with all other `Error` own properties locked `{ writable: false, configurable: false }`) so Effect 4 (`Cause.pretty`, `Schema.decodeUnknownExit`) and Zod 4 work without permitting getter/setter spies or extensions on `Error`. After `hardenRuntime()`, Zod schema metadata helpers `.describe()` and `.meta()` (which call `z.globalRegistry.add()`) throw `TypeError` and mutating `z.config()` fails because `z.globalRegistry` mutators are neutered and `z.config()` is frozen; register schema metadata and configure Zod before calling `hardenRuntime()`.

## Checks

Requires Node.js 22 or newer.

```bash
npm ci
npm run lint          # eslint . --max-warnings 0
npm run check         # tsc --noEmit
npm test              # vitest
npm run verify-fence  # checksum plus loaded-config invariants
npm run ci            # lint, typecheck, test, and the fence lock
npm audit             # CI fails on any advisory at low or above
npm run build
npm run review -- --diff change.diff
```

`npm run check`, `npm run lint`, and `npm test` must finish with 0 errors and 0 warnings before a change is done. CI runs those steps on pull requests and on pushes to `main`, and it also runs gitleaks and Semgrep. `npm audit` stays in the verify job and fails on any advisory at low or above.

## Layout

```
ironcage/
├── checklist/                    # versioned review rules, one YAML file each
├── src/
│   ├── capabilities/             # logger, llm-http, secret-exec, reachability
│   ├── decision/                 # zero-SDK Gemini Decision 1 engine & fail-closed gates
│   ├── review/                   # checklist, doctor, identity, findings, llm-provider
│   ├── security/                 # ClassifiedBox, audit, redaction
│   ├── shared/                   # shared strict JSON, HTTPS/SSRF, and plain-object validators
│   └── example.ts                # reference workflow
├── scripts/ironcage.mjs          # review, gate, doctor, author, init; the only process.env reader
├── tests/                        # fence, ClassifiedBox, decision, reviewer, doctor
├── docs/                         # walkthrough, decision-gate, threat model, launch checklist
└── .github/workflows/            # ci.yml and review.yml, Actions pinned to SHAs
```

`src/capabilities/` may import host modules. It may not read `process` or `globalThis`. New host I/O belongs in a new capability file there, not in agent code. Only `logger.ts` may call `console`. `scripts/ironcage.mjs` is the audited env boundary because the fence forbids `process` inside `src/`. The keychain and the credential helper run through `SecretExec` with `shell: false`.

## Writing confined code

Services use Effect 4 `Context.Service`. `declassify` is an Effect and needs an actor.

```typescript
import { z } from "zod";
import { Data, Effect } from "effect";
import { Logger } from "./capabilities/logger.js";
import { AuditLog, Clock, type AuditError } from "./security/audit.js";
import { ClassifiedEmail, declassify, safeLog } from "./security/pii.js";

export const UserPayloadSchema = z.object({
  id: z.string().min(1),
  email: ClassifiedEmail,
});

export class ValidationError extends Data.TaggedError("ValidationError")<{
  readonly message: string;
}> {}

export const processUser = (rawInput: unknown) =>
  Effect.gen(function* () {
    const parsed = UserPayloadSchema.safeParse(rawInput);
    if (!parsed.success) {
      return yield* Effect.fail(
        new ValidationError({ message: parsed.error.message }),
      );
    }

    const user = parsed.data;
    const emailStr = yield* declassify(user.email, {
      purpose: "audit-log",
      actor: "workflow.processUser",
    });
    yield* safeLog(
      `Processed user ${user.id}; email characters=${String(emailStr.length)}`,
    );
    return user;
  });
```

`safeLog(user.email)` is a compile error. `` `${user.email}` `` is a type error and a lint error. `user.email.__classifiedValue` is a lint error in every file, including `src/security/pii.ts`. `JSON.stringify(user)` redacts the email.

## Dependencies

Runtime dependencies are `effect` 4 and `zod` 4. `@effect/schema` was removed; its API now lives in `effect`, and the old package cannot resolve against Effect 4. TypeScript is 6.0.3 because `typescript-eslint` 8.72 accepts TypeScript below 6.1. The toolchain does not use TypeScript 7. `npm audit` reports 0 vulnerabilities. Regenerate `package-lock.json` with `npm install` when dependency ranges change, and commit the lockfile.

## Independent review

`ironcage review` sends a unified diff and `checklist/` to a provider that is not the authoring session. The module behind it is `runReview`. Tests supply a mock `ReviewProvider` and never open a socket.

```bash
npm run build
node scripts/ironcage.mjs doctor
node scripts/ironcage.mjs author --model example-author-model --session 22222222-2222-4222-8222-222222222222
git diff > /tmp/change.diff
IRONCAGE_REVIEW_MODEL=reviewer-model node scripts/ironcage.mjs review --diff /tmp/change.diff
```

The credential is loaded from the OS keychain, then `IRONCAGE_CREDENTIAL_HELPER`, then `IRONCAGE_API_KEY`. It is sealed with `ClassifiedToken`, passed through `completeReview` in `src/review/llm-provider.ts`, and declassified only inside `executeAuthorizedHttp` in `src/capabilities/llm-http.ts` with purpose `auth-handshake`. It is not accepted as an argument, not written to the JSON report, and redacted from provider errors. `doctor` reports presence as `set` or `missing` and probes `{base}/models` without sending the key.

The CLI mints a new UUID v4 session on every run. Author identity comes from `ironcage.author.json`, then `Ironcage-Author-Model` / `Ironcage-Author-Session` lines, then the author environment variables. The run refuses when the reviewer model or the new session matches that record. The default provider is OpenAI-compatible HTTPS; `IRONCAGE_REVIEW_PROVIDER=anthropic` selects Anthropic, and `IRONCAGE_REVIEW_PROVIDER=gemini` selects Gemini. Cleartext URLs and credentials embedded in the base URL are refused.

A finding is `severity`, `file`, `line`, `rule`, and `explanation`. Severity `error` fails the review (exit 1). Warnings and notes are reported and the verdict stays pass. Exit 2 means the diff, checklist, identity, or key was not usable. See [docs/reviewer.md](docs/reviewer.md) and [docs/threat-model.md](docs/threat-model.md).

The `Independent reviewer` workflow runs this on pull requests only when the `IRONCAGE_API_KEY` secret is set. Without that secret the job logs a skip and exits 0. Set the repository variable `IRONCAGE_REVIEW_MODEL` before enabling the secret. Commit `ironcage.author.json` or add the author lines to the pull request body so independence does not depend on an author-model variable.

## Checklist

`checklist/version.yaml` is the checklist version. Every other `checklist/<id>.yaml` file is one rule with `id`, `description`, `example`, and `enforcement` (`lint`, `test`, or `reviewer`). The seeded rules cover hallucinated imports, missing error handling, silent catches, dead code, unbounded loops, missing tests, hardcoded secrets, console logging, untyped `any`, giant files and functions, duplicated logic, and unvalidated input. Lint-owned rules are the ones the fence already rejects. The rest are for the independent reviewer. Adding a rule from a real bug is described in [docs/checklist.md](docs/checklist.md). [docs/incidents/silent-catch.md](docs/incidents/silent-catch.md) is the worked example.

## Security scans

Pull requests and pushes to `main` run three scanners in `.github/workflows/ci.yml`:

- `npm audit --audit-level=low` in the verify job
- gitleaks 8.30.1. `.gitleaks.toml` allows the ClassifiedBox fixture in `src/example.ts` and the older commit that contained documentation samples. A new secret still fails the scan.
- Semgrep 1.182.1 with the `p/typescript` ruleset (`semgrep scan`, no Semgrep Cloud token)

Actions are pinned to full commit SHAs. Dependabot opens updates for npm and for those Actions. CodeQL is not enabled yet. On a private repository, CodeQL code scanning requires GitHub Code Security. Semgrep's OSS CLI and the gitleaks CLI run without that license. Enable CodeQL after the repository is public. All three jobs must pass.

## Launch

`package.json` is publish-ready (`bin`, `files`, `engines`, `repository`) and this tree does not publish itself. The public name is Ironcage. Branch protection, the npm account, CodeQL, and repository visibility are listed in [docs/launch-checklist.md](docs/launch-checklist.md). [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) are the contribution and conduct documents.

## Fence follow-ups

- Turn on branch protection that requires code-owner review. Until then, CODEOWNERS does not block a push. The owner is `@THE-R1CK3ST-RICK`.
- Treat the checksum as review-gated, not as a signature.
- Add FileSystem and Config capabilities. Do not widen the logger exemption. Review HTTPS, the reachability probe, and credential commands are the host capabilities for this phase.
- Persist the audit log. The current log and the `safeLog` drop counter are process-local memory.
- Decide a stronger seal than a `WeakMap`. A debugger can still read the value. `node:inspector` is banned at lint time only.
- Values shorter than 4 characters are compared by equality so they do not collide with an actor name. Substring matching starts at 4 characters. Timestamps are compared by exact equality.
