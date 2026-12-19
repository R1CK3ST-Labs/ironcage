# Ironcage

> Deterministic TypeScript and Effect-TS harness for autonomous AI coding agents.

[![TypeScript](https://img.shields.io/badge/TypeScript-6.0-blue.svg?logo=typescript)](https://www.typescriptlang.org/)
[![Effect-TS](https://img.shields.io/badge/Effect--TS-4.1-black.svg?logo=effect)](https://effect.website/)
[![ESLint](https://img.shields.io/badge/AST%20Guard-ESLint%2010-4B32C3.svg?logo=eslint)](https://eslint.org/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Zero-Escape AST](https://img.shields.io/badge/Type%20Escapes-0%20Allowed-red.svg)](#guarantees)

Ironcage is a quality gate for AI-written TypeScript. The fence is ESLint plus a strict compiler. Host I/O is an Effect capability. Personal data is a `ClassifiedBox` that does not stringify, inspect, or log as plaintext. `ironcage review` sends a diff to a model that is not the author, using a key you supply. `ironcage doctor` checks that key and the provider, and it prints `set` or `missing`.

Start with [docs/walkthrough.md](docs/walkthrough.md). The license is [Apache-2.0](LICENSE). Report security issues through [SECURITY.md](SECURITY.md).

| Document | What it covers |
| --- | --- |
| [docs/walkthrough.md](docs/walkthrough.md) | Getting started |
| [docs/runtime-hardening.md](docs/runtime-hardening.md) | Full `hardenRuntime()` reference: inventories, `Context.Reference` locks, duplicate-`effect` checks, benchmarks, export surface, `globalThis` locking |
| [docs/threat-model.md](docs/threat-model.md) | Threat model and the [Effect upgrade runbook](docs/threat-model.md#upgrading-effect) |
| [docs/decision-gate.md](docs/decision-gate.md) | Decision gate |
| [docs/fence-lock.md](docs/fence-lock.md) | Fence lock |
| [docs/reviewer.md](docs/reviewer.md) | Independent reviewer |
| [docs/checklist.md](docs/checklist.md) | Review checklist |
| [docs/launch-checklist.md](docs/launch-checklist.md) | Maintainer steps: publishing to npm and repository visibility |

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

The fence is lint and CI. It is not a runtime sandbox: executing a file with Node does not run ESLint. Library consumers that import `dist/` directly must start Node with `--disallow-code-generation-from-strings` and call `hardenRuntime()` **before** importing `dist/`, either from a `--import` preload or from a bootstrap entry module that calls `hardenRuntime()` and then dynamically `await import(...)`s `dist/`.

**Runtime hardening with `hardenRuntime()`.** Full details: [Runtime Hardening Reference](docs/runtime-hardening.md).

| Area | Summary |
| --- | --- |
| Hardening inventories | `collectEffectHardeningTargets()` and `collectZodHardeningTargets()` build the seeded and module-export inventories, including every `Context.Reference` export, which is descriptor-locked and frozen. |
| Completeness walk | An inventory-independent post-hardening discovery walk checks the 8,509-target Effect and 1,792-target Zod inventories and fails closed (`ironcage/harden check failed (...)`) on anything left extensible, writable, or configurable. |
| `effect` peer range | `effect` is a peer dependency (`>=4.1.4 <4.1.7`). `hardenRuntime()` fails closed on `effect.unsupportedVersion`, `effect.duplicateInstance`, or `effect.duplicateCheckUnavailable`. See [docs/threat-model.md#upgrading-effect](docs/threat-model.md#upgrading-effect). |
| Side effects and cost | `Set.prototype.{add,delete,clear}` get process-wide guarded wrappers, and importing `ironcage/harden` installs a permanent `module.registerHooks` `load` hook. Benchmarks are in the reference. |
| `globalThis` lock | Non-allowlisted `globalThis` bindings are locked. Only the `UNLOCK_ELIGIBLE_HOST_GLOBALS` names and consumer-defined globals can be left unlocked with `{ unlockedGlobals: [...] }`. |
| Before hardening | Register Zod schema metadata (`.describe()`, `.meta()`) and configure Zod with `z.config()` first; afterwards those calls fail. |

## Checks

Requires Node.js 22.15.0 or newer.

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

Runtime dependencies are `zod` 4 in `dependencies` and `effect` (`>=4.1.4 <4.1.7` in `peerDependencies`, with `"effect": "4.1.4"` in `devDependencies` for this repository; see [docs/threat-model.md#upgrading-effect](docs/threat-model.md#upgrading-effect)). `@effect/schema` was removed; its API now lives in `effect`, and the old package cannot resolve against Effect 4. TypeScript is 6.0.3 because `typescript-eslint` 8.72 accepts TypeScript below 6.1. The toolchain does not use TypeScript 7. `npm audit` reports 0 vulnerabilities. Regenerate `package-lock.json` with `npm install` when dependency ranges change, and commit the lockfile.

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

## Repository policy

- Turn on branch protection on `main` requiring a pull request, the CI checks, and a review from code owners so `.github/CODEOWNERS` blocks a merge (`.gitleaks.toml` is read from the pull request checkout in CI, so code-owner review is what protects it). Until then, `CODEOWNERS` does not block a push. The owner is `@THE-R1CK3ST-RICK`.
- Restrict merges into `main` to **squash-merge only**: a squash commit carries only the final tree onto `main`, so intermediate commits (such as commit-pinned `.gitleaks.toml` allowlist entries like `4798f92`) never enter `main` history and remain inert on `main`, keeping `gitleaks` on `main` green; reverting the single squash commit is safe because `.gitleaks.toml` and the final tree revert together (whereas a plain merge commit followed by `git revert -m 1` would revert `.gitleaks.toml` while leaving the intermediate commit in `main` history, turning `gitleaks` red).

Other follow-ups are tracked as issues.
