# Project Ironcage

> Deterministic TypeScript and Effect-TS harness for autonomous AI coding agents.

[![TypeScript](https://img.shields.io/badge/TypeScript-6.0-blue.svg?logo=typescript)](https://www.typescriptlang.org/)
[![Effect-TS](https://img.shields.io/badge/Effect--TS-4.0-black.svg?logo=effect)](https://effect.website/)
[![ESLint](https://img.shields.io/badge/AST%20Guard-ESLint%2010-4B32C3.svg?logo=eslint)](https://eslint.org/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)
[![Zero-Escape AST](https://img.shields.io/badge/Type%20Escapes-0%20Allowed-red.svg)](#guarantees)

Ironcage is a quality gate for AI-written TypeScript. The fence is ESLint plus a strict compiler. Host I/O is an Effect capability. Personal data is a `ClassifiedBox` that does not stringify, inspect, or log as plaintext.

## Guarantees

1. **Logging cannot call `console`.** `console`, `process`, `globalThis`, `fetch`, `Function`, `Reflect`, `window`, and `eval` are banned globals. `src/capabilities/logger.ts` is the only file allowed to call `console`. Everything else logs through the `Logger` capability.
2. **Host modules stay in `src/capabilities/`.** Imports of `fs`, `child_process`, `net`, `http`, `https`, `os`, `vm`, `worker_threads`, `process`, and the other roots in `scripts/fence-policy.mjs` are errors in both the `name` and `node:name` forms, including subpaths such as `fs/promises`. Dynamic `import()` and `require()` are syntax errors. `globalThis.process` and computed `globalThis["process"]` are syntax errors.
3. **The fence is locked.** Inline `eslint-disable` comments are ignored (`noInlineConfig`). CI checks a SHA-256 lock of the config, the policy, the verifier, CODEOWNERS, and the workflow, and it re-reads the loaded rule set. See [docs/fence-lock.md](docs/fence-lock.md).
4. **Declassification is audited.** `declassify` records who (`actor`), why (`purpose`), and when (`Clock.nowIso`). The entry has no value field, and the call is refused if a recorded field would contain the value. `toJSON`, `toString`, `valueOf`, and Node inspect all return `[REDACTED_<Tag>]`.
5. **Dropped logs are visible.** `safeLog` accepts only a `string` at compile time. `safeLogRuntime` increments `readDroppedLogCount()` and writes a `Logger` warning that does not include the refused value.

The fence is lint and CI. It is not a runtime sandbox: executing a file with Node does not run ESLint.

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
│   ├── capabilities/logger.ts    # only file that may call console
│   ├── capabilities/llm-http.ts  # HTTPS transport; declassifies the key onto one header
│   ├── review/                   # checklist, diff, prompt, findings, provider interface
│   ├── security/audit.ts         # who / why / when, never the value
│   ├── security/pii.ts           # ClassifiedBox, declassify, safeLog
│   └── example.ts                # reference workflow
├── scripts/ironcage.mjs          # `ironcage review`; the only reader of the API key
├── tests/                        # fence, ClassifiedBox, reviewer, and transport
├── docs/checklist.md             # how to add a rule from a real bug
├── docs/reviewer.md              # independent reviewer and BYOK boundary
├── docs/fence-lock.md
└── .github/workflows/            # ci.yml (fence, audit, gitleaks, semgrep), review.yml
```

`src/capabilities/` may import host modules. It may not read `process` or `globalThis`. New host I/O belongs in a new capability file there, not in agent code. Only `logger.ts` may call `console`. `scripts/ironcage.mjs` is the audited env boundary for `IRONCAGE_API_KEY` because the fence forbids `process` inside `src/`.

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
git diff > /tmp/change.diff
IRONCAGE_API_KEY=... IRONCAGE_REVIEW_MODEL=... npm run review -- --diff /tmp/change.diff
```

The key is read from `IRONCAGE_API_KEY`, sealed with `ClassifiedToken`, and declassified only inside `src/capabilities/llm-http.ts` with purpose `auth-handshake`. It is not accepted as an argument, not written to the JSON report, and redacted from provider errors. The CLI mints a new UUID v4 session on every run. Set `IRONCAGE_AUTHOR_MODEL` (and optionally `IRONCAGE_AUTHOR_SESSION`) and the run refuses when the reviewer would reuse them. The default provider is OpenAI-compatible HTTPS; `IRONCAGE_REVIEW_PROVIDER=anthropic` selects Anthropic. Cleartext URLs and credentials embedded in the base URL are refused.

A finding is `severity`, `file`, `line`, `rule`, and `explanation`. Severity `error` fails the review (exit 1). Warnings and notes are reported and the verdict stays pass. Exit 2 means the diff, checklist, identity, or key was not usable. See [docs/reviewer.md](docs/reviewer.md).

The `Independent reviewer` workflow runs this on pull requests only when the `IRONCAGE_API_KEY` secret is set. Without that secret the job logs a skip and exits 0. Set the repository variable `IRONCAGE_REVIEW_MODEL` before enabling the secret. `IRONCAGE_AUTHOR_MODEL` should be the model the coding agent uses.

## Checklist

`checklist/version.yaml` is the checklist version. Every other `checklist/<id>.yaml` file is one rule with `id`, `description`, `example`, and `enforcement` (`lint`, `test`, or `reviewer`). The seeded rules cover hallucinated imports, missing error handling, silent catches, dead code, unbounded loops, missing tests, hardcoded secrets, console logging, untyped `any`, giant files and functions, duplicated logic, and unvalidated input. Lint-owned rules are the ones the fence already rejects. The rest are for the independent reviewer. Adding a rule from a real bug is described in [docs/checklist.md](docs/checklist.md).

## Security scans

Pull requests and pushes to `main` run three scanners in `.github/workflows/ci.yml`:

- `npm audit --audit-level=low` in the verify job
- gitleaks 8.30.1. `.gitleaks.toml` allows the ClassifiedBox fixture in `src/example.ts` and the older commit that contained documentation samples. A new secret still fails the scan.
- Semgrep 1.182.1 with the `p/typescript` ruleset (`semgrep scan`, no Semgrep Cloud token)

CodeQL is not used here. On a private repository, CodeQL code scanning requires GitHub Code Security. Semgrep's OSS CLI and the gitleaks CLI run without that license. All three jobs must pass.

## Fence follow-ups

- Turn on branch protection that requires code-owner review. Until then, CODEOWNERS does not block a push.
- Treat the checksum as review-gated, not as a signature.
- Add FileSystem and Config capabilities. Do not widen the logger exemption. The HTTPS reviewer transport is the network capability for this phase.
- Persist the audit log. The current log and the `safeLog` drop counter are process-local memory.
- Decide a stronger seal than a `WeakMap`. A debugger can still read the value. `node:inspector` is banned at lint time only.
- Values shorter than 4 characters are compared by equality so they do not collide with an actor name. Substring matching starts at 4 characters. Timestamps are compared by exact equality.
- Pin GitHub Action SHAs if the supply chain for Actions becomes in scope.

## Phase 3

- BYOK UX: a setup command that checks the provider without printing the key, OS keychain or a secret manager instead of a raw environment variable, and a recorded author model so independence does not depend on a second variable.
- Docs: a public walkthrough, a threat model for the reviewer session, and incident notes that show a bug becoming a checklist rule.
- Public launch: visibility stays private until the maintainer changes it. Before that, require CODEOWNERS review, pin Actions, publish the `ironcage` bin, and turn on CodeQL once the repository is public.
