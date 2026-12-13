# Contributing

Thanks for working on Ironcage. The project is a quality gate for AI-written TypeScript. Changes should stay inside the fence, keep credentials out of git, and leave `npm run ci` green.

## Setup

Node.js 22.15.0 or newer.

```bash
git clone https://github.com/THE-R1CK3ST-RICK/ironcage.git
cd ironcage
npm ci
npm run build
npm run ci
```

`npm run ci` is lint (`--max-warnings 0`), `tsc --noEmit`, Vitest, and `npm run verify-fence`.

Bring a review key up with [docs/walkthrough.md](docs/walkthrough.md). `ironcage doctor` is the setup check. It prints `set` or `missing` and does not print the key.

## Rules for code in `src/`

The fence is `eslint.config.mjs` plus `tsconfig.json`. Inline suppression comments do not turn rules off.

- No `any`, no type assertions, no `@ts-ignore` / `@ts-expect-error` / `@ts-nocheck`.
- No `try/catch`. Use `Effect.try`, `Effect.tryPromise`, or `Data.TaggedError`.
- No `console`, `process`, `globalThis`, `fetch`, `Function`, `Reflect`, or `window` in agent code. Log through the `Logger` capability. Only `src/capabilities/logger.ts` may call `console`.
- No dynamic `import()`, `eval`, `new Function()`, or `require()`.
- Node host modules are legal only in `src/capabilities/`. Those files still cannot read `process` or `globalThis`.
- Personal data and the provider credential use `ClassifiedBox`. Reveal them with `declassify`. Do not read `.__classifiedValue`.

`AGENTS.md` is the long form. `scripts/ironcage.mjs` is the only file that reads `process.env`.

## Checklist rules

A bug that escaped review becomes a YAML rule. [docs/incidents/silent-catch.md](docs/incidents/silent-catch.md) is the example, and [docs/checklist.md](docs/checklist.md) is the procedure. Bump `checklist/version.yaml` when ids or enforcement change.

## Fence lock

`fence.lock.json` checksums the fence, the verifier, `package.json`, `package-lock.json`, `CODEOWNERS`, and `ci.yml`. If you change one of those (including dependency bumps) on purpose, follow [Updating the lock](docs/fence-lock.md#updating-the-lock):

```bash
node scripts/verify-fence.mjs --update
node scripts/verify-fence.mjs
```

Commit the updated lock with the change. Do not add a switch that skips the check.

## Pull requests

- Run `npm run ci` before you push.
- Do not commit `.env` files, keys, tokens, or `ironcage.author.json` values that belong to a private session you did not mean to publish. The manifest format is public; a real session id is your choice to commit.
- Describe the user-visible change and how you tested it.
- Merges into `main` are **squash-merge only**: a squash commit carries only the final tree onto `main`, so intermediate commits (such as commit-pinned `.gitleaks.toml` allowlist entries like `4798f92`) never enter `main` history and remain inert on `main`, keeping `gitleaks` on `main` green; reverting the single squash commit is safe because `.gitleaks.toml` and the final tree revert together (whereas a plain merge commit followed by `git revert -m 1` would revert `.gitleaks.toml` while leaving the intermediate commit in `main` history, turning `gitleaks` red).
- `@THE-R1CK3ST-RICK` is the code owner in `.github/CODEOWNERS`. Maintainer branch protection on `main` must require a pull request, the CI checks, and a review from code owners so `.github/CODEOWNERS` blocks a merge (`.gitleaks.toml` is read from the pull request checkout in CI, so code-owner review is what protects it). Until branch protection is turned on, request code-owner review anyway.

### Citadel Sentinel Standard v2.0.1 (Pilot)

Internal maintainer pull requests follow **Citadel Sentinel Standard `v2.0.1`** configured in `.citadel/sentinel.yml`:

- **Stage 0 (Pass/Fail, Unscored):** `npm run check`, `npm run lint`, `npm test`, `npm run build`, `npm run verify-fence`, `gitleaks` secret scan + `forbidden_secret_globs`, `placeholder_scan.mjs` (`src tests scripts eslint.config.mjs vitest.config.mjs`), diff-aware `audit_diff.mjs` vs. base, and the `1,500`-line file ceiling.
- **Risk Tiers (`T0`–`T2`):** Assigned automatically by the highest-risk path touched in `.citadel/sentinel.yml`. Changes to security, fence, compiler, packaging, governance, or CI files are **`T2`** and require cross-model Red-Team review, cross-agent review, and explicit `@THE-R1CK3ST-RICK` sign-off.
- **Pilot Mode & Rollback:** Until `@THE-R1CK3ST-RICK` sets the formal cutover date from existing CI + `ironcage review` gates to blocking `SRI ≥ 90`, Sentinel `v2.0.1` runs in **advisory pilot mode** alongside `.github/workflows/ci.yml` and `.github/workflows/review.yml`. Rollback is a clean `git revert` of the pilot commit (no runtime or npm-published files depend on `.citadel/sentinel.yml`).

## Security reports

Use the process in [SECURITY.md](SECURITY.md). Do not open a public issue that contains a credential or a working bypass.

## Conduct

[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) applies to issues, pull requests, and reviews.
