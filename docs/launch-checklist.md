# Launch checklist

In-repo launch prep for Ironcage is in this pull request. The steps below are manual. They change a GitHub setting, an npm account, or a payment boundary. This repository does not perform them, and an agent must not perform them on the owner's behalf.

Do not publish to npm, change repository visibility, buy a domain, or edit Actions secrets as part of merging code.

## Already in the repository

- [x] `CODEOWNERS` names `@THE-R1CK3ST-RICK` for the repository and for the fence paths
- [x] GitHub Actions are pinned to full commit SHAs (`actions/checkout` v7.0.1, `actions/setup-node` v7.1.0, `actions/setup-python` v7.1.0)
- [x] Dependabot is configured for npm and GitHub Actions (`.github/dependabot.yml`)
- [x] `package.json` has `bin`, a `files` whitelist, `engines.node`, `repository`, `homepage`, `bugs`, and `publishConfig.access`
- [x] `prepublishOnly` runs `npm run build` so a future publish includes `dist/`
- [x] Apache-2.0 `LICENSE`
- [x] Public docs: walkthrough, threat model, incident note, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`
- [x] `ironcage doctor`, keychain and credential-helper sources, and `ironcage.author.json`
- [x] The public name is Ironcage (package, CLI, and repository)
- [x] `package.json` version is `0.1.0`, recorded in `CHANGELOG.md`. It is not published and it is not a git tag
- [x] The npm `files` list ships public docs only. `docs/incidents/` and `docs/launch-checklist.md` stay in the git repository and are not in the tarball

## Secret scan

Scanned on 2026-10-25 (UTC) from a full local clone. `git rev-list --all` listed 19 commits, including remote-only Dependabot branches. No secret values are written below.

### gitleaks 8.30.1

Command: `gitleaks detect --log-opts="--all" --redact`

Gitleaks auto-loaded `.gitleaks.toml`. That file extends the default rules and allowlists one historical commit plus the ClassifiedBox fixture regex already named in the config.

- Commits scanned: 15
- Findings: 0
- The other 4 commits are merge commits. `git log -p` does not emit a patch for them, so gitleaks does not count them. Their file changes are in the parent commits, which were scanned.

A follow-up with the same log options and a config that extends the default rules and has no allowlist reported 4 findings. Every value was redacted by `--redact`. All four are rule `generic-api-key` in commit `998a1d1395fb` (2026-10-15). Those lines are not on current `main`. `.gitleaks.toml` documents that commit as removed documentation samples.

| Rule | File | Commit | Lines |
| --- | --- | --- | --- |
| `generic-api-key` | `.github/copilot-instructions.md` | `998a1d1395fb` | 66 |
| `generic-api-key` | `.cursorrules` | `998a1d1395fb` | 52 |
| `generic-api-key` | `src/example.ts` | `998a1d1395fb` | 66 |
| `generic-api-key` | `CLAUDE.md` | `998a1d1395fb` | 45 |

### trufflehog 3.99.7

Command: `trufflehog git file://. --only-verified`

- Verified secrets: 0
- The finish line also reported `unverified_secrets: 0`, 281 chunks, and 566361 bytes

### CI

The gitleaks job in `.github/workflows/ci.yml` checks out with `fetch-depth: 0` and installs gitleaks 8.30.1. That depth is the full history. No workflow change was required. With no `--log-opts`, gitleaks uses `git log -p -U0 --full-history --all`.

## Product work before public launch

- [ ] **Provider abstraction for the reviewer.** `ironcage review` must work with any provider the user picks (OpenAI, Gemini, Anthropic, and OpenAI-compatible endpoints), not one provider's request/response shape. Audit what `src/review/provider.ts`, `llm-provider.ts`, `llm-request.ts` and `llm-response.ts` already cover. Define one provider interface with per-provider adapters, select it with config (provider + model + key source), and keep the BYOK key rules and the reviewer-differs-from-author check. Add tests per adapter.
- [ ] **Expanded reviewer providers.** Extend `IRONCAGE_REVIEW_PROVIDER` beyond openai/anthropic/gemini to cover the models people actually use: `xai` (Grok), `cursor`, and open-source models via `openai-compatible`. Every provider uses the same key handling (keychain, then credential helper, then env) and the same independence check and redaction, and gets adapter tests.
  - **Grok/xAI:** OpenAI-compatible API at https://api.x.ai/v1. Add a key-prefix rule (verify the prefix from xAI's docs).
  - **Open-source:** go through `openai-compatible` with `IRONCAGE_REVIEW_BASE_URL` (e.g. OpenRouter, Together, Groq, vLLM, or a local Ollama/LM Studio). Local servers are http://localhost and often keyless, which conflicts with today's https-only and key-required rules: add an explicit, opt-in loopback-only exception and a keyless mode; never allow remote http. The prefix check is already skipped for custom base URLs.
  - **Cursor (pending research):** no known public general-purpose model-inference API from Cursor; its public API covers things like cloud agents. Research and document what's possible (e.g. via Cursor's API or the CLI) before building; don't guess an endpoint.
- [ ] **Pluggable decision model.** The Gemini decision client exists only on the unmerged `feat/gemini-decision-engine` branch and isn't on main yet. Make the decision model a user choice behind one decision-model adapter (sharing the provider abstraction above), so users can plug in other models. Adapter targets: Gemini Decision 1 (the default, and the owner's own choice), TypeSafe Jev (System One model; `POST https://api.typesafe.ai/v1/systemone`, question types `noul`, `choice`, `score`, plus `box` in Jev 1.14), and OpenAI's Decisions API. Add tests per adapter.
- [ ] **`init` installs the fence into user projects.** Today `ironcage init` scaffolds only checklist/, AGENTS.md and the agent pointer files. The locked ESLint fence (config, fence-policy, verify-fence, fence.lock.json) protects only Ironcage's own code. Add an opt-in (or default) path that installs the fence config, the banned-globals/host-module policy and a `verify-fence` script into the target project, with no overwrite unless --force, plus tests.
- [ ] **Official npm package.** Publish `ironcage` to npm with `npm install -g ironcage` as the documented install, keeping the git clone / GitHub URL install path documented as the fallback until the first publish. Add a GitHub Actions publish workflow that runs on a release tag, uses npm trusted publishing (OIDC) with provenance (no long-lived token), and runs `npm run ci` and `npm pack --dry-run` before publishing. Update the README and walkthrough install sections.

## Owner steps still open

### npm

Registering the `ironcage` name, the npm account and two-factor authentication, and the first publish are Ricky-only. Agents must not publish to npm.

- [ ] Re-check the npm name `ironcage` immediately before publish. On 2026-10-24 `ironcage` returned 404 from the registry. The name can be claimed before you publish.
- [ ] Create or confirm the npm account that will own the package. Turn on two-factor authentication. Prefer a trusted publisher or granular token over a classic automation token stored in a shell.
- [ ] From a clean tree on the release commit, run `npm pack --dry-run` and read the file list. Then `npm publish` version `0.1.0`. `prepublishOnly` builds first. Do not publish from CI until the account and 2FA choices above are done.
- [ ] Configure the npm trusted publisher for THE-R1CK3ST-RICK/ironcage and the publish workflow.

### GitHub

- [ ] Turn on branch protection for `main` and restrict merges into `main` to **squash-merge only**. Branch protection must require a pull request, require the CI checks (`lint, typecheck, test, fence lock (22.15.0)`, `lint, typecheck, test, fence lock (22)`, `lint, typecheck, test, fence lock (24)`, `effect newest in-range`, `gitleaks`, and `semgrep`), and require a review from code owners so `.github/CODEOWNERS` blocks a merge (`.gitleaks.toml` is read from the pull request checkout in CI, so code-owner review is what protects it). `ironcage review` and `.github/dependabot.yml` are intentionally omitted from the initial required-checks list because `ironcage review` skips live provider calls until the `IRONCAGE_API_KEY` Actions secret and `IRONCAGE_REVIEW_MODEL` variable are configured (mark it required once enabled), and `.github/dependabot.yml` only triggers on PRs that modify `.github/dependabot.yml`. With squash-merge only, the squash commit carries only the final tree onto `main`, so intermediate commits (such as commit-pinned `.gitleaks.toml` allowlist entries like `4798f92`) never enter `main` history and remain inert on `main`, keeping `gitleaks` on `main` green; reverting the single squash commit is safe because `.gitleaks.toml` and the final tree revert together (whereas a plain merge commit followed by `git revert -m 1` would revert `.gitleaks.toml` while leaving the intermediate commit in `main` history, turning `gitleaks` red).
- [ ] Keep the repository private until the docs are the ones you want the public to see.
- [ ] After the repository is public, enable CodeQL (GitHub code scanning). CodeQL on a private repository needs GitHub Code Security, which is why CI uses Semgrep and gitleaks today. See the security scans section of the README.
- [ ] Create the Actions secret `IRONCAGE_API_KEY` only when you want the independent reviewer to call a provider. Set the repository variable `IRONCAGE_REVIEW_MODEL` to a model that is not the authoring model. Leave the key out of variables.
- [ ] Confirm Dependabot is allowed to open pull requests on the private repository (Dependabot alerts and security updates are separate toggles in the repository settings).

### History rewrite (owner approval, do last)

- [ ] Before going public, rewrite history to replace the personal Gmail author on the 4 commits from 2026-10-15 and 2026-10-16 (`998a1d1`, `7935ce8`, `b622378`, `dd62926`) with the GitHub noreply address used on later commits. This requires owner approval. Do it last. An agent must not force-push or rewrite history to perform this step.

### Domain

- [ ] Choose a domain only if you want one. Register it yourself. Do not buy it from an agent session.
- [ ] Flip repository visibility from private to public only after the license and branch protection are settled.

## Verify before the first public tag

```bash
npm ci
npm run ci
npm audit --audit-level=low
npm pack --dry-run
```

`npm run ci` is lint, typecheck, tests, and the fence lock. It does not publish and it does not call a model provider.
