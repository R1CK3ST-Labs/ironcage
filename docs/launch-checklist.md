# Launch checklist

In-repo launch prep for Ironcage is in this pull request. The steps below are manual. They change a GitHub setting, an npm account, a name, or a payment boundary. This repository does not perform them, and an agent must not perform them on the owner's behalf.

Do not publish to npm, change repository visibility, buy a domain, or edit Actions secrets as part of merging code.

## Already in the repository

- [x] `CODEOWNERS` names `@THE-R1CK3ST-RICK` for the repository and for the fence paths
- [x] GitHub Actions are pinned to full commit SHAs (`actions/checkout` v4.4.0, `actions/setup-node` v4.4.0, `actions/setup-python` v5.6.0)
- [x] Dependabot is configured for npm and GitHub Actions (`.github/dependabot.yml`)
- [x] `package.json` has `bin`, a `files` whitelist, `engines.node`, `repository`, `homepage`, `bugs`, and `publishConfig.access`
- [x] `prepublishOnly` runs `npm run build` so a future publish includes `dist/`
- [x] Apache-2.0 `LICENSE`
- [x] Public docs: walkthrough, threat model, incident note, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`
- [x] `ironcage doctor`, keychain and credential-helper sources, and `ironcage.author.json`

## Owner steps still open

### npm

- [ ] Re-check the npm name immediately before publish. On 2026-10-24 both `ironcage` and `irongate` returned 404 from the registry. Either name can be claimed before you publish.
- [ ] Create or confirm the npm account that will own the package. Turn on two-factor authentication. Prefer a trusted publisher or granular token over a classic automation token stored in a shell.
- [ ] Decide the first version. `package.json` is `1.0.0`. Change it before publish if the public launch should be `0.x`.
- [ ] From a clean tree on the release commit, run `npm pack --dry-run` and read the file list. Then `npm publish`. `prepublishOnly` builds first. Do not publish from CI until the account and 2FA choices above are done.

### GitHub

- [ ] Turn on branch protection for `main`. Require a pull request, require the CI checks, and require a review from code owners so `CODEOWNERS` actually blocks a merge.
- [ ] Keep the repository private until the name and the docs are the ones you want the public to see.
- [ ] After the repository is public, enable CodeQL (GitHub code scanning). CodeQL on a private repository needs GitHub Code Security, which is why CI uses Semgrep and gitleaks today. See the security scans section of the README.
- [ ] Create the Actions secret `IRONCAGE_API_KEY` only when you want the independent reviewer to call a provider. Set the repository variable `IRONCAGE_REVIEW_MODEL` to a model that is not the authoring model. Leave the key out of variables.
- [ ] Confirm Dependabot is allowed to open pull requests on the private repository (Dependabot alerts and security updates are separate toggles in the repository settings).

### Name and domain

- [ ] Choose the public name: **Ironcage** or **Irongate**. The module, the CLI, the manifest schema (`ironcage.author/v1`), and the GitHub repository currently say Ironcage. A rename touches the package name, the bin, the docs, and the schema string.
- [ ] Choose a domain only if you want one. Register it yourself. Do not buy it from an agent session.
- [ ] Flip repository visibility from private to public only after the name, the license, and branch protection are settled.

## Verify before the first public tag

```bash
npm ci
npm run ci
npm audit --audit-level=low
npm pack --dry-run
```

`npm run ci` is lint, typecheck, tests, and the fence lock. It does not publish and it does not call a model provider.
