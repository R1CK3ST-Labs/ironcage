# Security

Ironcage is a quality gate. It locks an ESLint fence, keeps classified values out of logs, and runs an independent reviewer with a key you supply. This page is how to report a problem in that machinery.

## Reporting

Use a private GitHub security advisory:

[https://github.com/THE-R1CK3ST-RICK/ironcage/security/advisories/new](https://github.com/THE-R1CK3ST-RICK/ironcage/security/advisories/new)

Include the version or commit, the component (`fence`, `ClassifiedBox`, `review`, `doctor`, `credential source`), and a minimal reproduction. Do not include a live provider credential. If a credential was exposed, revoke it at the provider and mention that you revoked it, not the value.

Please do not open a public issue for an unfixed vulnerability or for a leaked key.

## What the project will do

The maintainer acknowledges reports on the advisory. Fixes land as pull requests. The advisory is published when the fix is on `main`, or earlier if the impact is already public.

## Supported line

Until the first npm release, the supported line is the `main` branch of this repository. `package.json` may already say `1.0.0`; that version is not a published release by itself. After the first public release, supported versions will be listed here.

## Credential handling

The reviewer credential is loaded from the OS keychain, a credential helper, or `IRONCAGE_API_KEY`. It is not an argument. `ironcage doctor` reports `set` or `missing` and probes the provider without sending the key. `ironcage review` seals the key as a `ClassifiedToken` and declassifies it only inside `src/capabilities/llm-http.ts` to set one authentication header.

The threat model, including what the author manifest does not prove, is [docs/threat-model.md](docs/threat-model.md).

## Scans already in CI

Pull requests run `npm audit --audit-level=low`, gitleaks, and Semgrep (`p/typescript`). CodeQL is a manual step after the repository is public. See [docs/launch-checklist.md](docs/launch-checklist.md).

## Out of scope

- A provider outage or a bill from a key you configured
- Vulnerabilities in Node.js, Effect, or a model provider that you should report upstream
- Social-engineering attempts against maintainers
