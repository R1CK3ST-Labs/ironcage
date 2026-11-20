# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- `SecretExec` ignores `EPIPE` on a credential command's stdin. A helper that exits without reading no longer crashes the process. The command's exit status is unchanged, and stdin and stdout are not logged.
- A non-EPIPE stdin error stops that command and still reports `spawn-failed`.
- Stdout and stderr `error` events are consumed. `EOF`, `ECONNRESET`, and `ERR_STREAM_DESTROYED` on stdin are treated like `EPIPE`. A stop sends `SIGTERM`, then `SIGKILL` if the command has not exited. The escalation timer does not keep the process alive.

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
