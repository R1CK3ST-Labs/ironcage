# Fence lock

The Ironcage fence is the ESLint configuration in `eslint.config.mjs`, fed by the shared policy in `scripts/fence-policy.mjs`. Agent code cannot turn a rule off from inside a source file, and CI refuses a config that no longer matches the checked-in checksum.

## What is locked

`scripts/verify-fence.mjs` does two checks:

1. **Checksum.** SHA-256 of these files must match `fence.lock.json`:
   - `eslint.config.mjs`
   - `scripts/fence-policy.mjs`
   - `scripts/fence-invariants.mjs`
   - `scripts/verify-fence.mjs`
   - `.github/CODEOWNERS`
   - `.github/workflows/ci.yml`
   - `.github/workflows/review.yml`
   - `scripts/ironcage.mjs`
   - `scripts/load-checklist.mjs`
2. **Loaded config.** ESLint is asked for the config it would apply to representative paths. The check fails unless those configs still ban the host modules, globals, and syntax selectors in `scripts/fence-policy.mjs`, keep `noInlineConfig` on, and keep `console` legal only in `src/capabilities/logger.ts`.

CI runs `npm run verify-fence` and does not pass `--update`. A green lock means the bytes on disk match the committed hashes and the loaded rules still contain the policy.

## Inline disables do not apply

Every linted file sets `linterOptions.noInlineConfig: true`. A comment that would normally disable a rule is ignored, and `no-warning-comments` reports the comment itself. `reportUnusedDisableDirectives` is an error. The same config lints `eslint.config.mjs` and `scripts/**/*.mjs` for `eval`, dynamic `import()`, and `console`.

`src/security/pii.ts` is not exempt from the `__classifiedValue` ban. The plaintext is not stored on that property.

## Who can change the fence

`.github/CODEOWNERS` names `@THE-R1CK3ST-RICK` as the repository owner, and again for the fence, the lock, the verifier, CI, `src/security/`, `src/capabilities/`, and `tests/`.

GitHub applies that file only after branch protection requires a review from code owners. Until that setting is on, CODEOWNERS is a review map, not an enforcement mechanism. The checksum is also not a signature: anyone who can commit can regenerate `fence.lock.json`. The lock's job is to make that regeneration visible in review and to fail CI when the config and the lock drift.

## Updating the lock

After an intentional change to a locked file:

```bash
node scripts/verify-fence.mjs --update
node scripts/verify-fence.mjs
```

The second command must print `fence lock ok`. Commit `fence.lock.json` with the change. Do not add an environment variable that skips the check.

## What the lock does not do

- Running `node file.ts` never consults ESLint. The fence holds in lint and CI.
- `src/capabilities/` may import host modules. Only `src/capabilities/logger.ts` may call `console`. That directory is the trusted computing base.
- `scripts/` may use Node I/O so the verifier can hash files and drive ESLint. Those scripts are in the checksum and in CODEOWNERS, and they are linted for `eval`, dynamic `import()`, and `console`.
