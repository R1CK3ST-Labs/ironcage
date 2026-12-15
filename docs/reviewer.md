# Independent reviewer

The reviewer is a second model session. It does not see the author's transcript. `scripts/ironcage.mjs` creates a UUID v4 for the run and never reads a reviewer session from the environment.

Author identity is a record, not a second required environment variable. The CLI resolves it from `ironcage.author.json`, then pull-request metadata, then `IRONCAGE_AUTHOR_MODEL` / `IRONCAGE_AUTHOR_SESSION`. The walkthrough is [walkthrough.md](walkthrough.md). The threat model is [threat-model.md](threat-model.md).

## Boundary

| Piece | Where | What it may do |
| --- | --- | --- |
| `runReview` | `src/review/run.ts` | Parse the checklist and the diff, check independence, verify a sealed `ClassifiedToken`, call `ReviewProvider` |
| `runDoctor` | `src/review/doctor.ts` | Report credential presence and format, and probe reachability |
| `ReviewProvider` | `src/review/provider.ts` | Provider-agnostic completion. Tests substitute a mock layer |
| `llm-provider` | `src/review/llm-provider.ts` | Build provider requests (`completeReview`, `makeReviewLayer`) and delegate HTTP + declassification to `llm-http` |
| `llm-http` | `src/capabilities/llm-http.ts` | `executeAuthorizedHttp`: declassify the key for one header, HTTPS POST, redact the key from errors and response text |
| `SecretExec` | `src/capabilities/secret-exec.ts` | Run a keychain command or credential helper with `shell: false` |
| `Reachability` | `src/capabilities/reachability.ts` | HTTPS GET with no credential |
| CLI | `scripts/ironcage.mjs` | The only file that reads `process.env` |

`src/` cannot read `process`, so the key cannot be loaded inside the review module. `resolveCredentialForCli` seals plaintext resolved in `src/review/credentials.ts` into a `ClassifiedToken` before passing it into `runReview`, and `completeReview` in `src/review/llm-provider.ts` delegates to `executeAuthorizedHttp` in `src/capabilities/llm-http.ts`, which calls `declassify` (`purpose: "auth-handshake"`, `actor: "capabilities.llm-http"`). The audit entry has no value field. The JSON report does not contain the key. Closing the remaining credential capability boundary (substitutable `HttpTransport`/`AuditLog`, arbitrary `SecretExec`, and plaintext passing through `src/review/`) is a KNOWN RESIDUAL tracked in [threat-model.md](threat-model.md).

The provider call is one system message and one user message. There is no prior turn. If the recorded author model equals `IRONCAGE_REVIEW_MODEL`, or the recorded author session equals the new session id, the run fails before the provider is called.

## Commands

```bash
npm run build
node scripts/ironcage.mjs doctor
node scripts/ironcage.mjs author --model example-author-model --session 22222222-2222-4222-8222-222222222222
git diff > /tmp/change.diff
IRONCAGE_REVIEW_MODEL=reviewer-model \
  node scripts/ironcage.mjs review --diff /tmp/change.diff
```

Credential sources, in `auto` order: OS keychain, `IRONCAGE_CREDENTIAL_HELPER`, then `IRONCAGE_API_KEY`. `--key-source` selects one. `--api-key` is rejected and the value is not printed.

`doctor` prints `set` or `missing`. Its reachability probe does not send the key. `--offline` skips that probe.

`IRONCAGE_REVIEW_PROVIDER` is `openai` (default), `anthropic`, or `gemini`. `IRONCAGE_REVIEW_BASE_URL` overrides the provider origin and must be `https` with no userinfo. OpenAI calls `{base}/chat/completions`. Anthropic calls `{base}/messages`. Gemini calls `{base}/models/{model}:generateContent` with `x-goog-api-key`. Doctor calls `{base}/models` with no authentication header.

Review exit codes: 0 pass, 1 findings with severity `error` or a provider failure, 2 local configuration. Doctor exit 0 means the credential is present and well formed and the provider answered or the probe was skipped. Doctor exit 2 means setup is not ready.

## Tests

`tests/review/review.test.ts` runs `runReview` with a mock provider. It checks pass, fail, warning, fenced JSON, an unknown rule, a missing key, and that a shared author model does not call the provider. A manifest-sourced author model is what independence uses.

`tests/review/doctor.test.ts` mocks `SecretExec` and `Reachability`. Reports are `set` or `missing`. The credential string is absent from the JSON. Keychain wins over the environment. An explicit `env` source does not spawn the keychain. The helper protocol is covered. `renderDoctorJson` redacts a credential that was copied into a printable field.

`tests/review/author.test.ts` covers the manifest, pull-request lines, and source priority. Parse errors do not echo file text.

`tests/capabilities/llm-http.test.ts` uses a fake transport. The key appears on `authorization`, `x-api-key`, or `x-goog-api-key` and nowhere in the body, the URL, the audit log, or the error text. `tests/review/llm-provider.test.ts` covers request formatting and response parsing for OpenAI, Anthropic, and Gemini. `tests/capabilities/secret-exec.test.ts` runs a command that exits without reading a 256 KiB stdin and asserts that the write emits no unhandled `error`. Early stdin closes (`EOF`, `ECONNRESET`, `ERR_STREAM_DESTROYED`) keep the exit status. A real stdin error, a timeout, and an oversize stdout stop the child with `SIGTERM` and then `SIGKILL` if it is still running. Stdout and stderr `error` events are consumed.

## GitHub Actions

`.github/workflows/review.yml` runs on pull requests. The job checks whether the `IRONCAGE_API_KEY` secret is non-empty without printing it. When it is empty, the job logs a skip and succeeds. When it is set, the job reviews `base.sha` against the pull request head.

Author identity comes from `ironcage.author.json` if the pull request commits one, otherwise from `Ironcage-Author-Model` and `Ironcage-Author-Session` lines in the pull request body. Set `IRONCAGE_REVIEW_MODEL` as a repository variable before creating the secret. The workflow does not read `IRONCAGE_AUTHOR_MODEL`.
