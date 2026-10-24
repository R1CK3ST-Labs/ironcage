# Independent reviewer

The reviewer is a second model session. It does not see the author's transcript. `scripts/ironcage.mjs` creates a UUID v4 for the run and never reads a reviewer session from the environment.

## Boundary

| Piece | Where | What it may do |
| --- | --- | --- |
| `runReview` | `src/review/run.ts` | Parse the checklist and the diff, check independence, seal the key, call `ReviewProvider` |
| `ReviewProvider` | `src/review/provider.ts` | Provider-agnostic completion. Tests substitute a mock layer |
| `llm-http` | `src/capabilities/llm-http.ts` | Declassify the key for one header, HTTPS POST, redact the key from errors and the model text |
| CLI | `scripts/ironcage.mjs` | The only file that reads `IRONCAGE_API_KEY` from the environment |

`src/` cannot read `process`, so the key cannot be loaded inside the review module. The CLI passes the string in, `ClassifiedToken` seals it, and only `completeReview` declassifies it (`purpose: "auth-handshake"`, `actor: "capabilities.llm-http"`). The audit entry has no value field. The JSON report does not contain the key.

The provider call is one system message and one user message. There is no prior turn. If `IRONCAGE_AUTHOR_MODEL` equals `IRONCAGE_REVIEW_MODEL`, or `IRONCAGE_AUTHOR_SESSION` equals the new session id, the run fails before the provider is called.

## Command

```bash
npm run build
git diff > /tmp/change.diff
IRONCAGE_REVIEW_MODEL=reviewer-model \
IRONCAGE_AUTHOR_MODEL=author-model \
IRONCAGE_API_KEY=... \
node scripts/ironcage.mjs review --diff /tmp/change.diff
```

`--api-key` is rejected and the value is not printed. The diff is stdin when `--diff` is omitted. `--checklist` defaults to `checklist`.

`IRONCAGE_REVIEW_PROVIDER` is `openai` (default) or `anthropic`. `IRONCAGE_REVIEW_BASE_URL` overrides the provider origin and must be `https` with no userinfo. OpenAI calls `{base}/chat/completions`. Anthropic calls `{base}/messages`.

Exit codes: 0 pass, 1 findings with severity `error` or a provider failure, 2 local configuration.

## Tests

`tests/review/review.test.ts` runs `runReview` with a mock provider. It checks pass, fail, warning, fenced JSON, an unknown rule, a missing key, and that a shared author model does not call the provider. The mock records `JSON.stringify` of the ClassifiedBox, which is the redacted label.

`tests/capabilities/llm-http.test.ts` uses a fake transport. The key appears on `authorization` or `x-api-key` and nowhere in the body, the URL, the audit log, or the error text.

## GitHub Actions

`.github/workflows/review.yml` runs on pull requests. The job checks whether the `IRONCAGE_API_KEY` secret is non-empty without printing it. When it is empty, the job logs a skip and succeeds. When it is set, the job reviews `base.sha` against the pull request head. Set `IRONCAGE_REVIEW_MODEL` as a repository variable before creating the secret, and set `IRONCAGE_AUTHOR_MODEL` to the model that writes code.
