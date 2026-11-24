# Threat model

This document covers the independent reviewer, `ironcage doctor`, and the handling of the provider credential. It is the model for the code in `src/review/`, `src/capabilities/llm-http.ts`, `src/capabilities/secret-exec.ts`, `src/capabilities/reachability.ts`, and `scripts/ironcage.mjs`.

The fence (ESLint, the checksum, ClassifiedBox) is a separate control. It is described in [fence-lock.md](fence-lock.md). The fence does not sandbox a running Node process.

## Assets

| Asset | Why it matters |
| --- | --- |
| Provider credential | Spend, account access, and a durable secret if it leaks into logs or a pull request |
| Author and reviewer identity | The claim that the reviewer is a different model and a new session |
| Diff under review | Source code, which may itself contain secrets or unreleased work |
| Audit entries | Evidence of who declassified the credential, why, and when |
| Checklist | The rules a review is judged against |

## Trust boundaries

```text
authoring session
    |  writes a diff and, optionally, ironcage.author.json or PR trailers
    v
scripts/ironcage.mjs          reads process.env, files, and argv
    |  passes strings and sealed ClassifiedToken into Effect
    v
src/review                    pure checks: format, independence, checklist, findings
    |
    +--> SecretExec            keychain or helper, shell false, stdout only on exit 0
    +--> ClassifiedToken       seals the credential
    +--> llm-http              declassifies once, HTTPS POST, redacts the value
    +--> Reachability          HTTPS GET, no credential
    v
provider API                  the host in IRONCAGE_REVIEW_BASE_URL or the default
```

`src/` cannot read `process` or `globalThis`. The script is the only environment-variable boundary. Capabilities may import Node host modules. They still may not read `process`. Only `src/capabilities/logger.ts` may call `console`.

## Credential handling

The credential is accepted from the keychain, a credential helper, or `IRONCAGE_API_KEY`. It is rejected as a command-line argument. The parser drops the argument text instead of echoing it.

Resolution stops at the first source that returns a value. Later sources are `skipped` and are not read.

Format checks return a reason code. The code is one of `ok`, `empty`, `too-short`, `too-long`, `whitespace`, `unsupported-character`, and `unexpected-prefix`. The value, its prefix, and its length are not part of the message.

`ClassifiedToken` stores the plaintext in a module-private `WeakMap`. `toJSON`, `toString`, `valueOf`, and Node inspect return `[REDACTED_ClassifiedToken]`. `declassify` writes an audit entry with `actor`, `purpose`, and `at`. The entry has no value field, and the call fails if a recorded field would contain the value. The only declassification of the review credential is in `executeAuthorizedHttp` in `src/capabilities/llm-http.ts` (called by `completeReview` in `src/review/llm-provider.ts`), with purpose `auth-handshake` and actor `capabilities.llm-http`.

The live HTTP call places the credential on `authorization` (OpenAI), `x-api-key` (Anthropic), or `x-goog-api-key` (Gemini). It is not written into the URL or the JSON body. Provider errors and the model text are passed through `redactSecret` before they are returned. The CLI redacts again before writing stdout and stderr.

`SecretExec` discards stderr and discards stdout unless the process exits 0. Output larger than 4096 bytes is dropped. The error channel carries `spawn-failed`, `timeout`, or `too-large`. A helper that prints the credential twice (`secret=` twice) is treated as unavailable, and the value is not kept. A command that closes stdin without reading can raise `EPIPE`, `EOF`, `ECONNRESET`, or `ERR_STREAM_DESTROYED` on the write. Those are ignored so they cannot crash the process; the command's exit status is still the result. Any other stdin error stops the command and is `spawn-failed`. A stop sends `SIGTERM`, then `SIGKILL` if the process has not exited. The escalation timer does not keep the process alive, and it is cleared when the process exits. The signal goes to that child, not its process group. Stdout and stderr errors are discarded. Stdin and stdout are not logged. The command inherits the parent environment.

### Doctor does not transmit the credential

`ironcage doctor` GETs `{base}/models` with `accept: application/json` and no authentication header. Any HTTP status means the host answered. Timeouts and connection errors are `unreachable`. Redirects are not followed. Node's error text is dropped, so a URL or a credential cannot ride out in a message.

A reachable doctor result means the host answered. It does not mean the credential was accepted. Sending the credential to prove acceptance would hand it to whatever host `IRONCAGE_REVIEW_BASE_URL` names. That probe is intentionally absent.

`review` does send the credential, after independence and format checks, to the configured https endpoint. A hostile or mistyped base URL receives the credential on that path. Set the base URL only for a provider you trust. The default hosts are `api.openai.com`, `api.anthropic.com`, and `generativelanguage.googleapis.com`.

## Reviewer session

Every review mints a new UUID v4 in the CLI. The id is not read from the environment. The provider request is one system message and one user message. There is no author transcript and no earlier reviewer turn.

The author model and author session come from one record:

1. `ironcage.author.json` (`schema` `ironcage.author/v1`)
2. `Ironcage-Author-Model` and `Ironcage-Author-Session` lines in pull-request metadata
3. `IRONCAGE_AUTHOR_MODEL` and `IRONCAGE_AUTHOR_SESSION`

The manifest wins as a pair. A model from the file is not combined with a session from the environment. If the reviewer model matches the recorded author model, or the new session id matches the recorded author session, the run fails before the provider is called and the credential is not declassified.

The review report records `authorSource`, the author model, and the author session id. Those fields are identifiers, not the API credential. `doctor` prints author model and session only as `set` or `missing`.

### What the author record is not

The author can write the manifest and the pull-request body. Nothing here proves that a different organization, process, or model actually produced the diff. Independence is a recorded claim that the reviewer refuses to ignore when the claim collides with the reviewer. It is not a cryptographic attestation of the authoring session.

A missing author record does not block the review. The report then says `authorSource: none`. Treat that as "no independence evidence", not as "independent".

## GitHub Actions

`.github/workflows/review.yml` reads `secrets.IRONCAGE_API_KEY` into the environment of the review step. The preceding step checks that the secret is non-empty and writes `configured=true` or `configured=false`. It does not print the secret. When the secret is absent the job skips and exits 0.

The pull request body is passed as `IRONCAGE_PR_BODY`. The script parses the two author lines and does not print the body. A committed `ironcage.author.json` still takes priority.

Actions are pinned to full commit SHAs. Dependabot opens updates. Pinning does not review the Action's code; it makes a tag move visible as a diff.

`permissions: contents: read` is the workflow's GitHub token scope. The provider credential is a repository secret. Repository variables hold the reviewer model and the optional provider URL. They must not hold the credential.

## Diffs and checklist examples

The diff is sent to the provider as the user message. Anyone who can read the provider account can read that diff. Checklist examples in this repository are placeholders. A new rule must not include a live credential or a working exploit. [incidents/silent-catch.md](incidents/silent-catch.md) is the pattern.

## Decision gate (`ironcage gate` & `ironcage review --fast-gate`)

`ironcage gate` and `ironcage review --fast-gate` call `gemini-decision-1` (`POST /v1beta/decisions`) through `executeAuthorizedHttp` with no external SDK. `scripts/ironcage.mjs` remains the sole `process.env` reader and passes values into `scripts/cli-gate.mjs` (both locked in `fence.lock.json` alongside `scripts/cli-init.mjs`). Decision credentials resolve via OS keychain (`ironcage` / `decision-api-key`), credential helper, or `IRONCAGE_DECISION_API_KEY` (falling back to `IRONCAGE_API_KEY` when `IRONCAGE_REVIEW_PROVIDER=gemini`). Gate evaluation is fail-closed (`deny > escalate > allow`) and never auto-approves on low confidence, borderline scores, provider errors, or parse failures. See [docs/decision-gate.md](decision-gate.md).

## Residual risk

- A debugger or a memory dump can read the `WeakMap` while the process is alive. `node:inspector` is banned at lint time only.
- The audit log and the `safeLog` drop counter are process memory. They are not a durable ledger.
- The author record can be false. See above.
- `doctor` connects to the configured host. That reveals the machine's network address to that host and does not reveal the credential.
- Keychain prompts and helper processes are outside this repo. A malicious helper is a trusted local program by the time it is configured.
- Shell history and CI logs are safe only when the commands in this document are followed. Pasting the credential into argv is rejected; pasting it into a committed file is a secret-scanning failure, not a fence failure.
- gitleaks and Semgrep run in CI. They do not see a secret that never lands in git, and they do not replace the credential rules above.
