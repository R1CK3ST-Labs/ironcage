# Walkthrough

Install Ironcage, point it at your own model key, run a review, and add a checklist rule. The key never goes on the command line and never appears in a report. `ironcage doctor` prints `set` or `missing`.

This repository is the source. The npm package is not published yet. See [launch-checklist.md](launch-checklist.md).

## Install

Node.js 22.15.0 or newer.

```bash
git clone https://github.com/THE-R1CK3ST-RICK/ironcage.git
cd ironcage
npm ci
npm run build
node scripts/ironcage.mjs --help
```

After a maintainer publishes the package, the same commands are `npm install -g ironcage` and `ironcage --help`. `prepublishOnly` builds `dist/` before that publish. Do not publish from a fork.

## Initialize a repository

Scaffold `checklist/`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and `.github/copilot-instructions.md` into a target repository:

```bash
node scripts/ironcage.mjs init --dir /path/to/repo
```

`--dir` defaults to `.` (the current working directory). Existing files are skipped without overwriting unless `--force` is passed.

## Bring your own key

The review credential is resolved from three sources, in order, unless you pick one with `--key-source` or `IRONCAGE_KEY_SOURCE`:

1. **OS keychain** (`keychain`)
2. **Credential helper** (`helper`)
3. **Environment variable** (`env`), the fallback

`auto` is the default. A source that is not installed is `unavailable` and the next source is tried. `--key-source env` reads only `IRONCAGE_API_KEY`.

The value is never accepted as `--api-key`, `--key`, or `-k`. Those flags are rejected and the text you passed is not printed.

### macOS keychain

`security` prompts for the password when `-w` is omitted, so the key stays out of shell history:

```bash
security add-generic-password -s ironcage -a api-key
```

Ironcage reads it with `security find-generic-password -s ironcage -a api-key -w`. The account is `api-key` and the service is `ironcage`.

### Linux keychain

`secret-tool` reads the secret from its prompt:

```bash
secret-tool store --label ironcage service ironcage account api-key
```

### Windows keychain

`cmdkey` prompts for the password when `/pass` has no value, keeping the key out of shell history and argv:

```cmd
cmdkey /generic:ironcage /user:api-key /pass
```

Ironcage reads generic credential `ironcage:api-key` or `ironcage` (user `api-key`) from Windows Credential Manager via `powershell.exe` and `advapi32.dll!CredReadW`.

### Credential helper

`IRONCAGE_CREDENTIAL_HELPER` is one executable path. Ironcage spawns it with `shell: false` and no extra arguments. Stdin is:

```text
protocol=ironcage.credential/v1
service=ironcage
account=api-key

```

A successful helper exits 0 and prints one line:

```text
secret=<value>
```

A local helper executable (for example a local keyring or `pass` wrapper) can speak this protocol; the helper path must not start with `-` and must not contain a newline. Helper processes do not inherit the full parent environment: in addition to the base OS allowlist (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `TMP`, `TEMP`, `SystemRoot`, `SystemDrive`, `windir`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `PATHEXT`, `ComSpec`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`, `__CF_USER_TEXT_ENCODING`, `SecuritySessionID`), the `credential-helper` profile is bound strictly to the configured `IRONCAGE_CREDENTIAL_HELPER` path and passes only eight extra variables: `SSH_AUTH_SOCK`, `GNUPGHOME`, `GPG_AGENT_INFO`, `PASSWORD_STORE_DIR`, `XDG_CONFIG_HOME`, `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`. Host API keys, `OP_*`, `AWS_*`, `VAULT_*`, `GOOGLE_APPLICATION_CREDENTIALS`, and `IRONCAGE_*` variables are stripped via an own-property copy (`Object.entries` + `Object.hasOwn`) against frozen null-prototype lookup tables into a null-prototype child environment and null-prototype `spawn` options object (reinforced in the CLI by frozen built-in prototypes including `Intl`, `Iterator` helper prototypes, and override-mistake-tamed `Error.prototype` plus all 7 native Error subclass prototypes via `scripts/bootstrap-harden.mjs`), so any wrapper needing other credentials or configuration must read them itself rather than relying on parent environment inheritance.

### Environment fallback

```bash
IRONCAGE_API_KEY=... IRONCAGE_KEY_SOURCE=env node scripts/ironcage.mjs doctor --offline
```

`.env` files are gitignored. Prefer the keychain or a helper when the machine has one. A shell export ends up in the environment of child processes.

## Doctor

`doctor` checks three things and then prints JSON:

- presence: `set` or `missing`, plus which source supplied it
- format: `ok` or `invalid`, with a fixed reason code (`empty`, `too-short`, `too-long`, `whitespace`, `unsupported-character`, `unexpected-prefix`)
- provider reachability: an HTTPS GET to `{base}/models` with no credential and no request body

Default OpenAI keys must start with `sk-`. Default Anthropic keys must start with `sk-ant-`. Default Gemini keys must start with `AIza` or `AQ.`. A custom `IRONCAGE_REVIEW_BASE_URL` skips the prefix check and still requires a single-line credential of 20 to 512 printable ASCII characters.

```bash
IRONCAGE_REVIEW_MODEL=reviewer-model node scripts/ironcage.mjs doctor
```

`--offline` skips the network probe. Exit 0 means the credential is present, the format is accepted, and the host answered or the probe was skipped. Exit 2 means setup is not ready. The JSON has no credential field. Author model and author session are also `set` or `missing`.

`doctor` does not send the key. `review` sends it only as an authentication header, and only after the independence check passes.

## Record the author

Independence compares the reviewer model and the new reviewer session with the author record. The record is chosen in this order, and fields are not mixed:

1. `ironcage.author.json` in the working directory, or `--author-manifest <file>`
2. Pull-request metadata: `--pr-metadata <file>`, or `IRONCAGE_PR_BODY` when the file flag is omitted
3. `IRONCAGE_AUTHOR_MODEL` and `IRONCAGE_AUTHOR_SESSION`

Write the manifest with the CLI. This command does not read the API key.

```bash
node scripts/ironcage.mjs author \
  --model example-author-model \
  --session 22222222-2222-4222-8222-222222222222
```

That writes `ironcage.author.json` with mode `0600`. Commit it with the change, or put the same facts in the pull request body:

```text
Ironcage-Author-Model: example-author-model
Ironcage-Author-Session: 22222222-2222-4222-8222-222222222222
```

An example file is [examples/ironcage.author.json](examples/ironcage.author.json). The GitHub Actions review job reads a committed manifest first and the pull request body second. It does not need `IRONCAGE_AUTHOR_MODEL`.

The reviewer refuses to run when its model matches the recorded author model, or when its new session id matches the recorded author session. The review JSON includes `authorSource`, `authorModel`, and `authorSessionId`.

## Run a review

```bash
git diff > /tmp/change.diff
IRONCAGE_REVIEW_MODEL=reviewer-model \
  node scripts/ironcage.mjs review --diff /tmp/change.diff
```

`IRONCAGE_REVIEW_PROVIDER` is `openai` (default), `anthropic`, or `gemini`. `IRONCAGE_REVIEW_BASE_URL` must be `https` and must not contain a username or password. The diff can be piped on stdin. `--checklist` defaults to `checklist`; when `--checklist` is omitted and `./checklist` does not exist in the working directory, `ironcage review` falls back to the bundled checklist.

Exit codes: 0 pass, 1 a finding with severity `error` or a provider failure, 2 local configuration. Audit lines on stderr record who declassified the key, why (`auth-handshake`), and when. They do not contain the value.

The shape of the report and the prompt boundary are in [reviewer.md](reviewer.md).

## Add a checklist rule

Rules live in `checklist/<id>.yaml`. The incident note [incidents/silent-catch.md](incidents/silent-catch.md) is the worked example: a swallowed error became `silent-catch`.

1. Write down the bug, the change that introduced it, and which check failed to catch it.
2. Reduce it to a short `example`. Use a placeholder instead of a real credential.
3. Add `checklist/<id>.yaml` with `id`, `description`, `example`, and `enforcement` (`lint`, `test`, or `reviewer`).
4. Bump `checklist/version.yaml` when the set of ids changes or an existing id's enforcement changes.
5. Run `npm test`.

The loader accepts a flat YAML subset. Details are in [checklist.md](checklist.md).
