/**
 * Environment variable names for the reviewer CLI.
 *
 * `src/` cannot read `process`. `scripts/ironcage.mjs` is the only reader.
 * The API key is never accepted as a command-line argument.
 */
export const PROVIDER_CREDENTIAL_ENV = "IRONCAGE_API_KEY";

export const REVIEW_MODEL_ENV = "IRONCAGE_REVIEW_MODEL";

export const AUTHOR_MODEL_ENV = "IRONCAGE_AUTHOR_MODEL";

export const AUTHOR_SESSION_ENV = "IRONCAGE_AUTHOR_SESSION";

export const REVIEW_PROVIDER_ENV = "IRONCAGE_REVIEW_PROVIDER";

export const REVIEW_BASE_URL_ENV = "IRONCAGE_REVIEW_BASE_URL";

/** `auto`, `env`, `keychain`, or `helper`. Empty means auto. */
export const KEY_SOURCE_ENV = "IRONCAGE_KEY_SOURCE";

/**
 * Executable path for the credential-helper source.
 * The process is spawned with `shell: false` and no extra arguments.
 */
export const CREDENTIAL_HELPER_ENV = "IRONCAGE_CREDENTIAL_HELPER";

/**
 * Pull-request body bridge for GitHub Actions.
 * This is the raw body, not the author model. Local runs use a file instead.
 */
export const PR_BODY_ENV = "IRONCAGE_PR_BODY";

/** Dedicated Google AI Studio key for Gemini Decision 1 (`ironcage gate` / `--fast-gate`). */
export const DECISION_CREDENTIAL_ENV = "IRONCAGE_DECISION_API_KEY";

/** Optional HTTPS base URL override for Gemini Decision 1 (default: Google AI Studio v1beta). */
export const DECISION_BASE_URL_ENV = "IRONCAGE_DECISION_BASE_URL";

/** Windows system directory root validated alongside `windir` for PowerShell keychain reads. */
export const SYSTEM_ROOT_ENV = "SystemRoot";

/** Secondary Windows directory environment variable that must agree with `SystemRoot`. */
export const WINDIR_ENV = "windir";
