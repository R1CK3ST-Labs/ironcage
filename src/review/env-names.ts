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
