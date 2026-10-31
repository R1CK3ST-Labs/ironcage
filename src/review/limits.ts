/** Unified diffs larger than this are refused instead of being truncated. */
export const MAX_DIFF_CHARS = 100_000;

/** System prompt plus diff. Larger reviews must be split. */
export const MAX_PROMPT_CHARS = 120_000;

export const MAX_FINDING_EXPLANATION = 2_000;

export const MAX_FINDING_FILE = 300;

export const MAX_FINDING_RULE = 80;

export const MAX_FINDING_LINE = 1_000_000;

/** Provider response body cap. Larger bodies are refused. */
export const MAX_RESPONSE_BYTES = 1_000_000;

export const REVIEW_TIMEOUT_MS = 30_000;

/** Doctor and review refuse credentials outside this length. */
export const MIN_API_KEY_LENGTH = 20;

export const MAX_API_KEY_LENGTH = 512;

/** Cap for keychain and credential-helper stdout. Larger output is discarded. */
export const MAX_CREDENTIAL_BYTES = 4_096;

export const CREDENTIAL_COMMAND_TIMEOUT_MS = 5_000;

/** Unauthenticated HTTPS probe. Any HTTP status counts as reachable. */
export const REACHABILITY_TIMEOUT_MS = 10_000;

export const MAX_AUTHOR_FIELD_LENGTH = 200;
