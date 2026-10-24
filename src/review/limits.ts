/** Unified diffs larger than this are refused instead of being truncated. */
export const MAX_DIFF_CHARS = 200_000;

/** System prompt plus diff. Larger reviews must be split. */
export const MAX_PROMPT_CHARS = 120_000;

export const MAX_FINDING_EXPLANATION = 2_000;

export const MAX_FINDING_FILE = 300;

export const MAX_FINDING_RULE = 80;

export const MAX_FINDING_LINE = 1_000_000;

/** Provider response body cap. Larger bodies are refused. */
export const MAX_RESPONSE_BYTES = 1_000_000;

export const REVIEW_TIMEOUT_MS = 30_000;
