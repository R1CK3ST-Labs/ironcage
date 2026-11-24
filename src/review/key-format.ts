import {
  ANTHROPIC_DEFAULT_URL,
  GEMINI_DEFAULT_URL,
  OPENAI_DEFAULT_URL,
  type LlmEndpoint,
} from "./llm-request.js";
import { MAX_API_KEY_LENGTH, MIN_API_KEY_LENGTH } from "./limits.js";

/**
 * Local credential shape check.
 *
 * Reasons are fixed codes. The credential, its prefix, and its length are not
 * included, so a report can be printed.
 */
export type KeyFormatReason =
  | "ok"
  | "empty"
  | "too-short"
  | "too-long"
  | "whitespace"
  | "unsupported-character"
  | "unexpected-prefix";

export interface KeyFormatResult {
  readonly format: "ok" | "invalid";
  readonly formatReason: KeyFormatReason;
}

const invalid = (formatReason: KeyFormatReason): KeyFormatResult => ({
  format: "invalid",
  formatReason,
});

const hasWhitespace = (value: string): boolean =>
  value.includes(" ") ||
  value.includes("\n") ||
  value.includes("\r") ||
  value.includes("\t");

const hasUnsupportedCharacter = (value: string): boolean => {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x21 || code > 0x7e) {
      return true;
    }
  }
  return false;
};

const expectsProviderPrefix = (endpoint: LlmEndpoint): boolean => {
  if (endpoint.kind === "openai") {
    return endpoint.url === OPENAI_DEFAULT_URL;
  }
  if (endpoint.kind === "anthropic") {
    return endpoint.url === ANTHROPIC_DEFAULT_URL;
  }
  return endpoint.url === GEMINI_DEFAULT_URL;
};

const prefixesFor = (endpoint: LlmEndpoint): readonly string[] => {
  if (endpoint.kind === "anthropic") {
    return ["sk-ant-"];
  }
  if (endpoint.kind === "gemini") {
    return ["AIza", "AQ."];
  }
  return ["sk-"];
};

const hasExpectedPrefix = (secret: string, endpoint: LlmEndpoint): boolean =>
  prefixesFor(endpoint).some((prefix) => secret.startsWith(prefix));

export const inspectKeyFormat = (
  secret: string | null,
  endpoint: LlmEndpoint,
): KeyFormatResult => {
  if (secret === null || secret.length === 0) {
    return invalid("empty");
  }
  if (hasWhitespace(secret)) {
    return invalid("whitespace");
  }
  if (hasUnsupportedCharacter(secret)) {
    return invalid("unsupported-character");
  }
  if (secret.length < MIN_API_KEY_LENGTH) {
    return invalid("too-short");
  }
  if (secret.length > MAX_API_KEY_LENGTH) {
    return invalid("too-long");
  }
  if (expectsProviderPrefix(endpoint) && !hasExpectedPrefix(secret, endpoint)) {
    return invalid("unexpected-prefix");
  }
  return { format: "ok", formatReason: "ok" };
};

/** Doctor GET target. The credential is not added to the URL. */
export const reachabilityUrl = (endpoint: LlmEndpoint): string => {
  if (endpoint.url.endsWith("/models")) {
    return endpoint.url;
  }
  return `${endpoint.url}/models`;
};
