import { Effect } from "effect";
import { ReviewConfigError, ReviewProviderError } from "./errors.js";
import type { ReviewPrompt } from "./prompt.js";
import type { HttpCall, HttpResponse } from "../capabilities/llm-http.js";

export type { HttpCall, HttpResponse };
export { readProviderText } from "./llm-response.js";

export const OPENAI_DEFAULT_URL = "https://api.openai.com/v1";

export const ANTHROPIC_DEFAULT_URL = "https://api.anthropic.com/v1";

export const GEMINI_DEFAULT_URL = "https://generativelanguage.googleapis.com/v1beta";

export type ProviderKind = "openai" | "anthropic" | "gemini";

export interface LlmEndpoint {
  readonly kind: ProviderKind;
  readonly url: string;
}

const OPENAI_SUFFIX = "/chat/completions";
const ANTHROPIC_SUFFIX = "/messages";
const ANTHROPIC_VERSION = "2023-06-01";

const isProviderKind = (value: string): value is ProviderKind =>
  value === "openai" || value === "anthropic" || value === "gemini";

const defaultUrlForKind = (kind: ProviderKind): string => {
  if (kind === "anthropic") {
    return ANTHROPIC_DEFAULT_URL;
  }
  if (kind === "gemini") {
    return GEMINI_DEFAULT_URL;
  }
  return OPENAI_DEFAULT_URL;
};

const assertHttpsUrl = (raw: string): Effect.Effect<void, ReviewConfigError> =>
  Effect.try({
    try: () => new URL(raw),
    catch: () => new ReviewConfigError({ details: "review base URL is not a valid URL" }),
  }).pipe(
    Effect.flatMap((url) => {
      if (url.protocol !== "https:") {
        return Effect.fail(
          new ReviewConfigError({ details: "review base URL must use https" }),
        );
      }
      if (url.username.length > 0 || url.password.length > 0) {
        return Effect.fail(
          new ReviewConfigError({
            details: "review base URL must not contain credentials",
          }),
        );
      }
      if (url.hostname.length === 0) {
        return Effect.fail(
          new ReviewConfigError({ details: "review base URL must include a host" }),
        );
      }
      return Effect.void;
    }),
  );

/** Resolve the provider kind and https base URL. The API key is not read here. */
export const resolveEndpoint = (
  kindRaw: string,
  baseUrlRaw: string,
): Effect.Effect<LlmEndpoint, ReviewConfigError> =>
  Effect.gen(function* () {
    const kindText = kindRaw.trim();
    const kind = kindText.length === 0 ? "openai" : kindText;
    if (!isProviderKind(kind)) {
      return yield* Effect.fail(
        new ReviewConfigError({
          details: "IRONCAGE_REVIEW_PROVIDER must be openai, anthropic, or gemini",
        }),
      );
    }
    const trimmed = baseUrlRaw.trim();
    const url = trimmed.length > 0 ? trimmed : defaultUrlForKind(kind);
    yield* assertHttpsUrl(url);
    const endpoint: LlmEndpoint = { kind, url: url.endsWith("/") ? url.slice(0, -1) : url };
    return endpoint;
  });

/** Hostname of an already validated review base URL. */
export const endpointHost = (url: string): Effect.Effect<string, ReviewConfigError> =>
  Effect.try({
    try: () => new URL(url).hostname,
    catch: () => new ReviewConfigError({ details: "review base URL must include a host" }),
  }).pipe(
    Effect.flatMap((host) => {
      if (host.length === 0) {
        return Effect.fail(
          new ReviewConfigError({ details: "review base URL must include a host" }),
        );
      }
      return Effect.succeed(host);
    }),
  );

const hasControlOrWhitespace = (value: string): boolean => {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
};

const isSafeGeminiModel = (model: string): boolean => {
  if (model.length === 0 || hasControlOrWhitespace(model)) {
    return false;
  }
  if (model === "." || model.includes("..")) {
    return false;
  }
  if (
    model.includes("/") ||
    model.includes("\\") ||
    model.includes("?") ||
    model.includes("#") ||
    model.includes("%")
  ) {
    return false;
  }
  return true;
};

const joinEndpoint = (
  endpoint: LlmEndpoint,
  model: string,
): Effect.Effect<string, ReviewProviderError> => {
  if (endpoint.kind === "gemini") {
    if (!isSafeGeminiModel(model)) {
      return Effect.fail(
        new ReviewProviderError({ details: "gemini model identifier is invalid" }),
      );
    }
    if (endpoint.url.endsWith(":generateContent")) {
      return Effect.succeed(endpoint.url);
    }
    const encoded = encodeURIComponent(model);
    if (endpoint.url.endsWith("/models")) {
      return Effect.succeed(`${endpoint.url}/${encoded}:generateContent`);
    }
    return Effect.succeed(`${endpoint.url}/models/${encoded}:generateContent`);
  }
  const suffix = endpoint.kind === "openai" ? OPENAI_SUFFIX : ANTHROPIC_SUFFIX;
  if (endpoint.url.endsWith(suffix)) {
    return Effect.succeed(endpoint.url);
  }
  return Effect.succeed(`${endpoint.url}${suffix}`);
};

const openAiBody = (prompt: ReviewPrompt): string =>
  JSON.stringify({
    model: prompt.model,
    temperature: 0,
    response_format: { type: "json_object" },
    messages: [
      { role: "system", content: prompt.system },
      { role: "user", content: prompt.user },
    ],
  });

const anthropicBody = (prompt: ReviewPrompt): string =>
  JSON.stringify({
    model: prompt.model,
    max_tokens: 4096,
    temperature: 0,
    system: prompt.system,
    messages: [{ role: "user", content: prompt.user }],
  });

const geminiBody = (prompt: ReviewPrompt): string =>
  JSON.stringify({
    system_instruction: { parts: [{ text: prompt.system }] },
    contents: [{ role: "user", parts: [{ text: prompt.user }] }],
    generationConfig: {
      temperature: 0,
      responseMimeType: "application/json",
    },
  });

const bodyForEndpoint = (kind: ProviderKind, prompt: ReviewPrompt): string => {
  if (kind === "anthropic") {
    return anthropicBody(prompt);
  }
  if (kind === "gemini") {
    return geminiBody(prompt);
  }
  return openAiBody(prompt);
};

const authHeaders = (
  kind: ProviderKind,
  sessionHeader: Readonly<Record<string, string>>,
  secret: string,
): Readonly<Record<string, string>> => {
  if (kind === "anthropic") {
    return {
      ...sessionHeader,
      "x-api-key": secret,
      "anthropic-version": ANTHROPIC_VERSION,
    };
  }
  if (kind === "gemini") {
    return {
      ...sessionHeader,
      "x-goog-api-key": secret,
    };
  }
  return {
    ...sessionHeader,
    authorization: `Bearer ${secret}`,
  };
};

/**
 * Validate endpoint and prompt, returning a deferred call builder that injects
 * `secret` only on an authentication header.
 */
export const prepareHttpCall = (
  endpoint: LlmEndpoint,
  prompt: ReviewPrompt,
): Effect.Effect<(secret: string) => HttpCall, ReviewProviderError> =>
  joinEndpoint(endpoint, prompt.model).pipe(
    Effect.map((url) => {
      const body = bodyForEndpoint(endpoint.kind, prompt);
      const sessionHeader = {
        "content-type": "application/json",
        "x-ironcage-review-session": prompt.sessionId,
      };
      return (secret: string): HttpCall => ({
        url,
        method: "POST",
        headers: authHeaders(endpoint.kind, sessionHeader, secret),
        body,
      });
    }),
  );

/**
 * Build the outbound call.
 *
 * `secret` is placed only on an authentication header. It is not written
 * into the JSON body or the URL.
 */
export const buildHttpCall = (
  endpoint: LlmEndpoint,
  prompt: ReviewPrompt,
  secret: string,
): Effect.Effect<HttpCall, ReviewProviderError> =>
  prepareHttpCall(endpoint, prompt).pipe(Effect.map((attach) => attach(secret)));
