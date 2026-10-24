import { Effect, type Schema } from "effect";
import { ReviewConfigError, ReviewProviderError } from "./errors.js";
import type { ReviewPrompt } from "./prompt.js";

export const OPENAI_DEFAULT_URL = "https://api.openai.com/v1";

export const ANTHROPIC_DEFAULT_URL = "https://api.anthropic.com/v1";

export type ProviderKind = "openai" | "anthropic";

export interface LlmEndpoint {
  readonly kind: ProviderKind;
  readonly url: string;
}

export interface HttpCall {
  readonly url: string;
  readonly method: "POST";
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface HttpResponse {
  readonly status: number;
  readonly body: string;
}

const OPENAI_SUFFIX = "/chat/completions";
const ANTHROPIC_SUFFIX = "/messages";
const ANTHROPIC_VERSION = "2023-06-01";

const isProviderKind = (value: string): value is ProviderKind =>
  value === "openai" || value === "anthropic";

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
          details: "IRONCAGE_REVIEW_PROVIDER must be openai or anthropic",
        }),
      );
    }
    const trimmed = baseUrlRaw.trim();
    const url =
      trimmed.length > 0
        ? trimmed
        : kind === "openai"
          ? OPENAI_DEFAULT_URL
          : ANTHROPIC_DEFAULT_URL;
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

const joinEndpoint = (endpoint: LlmEndpoint): string => {
  const suffix = endpoint.kind === "openai" ? OPENAI_SUFFIX : ANTHROPIC_SUFFIX;
  if (endpoint.url.endsWith(suffix)) {
    return endpoint.url;
  }
  return `${endpoint.url}${suffix}`;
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

const isJsonRecord = (value: Schema.MutableJson): value is Schema.MutableJsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const readOpenAiText = (
  json: Schema.MutableJsonObject,
): Effect.Effect<string, ReviewProviderError> => {
  const choices = json["choices"];
  if (!Array.isArray(choices) || choices.length === 0) {
    return Effect.fail(
      new ReviewProviderError({ details: "openai response did not include choices" }),
    );
  }
  const first = choices[0];
  if (first === undefined || !isJsonRecord(first)) {
    return Effect.fail(
      new ReviewProviderError({ details: "openai response did not include a message" }),
    );
  }
  const message = first["message"];
  if (message === undefined || !isJsonRecord(message)) {
    return Effect.fail(
      new ReviewProviderError({ details: "openai response did not include a message" }),
    );
  }
  const content = message["content"];
  if (typeof content !== "string" || content.trim().length === 0) {
    return Effect.fail(
      new ReviewProviderError({ details: "openai response did not include text" }),
    );
  }
  return Effect.succeed(content);
};

const readAnthropicText = (
  json: Schema.MutableJsonObject,
): Effect.Effect<string, ReviewProviderError> => {
  const content = json["content"];
  if (!Array.isArray(content)) {
    return Effect.fail(
      new ReviewProviderError({ details: "anthropic response did not include content" }),
    );
  }
  const parts: string[] = [];
  for (const part of content) {
    if (!isJsonRecord(part) || part["type"] !== "text") {
      continue;
    }
    const text = part["text"];
    if (typeof text !== "string") {
      return Effect.fail(
        new ReviewProviderError({ details: "anthropic response text was not a string" }),
      );
    }
    parts.push(text);
  }
  if (parts.length === 0) {
    return Effect.fail(
      new ReviewProviderError({ details: "anthropic response did not include text" }),
    );
  }
  return Effect.succeed(parts.join(""));
};

/** Pull the model text out of a provider JSON envelope. */
export const readProviderText = (
  kind: ProviderKind,
  json: Schema.MutableJson,
): Effect.Effect<string, ReviewProviderError> => {
  if (!isJsonRecord(json)) {
    return Effect.fail(
      new ReviewProviderError({ details: "provider response was not an object" }),
    );
  }
  if (kind === "anthropic") {
    return readAnthropicText(json);
  }
  return readOpenAiText(json);
};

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
): HttpCall => {
  const sessionHeader = {
    "content-type": "application/json",
    "x-ironcage-review-session": prompt.sessionId,
  };
  if (endpoint.kind === "anthropic") {
    return {
      url: joinEndpoint(endpoint),
      method: "POST",
      headers: {
        ...sessionHeader,
        "x-api-key": secret,
        "anthropic-version": ANTHROPIC_VERSION,
      },
      body: anthropicBody(prompt),
    };
  }
  return {
    url: joinEndpoint(endpoint),
    method: "POST",
    headers: {
      ...sessionHeader,
      authorization: `Bearer ${secret}`,
    },
    body: openAiBody(prompt),
  };
};
