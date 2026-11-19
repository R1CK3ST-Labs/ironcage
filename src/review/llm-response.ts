import { Effect, type Schema } from "effect";
import { ReviewProviderError } from "./errors.js";
import type { ProviderKind } from "./llm-request.js";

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

export const readGeminiText = (
  json: Schema.MutableJsonObject,
): Effect.Effect<string, ReviewProviderError> => {
  const candidates = json["candidates"];
  if (!Array.isArray(candidates) || candidates.length === 0) {
    return Effect.fail(
      new ReviewProviderError({ details: "gemini response did not include candidates" }),
    );
  }
  const first = candidates[0];
  if (first === undefined || !isJsonRecord(first)) {
    return Effect.fail(
      new ReviewProviderError({ details: "gemini response did not include candidate content" }),
    );
  }
  const content = first["content"];
  if (content === undefined || !isJsonRecord(content)) {
    return Effect.fail(
      new ReviewProviderError({ details: "gemini response did not include candidate content" }),
    );
  }
  const rawParts = content["parts"];
  if (!Array.isArray(rawParts) || rawParts.length === 0) {
    return Effect.fail(
      new ReviewProviderError({ details: "gemini response did not include content parts" }),
    );
  }
  const parts: string[] = [];
  for (const part of rawParts) {
    if (!isJsonRecord(part)) {
      return Effect.fail(
        new ReviewProviderError({ details: "gemini response part was not an object" }),
      );
    }
    if (part["thought"] === true) {
      continue;
    }
    const text = part["text"];
    if (text === undefined) {
      continue;
    }
    if (typeof text !== "string") {
      return Effect.fail(
        new ReviewProviderError({ details: "gemini response text was not a string" }),
      );
    }
    parts.push(text);
  }
  const joined = parts.join("");
  if (parts.length === 0 || joined.trim().length === 0) {
    return Effect.fail(
      new ReviewProviderError({ details: "gemini response did not include text" }),
    );
  }
  return Effect.succeed(joined);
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
  if (kind === "gemini") {
    return readGeminiText(json);
  }
  return readOpenAiText(json);
};
