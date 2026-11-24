import { describe, expect, it } from "vitest";
import { inspectKeyFormat, reachabilityUrl } from "../../src/review/key-format.js";
import {
  ANTHROPIC_DEFAULT_URL,
  GEMINI_DEFAULT_URL,
  OPENAI_DEFAULT_URL,
  type LlmEndpoint,
} from "../../src/review/llm-request.js";

const openAi: LlmEndpoint = { kind: "openai", url: OPENAI_DEFAULT_URL };
const anthropic: LlmEndpoint = { kind: "anthropic", url: ANTHROPIC_DEFAULT_URL };
const gemini: LlmEndpoint = { kind: "gemini", url: GEMINI_DEFAULT_URL };

describe("key-format", () => {
  it("validates Gemini default keys with AIza and AQ. prefixes and length bounds", () => {
    expect(inspectKeyFormat("AIza-ironcage-gemini-test", gemini)).toEqual({
      format: "ok",
      formatReason: "ok",
    });
    expect(inspectKeyFormat("AQ.ironcage-gemini-auth-fixture", gemini)).toEqual({
      format: "ok",
      formatReason: "ok",
    });
    expect(inspectKeyFormat("sk-not-a-gemini-key-value", gemini)).toEqual({
      format: "invalid",
      formatReason: "unexpected-prefix",
    });
    expect(inspectKeyFormat("AIza-too-short", gemini)).toEqual({
      format: "invalid",
      formatReason: "too-short",
    });
    expect(inspectKeyFormat(`AIza${"a".repeat(509)}`, gemini)).toEqual({
      format: "invalid",
      formatReason: "too-long",
    });
    expect(inspectKeyFormat("AIza bad whitespace key", gemini)).toEqual({
      format: "invalid",
      formatReason: "whitespace",
    });
    expect(inspectKeyFormat("AIza-non-ascii-\u00e9-key-val", gemini)).toEqual({
      format: "invalid",
      formatReason: "unsupported-character",
    });
    expect(inspectKeyFormat(null, gemini)).toEqual({
      format: "invalid",
      formatReason: "empty",
    });
  });

  it("skips prefix checks on custom Gemini URLs and builds reachability URLs", () => {
    const customGemini: LlmEndpoint = {
      kind: "gemini",
      url: "https://proxy.example.com/v1beta",
    };
    const modelsGemini: LlmEndpoint = {
      kind: "gemini",
      url: "https://proxy.example.com/v1beta/models",
    };
    expect(inspectKeyFormat("custom-proxy-token-value", customGemini)).toEqual({
      format: "ok",
      formatReason: "ok",
    });
    expect(inspectKeyFormat("sk-openai-test-key-value", openAi).format).toBe("ok");
    expect(inspectKeyFormat("sk-ant-anthropic-test-key", anthropic).format).toBe("ok");
    expect(reachabilityUrl(gemini)).toBe(
      "https://generativelanguage.googleapis.com/v1beta/models",
    );
    expect(reachabilityUrl(customGemini)).toBe("https://proxy.example.com/v1beta/models");
    expect(reachabilityUrl(modelsGemini)).toBe("https://proxy.example.com/v1beta/models");
  });
});
