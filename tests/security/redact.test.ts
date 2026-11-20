import { describe, expect, it } from "vitest";
import { REDACTED_TOKEN, redactSecret } from "../../src/security/redact.js";

const plain = "ironcage-review-test";
const special = "ironcage-plus+slash/pad=end";
const quoted = 'ironcage-q"and\\slash';
const slashed = "ironcage-path/to/end";
const marked = "ironcage-mark~end!*()'";
const tilde = "~~~~ironcage-fake";
const unicodeSample = "ironcage-caf\u00e9-end";
const mixed = "iron-cage-7f3a9c2eb8d4f6a0";
const readable = "ironcage-review-test-key-extra";

const jsonEscape = (value: string): string => {
  const quotedValue = JSON.stringify(value);
  return quotedValue.slice(1, -1);
};

const unicodeEncoded = (value: string, upper: boolean): string => {
  let out = "";
  for (let index = 0; index < value.length; index += 1) {
    const hex = value.charCodeAt(index).toString(16).padStart(4, "0");
    out += `\\u${upper ? hex.toUpperCase() : hex}`;
  }
  return out;
};

const splitAt = (value: string, at: number, separator: string): string =>
  `${value.slice(0, at)}${separator}${value.slice(at)}`;

describe("redactSecret exact copies", () => {
  it("replaces every copy and leaves an empty value unchanged", () => {
    expect(redactSecret(`pre ${plain} mid ${plain} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} mid ${REDACTED_TOKEN} post`,
    );
    expect(redactSecret("untouched", "")).toBe("untouched");
    expect(redactSecret("", plain)).toBe("");
  });

  it("does not alter an existing redaction token", () => {
    expect(redactSecret(`${REDACTED_TOKEN} ${plain}`, plain)).toBe(
      `${REDACTED_TOKEN} ${REDACTED_TOKEN}`,
    );
  });
});

describe("redactSecret encodings", () => {
  it("redacts URL-encoded, mixed, lowercase, and double-encoded forms", () => {
    const encoded = encodeURIComponent(special);
    expect(redactSecret(`err ${encoded}`, special)).toBe(`err ${REDACTED_TOKEN}`);
    expect(redactSecret(`err ${encoded.replace("%2B", "%2b")}`, special)).toBe(
      `err ${REDACTED_TOKEN}`,
    );
    expect(redactSecret(`err ${special.replace("+", "%2B")}`, special)).toBe(
      `err ${REDACTED_TOKEN}`,
    );
    expect(redactSecret(encodeURIComponent(encoded), special)).toBe(REDACTED_TOKEN);
    const strict = encodeURIComponent(marked)
      .replaceAll("~", "%7E")
      .replaceAll("!", "%21")
      .replaceAll("'", "%27")
      .replaceAll("(", "%28")
      .replaceAll(")", "%29")
      .replaceAll("*", "%2A");
    expect(redactSecret(strict, marked)).toBe(REDACTED_TOKEN);
    expect(redactSecret(strict.toLowerCase(), marked)).toBe(REDACTED_TOKEN);
  });

  it("redacts form encoding of spaces and ignores a plus-only stand-in", () => {
    const spaced = "ironcage review";
    const form = encodeURIComponent(spaced).replaceAll("%20", "+");
    expect(redactSecret(form, spaced)).toBe(REDACTED_TOKEN);
    expect(redactSecret(encodeURIComponent(spaced), spaced)).toBe(REDACTED_TOKEN);
    const blanks = "        ";
    expect(redactSecret("++++++++", blanks)).toBe("++++++++");
    expect(redactSecret("%20".repeat(8), blanks)).toBe(REDACTED_TOKEN);
    expect(redactSecret(blanks, blanks).includes(" ")).toBe(false);
  });

  it("redacts JSON escapes, slash escapes, and unicode escapes", () => {
    expect(redactSecret(`msg ${jsonEscape(quoted)}`, quoted)).toBe(`msg ${REDACTED_TOKEN}`);
    expect(redactSecret(slashed.replaceAll("/", "\\/"), slashed)).toBe(REDACTED_TOKEN);
    const first = quoted.charCodeAt(0).toString(16).padStart(4, "0");
    expect(redactSecret(`\\u${first}${quoted.slice(1)}`, quoted)).toBe(REDACTED_TOKEN);
    expect(redactSecret(unicodeEncoded(plain, false), plain)).toBe(REDACTED_TOKEN);
    expect(redactSecret(unicodeEncoded(plain, true), plain)).toBe(REDACTED_TOKEN);
    expect(redactSecret(encodeURIComponent(unicodeSample), unicodeSample)).toBe(REDACTED_TOKEN);
  });

  it("redacts standard base64, url-safe base64, and a URL-encoded base64 blob", () => {
    const encoded = Buffer.from(special, "utf8").toString("base64");
    const tildeEncoded = Buffer.from(tilde, "utf8").toString("base64");
    const urlSafe = tildeEncoded.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    expect(redactSecret(`blob ${encoded}`, special)).toBe(`blob ${REDACTED_TOKEN}`);
    expect(redactSecret(`blob ${urlSafe}`, tilde)).toBe(`blob ${REDACTED_TOKEN}`);
    expect(redactSecret(encodeURIComponent(tildeEncoded), tilde)).toBe(REDACTED_TOKEN);
    expect(redactSecret(Buffer.from(unicodeSample, "utf8").toString("base64"), unicodeSample)).toBe(
      REDACTED_TOKEN,
    );
    const other = Buffer.from("ironcage-other-value", "utf8").toString("base64");
    expect(redactSecret(other, special)).toBe(other);
  });

  it("redacts a provider JSON body that echoes raw and encoded copies", () => {
    const body = JSON.stringify({
      error: {
        message: `invalid ${special}`,
        encoded: encodeURIComponent(special),
      },
    });
    const redacted = redactSecret(body, special);
    expect(redacted.includes(special)).toBe(false);
    expect(redacted.includes(encodeURIComponent(special))).toBe(false);
    expect(redacted.includes("+")).toBe(false);
    expect(redacted.split(REDACTED_TOKEN).length - 1).toBe(2);
  });
});

describe("redactSecret splits and partials", () => {
  it("redacts one inserted break and keeps a break that is too close to the edge", () => {
    for (const separator of ["\n", "\r\n", " ", "\t", "...", "\\n"]) {
      expect(redactSecret(splitAt(plain, 10, separator), plain)).toBe(REDACTED_TOKEN);
    }
    const edge = splitAt(plain, 7, "\n");
    expect(redactSecret(edge, plain)).toBe(edge);
    const comma = splitAt(plain, 10, ",");
    expect(redactSecret(comma, plain)).toBe(comma);
    const twice = `${plain.slice(0, 7)}\n${plain.slice(7, 14)}\n${plain.slice(14)}`;
    expect(redactSecret(twice, plain)).toBe(twice);
  });

  it("redacts a wrapped URL encoding, JSON escape, and base64 blob", () => {
    const encoded = encodeURIComponent(special);
    expect(redactSecret(splitAt(encoded, 12, "\n"), special)).toBe(REDACTED_TOKEN);
    const left = jsonEscape(quoted.slice(0, 10));
    const right = jsonEscape(quoted.slice(10));
    expect(redactSecret(`${left}\\n${right}`, quoted)).toBe(REDACTED_TOKEN);
    const encoded64 = Buffer.from(plain, "utf8").toString("base64");
    expect(redactSecret(splitAt(encoded64, 12, "\n"), plain)).toBe(REDACTED_TOKEN);
  });

  it("redacts a long high-entropy head or tail and keeps short or low-diversity slices", () => {
    const head = mixed.slice(0, 16);
    const tail = mixed.slice(mixed.length - 16);
    expect(redactSecret(`saw ${head} only`, mixed)).toBe(`saw ${REDACTED_TOKEN} only`);
    expect(redactSecret(`saw ${tail} only`, mixed)).toBe(`saw ${REDACTED_TOKEN} only`);
    expect(redactSecret(`pre ${mixed} post`, mixed)).toBe(`pre ${REDACTED_TOKEN} post`);
    const shortTail = mixed.slice(mixed.length - 8);
    expect(redactSecret(`saw ${shortTail} only`, mixed)).toBe(`saw ${shortTail} only`);
    const familiar = readable.slice(0, 16);
    expect(redactSecret(`docs mention ${familiar} format`, readable)).toBe(
      `docs mention ${familiar} format`,
    );
    expect(redactSecret(`docs mention ${readable.slice(-16)} format`, readable)).toBe(
      `docs mention ${readable.slice(-16)} format`,
    );
  });
});

describe("redactSecret floors", () => {
  it("redacts base64 once the value reaches 8 characters and not before", () => {
    const eight = "abcdEF12";
    const four = "abcd";
    expect(redactSecret(Buffer.from(eight, "utf8").toString("base64"), eight)).toBe(REDACTED_TOKEN);
    expect(redactSecret(`keep ${Buffer.from(four, "utf8").toString("base64")}`, four)).toBe(
      `keep ${Buffer.from(four, "utf8").toString("base64")}`,
    );
    expect(redactSecret(`drop ${four}`, four)).toBe(`drop ${REDACTED_TOKEN}`);
  });

  it("leaves unrelated text unchanged", () => {
    const noise = "the quick brown fox jumps over the lazy dog 0123456789 ++++ %20";
    expect(redactSecret(noise, mixed)).toBe(noise);
    expect(redactSecret(noise, special)).toBe(noise);
  });
});
