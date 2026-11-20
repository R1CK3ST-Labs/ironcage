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
  it("redacts whitespace breaks, including a lone CR and more than one newline", () => {
    for (const separator of ["\n", "\r\n", "\r", " ", "\t", "...", "\\n"]) {
      expect(redactSecret(`pre ${splitAt(plain, 10, separator)} post`, plain)).toBe(
        `pre ${REDACTED_TOKEN} post`,
      );
    }
    expect(redactSecret(`pre ${splitAt(plain, 7, "\n")} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
    const twice = `${plain.slice(0, 7)}\n${plain.slice(7, 14)}\n${plain.slice(14)}`;
    expect(redactSecret(`pre ${twice} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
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

const bytesOf = (value: string): Buffer => Buffer.from(value, "utf8");

const hexOf = (value: string, upper: boolean): string => {
  const hex = bytesOf(value).toString("hex");
  return upper ? hex.toUpperCase() : hex;
};

const slashHex = (value: string, upper: boolean): string => {
  const bytes = bytesOf(value);
  let out = "";
  for (const byte of bytes) {
    const hex = byte.toString(16).padStart(2, "0");
    out += `\\x${upper ? hex.toUpperCase() : hex}`;
  }
  return out;
};

const wrapColumns = (encoded: string, columns: number, separator: string): string => {
  const parts: string[] = [];
  for (let index = 0; index < encoded.length; index += columns) {
    parts.push(encoded.slice(index, index + columns));
  }
  return parts.join(separator);
};

const stableWindow = (value: string, offset: number): string => {
  const prefix = Buffer.alloc(offset);
  const encoded = Buffer.concat([prefix, bytesOf(value)])
    .toString("base64")
    .replace(/=+$/, "");
  const dropHead = offset === 1 ? 2 : offset === 2 ? 3 : 0;
  const dropTail = (offset + bytesOf(value).length) % 3 === 0 ? 0 : 1;
  const body = encoded.slice(dropHead);
  return dropTail === 0 ? body : body.slice(0, Math.max(0, body.length - dropTail));
};

const wide = "iron-cage-7f3a9c".repeat(8);

describe("redactSecret hex, base64 alignment, and wrapped encodings", () => {
  it("redacts hex and \\xNN escapes in both cases", () => {
    for (const upper of [false, true]) {
      const hex = hexOf(plain, upper);
      const escaped = slashHex(plain, upper);
      expect(redactSecret(`pre ${hex} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
      expect(redactSecret(`pre ${escaped} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
      const splitHex = `${hex.slice(0, 8)}\n${hex.slice(8)}`;
      expect(redactSecret(splitHex, plain).includes(hex.slice(0, 8))).toBe(false);
    }
  });

  it("redacts base64 alignments, Basic-auth prefixes, and base64url", () => {
    const encoded = bytesOf(plain).toString("base64");
    const url = encoded.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    expect(redactSecret(`pre ${encoded} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${url} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);

    const colon = Buffer.from(`:${plain}`, "utf8").toString("base64");
    const user = Buffer.from(`user:${plain}`, "utf8").toString("base64");
    expect(colon.includes(plain)).toBe(false);
    expect(redactSecret(`pre ${colon} post`, plain).includes(colon)).toBe(false);
    expect(redactSecret(`pre ${user} post`, plain).includes(user)).toBe(false);
    const userUrl = user.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    expect(redactSecret(userUrl, plain).includes(userUrl)).toBe(false);

    for (const offset of [0, 1, 2]) {
      const prefixed = Buffer.concat([Buffer.alloc(offset, 0x61), bytesOf(plain)]).toString("base64");
      const window = stableWindow(plain, offset);
      expect(prefixed.includes(window)).toBe(true);
      expect(redactSecret(prefixed, plain).includes(window)).toBe(false);
    }
  });

  it("redacts PEM and MIME wraps, including two or more newlines, CRLF, and lone CR", () => {
    const encoded = bytesOf(wide).toString("base64");
    expect(encoded.length).toBeGreaterThan(76 * 2);
    for (const separator of ["\n", "\r\n", "\r"]) {
      for (const columns of [64, 76]) {
        const wrapped = wrapColumns(encoded, columns, separator);
        expect(wrapped.split(separator).length).toBeGreaterThanOrEqual(3);
        const redacted = redactSecret(`pre ${wrapped} post`, wide);
        expect(redacted.includes(encoded.slice(0, 24))).toBe(false);
        expect(redacted.startsWith("pre ")).toBe(true);
        expect(redacted.endsWith(" post")).toBe(true);
      }
    }
    const basic = Buffer.from(`user:${wide}`, "utf8").toString("base64");
    const wrappedBasic = wrapColumns(basic, 76, "\n");
    expect(wrappedBasic.split("\n").length).toBeGreaterThanOrEqual(3);
    expect(redactSecret(wrappedBasic, wide).includes(basic.slice(0, 24))).toBe(false);
  });

  it("redacts a value hidden by zero-width characters or ANSI codes", () => {
    const hidden = plain.split("").join("\u200b");
    expect(redactSecret(`pre ${hidden} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    const ansi = `${plain.slice(0, 4)}\u001b[31m${plain.slice(4)}`;
    expect(redactSecret(`pre ${ansi} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    const feff = `\ufeff${plain.slice(0, 6)}\u2060${plain.slice(6)}`;
    expect(redactSecret(feff, plain).includes(plain)).toBe(false);
  });

  it("redacts double-escaped JSON and HTML numeric entities", () => {
    const once = jsonEscape(quoted);
    const twice = jsonEscape(once);
    expect(twice.includes("\\\\")).toBe(true);
    expect(redactSecret(`pre ${twice} post`, quoted)).toBe(`pre ${REDACTED_TOKEN} post`);

    let decimal = "";
    let hex = "";
    let hexUpper = "";
    for (let index = 0; index < plain.length; index += 1) {
      const code = plain.charCodeAt(index);
      decimal += `&#${String(code)};`;
      hex += `&#x${code.toString(16)};`;
      hexUpper += `&#X${code.toString(16).toUpperCase()};`;
    }
    expect(redactSecret(`pre ${decimal} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${hex} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${hexUpper} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
  });

  it("redacts a 16-character prefix when a longer fragment is also present", () => {
    const long = `${mixed}Qm7nK2pL9xR4vW8yT3`;
    const prefix = long.slice(0, 16);
    const tail = long.slice(long.length - Math.floor(long.length / 2));
    expect(prefix.length).toBe(16);
    expect(tail.length).toBeGreaterThan(16);
    expect(tail.startsWith(prefix)).toBe(false);
    const redacted = redactSecret(`pre ${prefix} mid ${tail} post`, long);
    expect(redacted.includes(prefix)).toBe(false);
    expect(redacted.includes(tail)).toBe(false);
  });

  it("redacts hex of a value longer than 512 characters", () => {
    const long = "iron-cage-7f3a9c".repeat(33);
    expect(long.length).toBeGreaterThan(512);
    const hex = hexOf(long, false);
    const upper = hexOf(long, true);
    expect(redactSecret(`pre ${hex} post`, long).includes(hex)).toBe(false);
    expect(redactSecret(`pre ${upper} post`, long).includes(upper)).toBe(false);
  });

  it("redacts hex inside a serialized findings explanation", () => {
    const hex = hexOf(plain, false);
    const report = JSON.stringify(
      {
        findings: [
          {
            severity: "info",
            file: "src/a.ts",
            line: 1,
            rule: "demo-rule",
            explanation: `echo ${hex} and ${hexOf(plain, true)}`,
          },
        ],
      },
      null,
      2,
    );
    const printed = redactSecret(report, plain);
    expect(printed.includes(hex)).toBe(false);
    expect(printed.includes(hexOf(plain, true))).toBe(false);
    expect(printed.includes(plain)).toBe(false);
  });
});

const insertAt = (value: string, at: number, extra: string): string =>
  `${value.slice(0, at)}${extra}${value.slice(at)}`;

const base32Of = (value: string): string => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = bytesOf(value);
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const byte of bytes) {
    acc = acc * 256 + byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      const shift = 2 ** bits;
      out += alphabet.charAt(Math.floor(acc / shift) % 32);
      acc %= shift;
    }
  }
  if (bits > 0) {
    out += alphabet.charAt((acc * 2 ** (5 - bits)) % 32);
  }
  while (out.length % 8 !== 0) {
    out += "=";
  }
  return out;
};

describe("redactSecret invisible characters and escapes", () => {
  it("strips soft hyphen, joiners, variation selectors, bidi controls, NUL, backspace, and NEL", () => {
    const extras = [
      "\u00ad",
      "\u034f",
      "\ufe0f",
      "\u200e",
      "\u200f",
      "\u202a",
      "\u202e",
      "\u2066",
      "\u2069",
      "\u0000",
      "\u0008",
      "\u0085",
    ];
    for (const extra of extras) {
      expect(redactSecret(`pre ${insertAt(plain, 4, extra)} post`, plain)).toBe(
        `pre ${REDACTED_TOKEN} post`,
      );
    }
  });

  it("strips Unicode spaces other than U+0020 and peels a CSI introducer before a letter", () => {
    for (const extra of ["\u00a0", "\u2002", "\u2003", "\u2028", "\u2029", "\u202f", "\u3000"]) {
      expect(redactSecret(`pre ${insertAt(plain, 4, extra)} post`, plain)).toBe(
        `pre ${REDACTED_TOKEN} post`,
      );
    }
    expect(redactSecret(`pre \u001b[${plain} post`, plain)).toBe(`pre \u001b[${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre \u009b${plain} post`, plain)).toBe(`pre \u009b${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${plain.slice(0, 4)} ${plain.slice(4)} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
  });

  it("strips default-ignorable characters and C1 controls the old list missed", () => {
    for (const extra of ["\u180e", "\u115f", "\u3164", "\u0080", "\u001b"]) {
      expect(redactSecret(`pre ${insertAt(plain, 4, extra)} post`, plain)).toBe(
        `pre ${REDACTED_TOKEN} post`,
      );
    }
    expect(redactSecret(`pre ${insertAt(plain, 4, "\u009b31m")} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
  });

  it("strips generic ESC sequences and control strings closed by ST or BEL", () => {
    const left = plain.slice(0, 4);
    const right = plain.slice(4);
    expect(redactSecret(`pre ${left}\u001b(B${right} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${left}\u001b)0${right} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    const payload = "x".repeat(200);
    expect(payload.length).toBeGreaterThan(128);
    const introducers = ["\u001b]", "\u001bP", "\u001b_", "\u001bX", "\u001b^", "\u009d", "\u0090", "\u009f", "\u0098", "\u009e"];
    for (const introducer of introducers) {
      const wrapped = `pre ${left}${introducer}${payload}\u0007${right} post`;
      expect(redactSecret(wrapped, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    }
    expect(redactSecret(`pre ${left}\u001b]${payload}\u001b\\${right} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
    expect(redactSecret(`pre ${left}\u001bP${payload}\u009c${right} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
  });

  it("redacts a secret split by OSC sequences that contain an inner CSI", () => {
    const separator = "\u001b]0;\u001b[0m\u0007";
    const every = plain.split("").join(separator);
    expect(redactSecret(`pre ${every} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    let everyEight = "";
    for (let index = 0; index < plain.length; index += 8) {
      if (index > 0) {
        everyEight += separator;
      }
      everyEight += plain.slice(index, index + 8);
    }
    expect(redactSecret(`pre ${everyEight} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
  });

  it("normalizes a megabyte of repeated introducers quickly", () => {
    const esc = "\u001b]".repeat(500_000);
    const c1 = "\u009d".repeat(1_000_000);
    expect(esc.length).toBe(1_000_000);
    expect(c1.length).toBe(1_000_000);
    const escStarted = performance.now();
    expect(redactSecret(esc + plain, plain).includes(plain)).toBe(false);
    expect(performance.now() - escStarted).toBeLessThan(200);
    const c1Started = performance.now();
    expect(redactSecret(c1 + plain, plain).includes(plain)).toBe(false);
    expect(performance.now() - c1Started).toBeLessThan(200);
  });

  it("redacts a secret after an unterminated introducer and after more than 4 KB", () => {
    const hidden = insertAt(plain, 4, "\u200b");
    expect(redactSecret(`pre \u001b]${plain} post`, plain).includes(plain)).toBe(false);
    expect(redactSecret(`pre \u001b]${hidden} post`, plain)).toBe(`pre \u001b]${REDACTED_TOKEN} post`);
    const filler = "x".repeat(4096 + 32);
    expect(filler.length).toBeGreaterThan(4096);
    expect(redactSecret(`\u001b]${filler}${plain}`, plain).includes(plain)).toBe(false);
    expect(redactSecret(`\u001b]${filler}${hidden}`, plain).includes(plain.slice(0, 4))).toBe(false);
    expect(redactSecret(`\u001b]${filler}${hidden}`, plain).includes(plain.slice(5))).toBe(false);
  });

  it("strips OSC sequences terminated by BEL or ST and keeps the surrounding text", () => {
    const bel = `\u001b]0;title\u0007`;
    const st = `\u001b]0;title\u001b\\`;
    expect(redactSecret(`pre ${insertAt(plain, 4, bel)} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
    expect(redactSecret(`pre ${insertAt(plain, 4, st)} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
  });

  it("redacts octal escapes, braced unicode escapes, and base32", () => {
    expect(base32Of("foo")).toBe("MZXW6===");
    let octal = "";
    let braced = "";
    let bracedUpper = "";
    for (let index = 0; index < plain.length; index += 1) {
      const code = plain.charCodeAt(index);
      octal += `\\${code.toString(8).padStart(3, "0")}`;
      const hex = code.toString(16);
      braced += `\\u{${hex}}`;
      bracedUpper += `\\u{${hex.toUpperCase()}}`;
    }
    expect(redactSecret(`pre ${octal} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${braced} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${bracedUpper} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    const encoded = base32Of(plain);
    expect(redactSecret(`pre ${encoded} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${encoded.toLowerCase()} post`, plain)).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
  });
});

describe("redactSecret entities and punctuation", () => {
  it("redacts named entities and entities that omit the semicolon", () => {
    const named = special.replaceAll("+", "&plus;").replaceAll("/", "&sol;").replaceAll("=", "&equals;");
    expect(redactSecret(`pre ${named} post`, special)).toBe(`pre ${REDACTED_TOKEN} post`);
    const barePlus = "ironcage-plus&plus/end";
    expect(redactSecret(`pre ${barePlus} post`, "ironcage-plus+/end")).toBe(
      `pre ${REDACTED_TOKEN} post`,
    );
    const bareNumeric = special.replace("+", "&#43");
    expect(redactSecret(`pre ${bareNumeric} post`, special)).toBe(`pre ${REDACTED_TOKEN} post`);
    const quotedEntity = quoted.replace('"', "&quot;");
    expect(redactSecret(`pre ${quotedEntity} post`, quoted)).toBe(`pre ${REDACTED_TOKEN} post`);
  });

  it("allows a short punctuation run or quote concatenation between characters", () => {
    const mid = 8;
    const left = plain.slice(0, mid);
    const right = plain.slice(mid);
    expect(redactSecret(`pre ${left},${right} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${left}|${right} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre ${left}...${right} post`, plain)).toBe(`pre ${REDACTED_TOKEN} post`);
    expect(redactSecret(`pre "${left}"+"${right}" post`, plain)).toBe(`pre "${REDACTED_TOKEN}" post`);
    expect(redactSecret(`pre '${left}' '${right}' post`, plain)).toBe(`pre '${REDACTED_TOKEN}' post`);
  });

  it("does not redact across a long punctuation run or an interrupting letter", () => {
    const mid = 8;
    const left = plain.slice(0, mid);
    const right = plain.slice(mid);
    const tooMany = `${left}${",".repeat(5)}${right}`;
    expect(redactSecret(tooMany, plain)).toBe(tooMany);
    const interrupted = `${left}X${right}`;
    expect(redactSecret(interrupted, plain)).toBe(interrupted);
    const prose = "see iron, cage, review, test.";
    expect(redactSecret(prose, plain)).toBe(prose);
    const noise = "the quick brown fox jumps over the lazy dog 0123456789 ++++ %20";
    expect(redactSecret(noise, plain)).toBe(noise);
    expect(redactSecret(noise, special)).toBe(noise);
  });
});
